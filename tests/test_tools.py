from __future__ import annotations

from pathlib import Path
import pytest

from sec_agent.tools.repo import RepoWorkspace
from sec_agent.tools.static_scan import (
    extract_django_routes,
    inspect_django_attack_surface,
    scan_security_signals,
)

TARGET_REPO = Path(__file__).resolve().parents[1] / "target" / "ylinux_old"


def test_path_jail_blocks_traversal_and_absolute(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    ws = RepoWorkspace(tmp_path)

    with pytest.raises(ValueError):
        ws.resolve_safe_path("../outside.txt")
    with pytest.raises(ValueError):
        ws.resolve_safe_path("C:/Windows/win.ini")
    with pytest.raises(ValueError):
        ws.resolve_safe_path("/etc/passwd")


def test_encoding_fallback_and_read_provenance(tmp_path: Path) -> None:
    gbk_file = tmp_path / "legacy.py"
    gbk_file.write_bytes("# 中文注释\nx = 1\ny = 2\n".encode("gb18030"))

    ws = RepoWorkspace(tmp_path)
    res = ws.read_file("legacy.py", start_line=1, end_line=2)
    assert res["encoding"] == "gb18030"
    assert "L0001: # 中文注释" in res["content"]
    assert ws.was_range_read("legacy.py", 1, 2)
    assert not ws.was_range_read("legacy.py", 1, 3)

    # Adjacent chunk read merges provenance range.
    ws.read_file("legacy.py", start_line=3, end_line=3)
    assert ws.was_range_read("legacy.py", 1, 3)


def test_vendor_filtering(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "views.py").write_text("def index(): pass\n", encoding="utf-8")
    (tmp_path / "ymedia" / "js" / "syntaxhighlighter").mkdir(parents=True)
    (tmp_path / "ymedia" / "js" / "syntaxhighlighter" / "shCore.js").write_text("// vendor", encoding="utf-8")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n")

    ws = RepoWorkspace(tmp_path)
    listed = ws.list_files()
    assert listed["files"] == ["app/views.py"]
    assert listed["excluded_vendor_or_binary"] == 2


def test_real_ylinux_old_scan_and_routes() -> None:
    if not TARGET_REPO.exists():
        pytest.skip("target/ylinux_old is not cloned")

    ws = RepoWorkspace(TARGET_REPO)
    routes = extract_django_routes(ws)
    assert routes["url_files_count"] >= 5
    assert routes["includes_count"] >= 5
    assert routes["routes_count"] >= 20
    assert any(r["view"] == "handle_xmlrpc" or "xmlrpc" in r["pattern"] for r in routes["routes"])

    signals = scan_security_signals(ws, max_results=200)
    assert signals["total_signals"] > 0
    assert "config_secrets" in signals["counts_by_category"]
    assert "deserialization" in signals["counts_by_category"]

    # Balanced round-robin sampling: a small budget of 12 still covers >= 5 distinct categories.
    small = scan_security_signals(ws, max_results=12)
    cats_in_12 = {s["category"] for s in small["signals"]}
    assert len(cats_in_12) >= 5
    assert "deserialization" in cats_in_12
    assert "injection" in cats_in_12

    # Attack-surface mapper: detects global CSRF absence, XML-RPC methods, and route->view decorators.
    surface = inspect_django_attack_surface(ws)
    assert any(b["has_csrf_middleware"] is False for b in surface["settings_baselines"])
    assert len(surface["xmlrpc_methods"]) >= 5
    assert surface["resolved_views"] >= 80
    assert surface["unprotected_views_count"] > 0
    reboot_entry = next(
        (r for r in surface["route_views"] if r["view"] == "admin.views.reboot"), None
    )
    assert reboot_entry is not None
    assert reboot_entry["has_auth"] is True
    assert any("permission_required" in d for d in reboot_entry["decorators"])


def test_signal_scanner_ignores_defensive_decorators(tmp_path: Path) -> None:
    (tmp_path / "views.py").write_text(
        "@login_required\n@permission_required('app.change_x')\ndef safe_view(req):\n    pass\n",
        encoding="utf-8",
    )
    ws = RepoWorkspace(tmp_path)
    sig = scan_security_signals(ws)
    assert sig["total_signals"] == 0
