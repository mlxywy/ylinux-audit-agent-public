"""Python-2-safe heuristic security signal scanner and Django 1.x attack-surface mapper."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sec_agent.tools.repo import RepoWorkspace

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(frozen=True)
class SignalRule:
    rule_id: str
    category: str
    severity_hint: str
    description: str
    pattern: re.Pattern[str]
    extensions: tuple[str, ...] = (".py", ".html", ".htm", ".js", ".sh")


SIGNAL_RULES: tuple[SignalRule, ...] = (
    SignalRule(
        rule_id="CFG-DEBUG-TRUE",
        category="config_secrets",
        severity_hint="medium",
        description="DEBUG or XMLRPC_DEBUG enabled in configuration",
        pattern=re.compile(r"\b(?:TEMPLATE_DEBUG|XMLRPC_DEBUG|DEBUG)\s*=\s*True\b"),
        extensions=(".py",),
    ),
    SignalRule(
        rule_id="CFG-SECRET-OR-CRED",
        category="config_secrets",
        severity_hint="high",
        description="Non-empty secret key, password, or credential assignment",
        pattern=re.compile(
            r"(?:\bSECRET_KEY|\bEMAIL_HOST_PASSWORD|\bPASSWORD|\bPASSWD|\bAPI_KEY|\bTOKEN|['\"]PASSWORD['\"])\s*[:=]\s*['\"][^'\"]+['\"]"
        ),
        extensions=(".py", ".sh"),
    ),
    SignalRule(
        rule_id="DESER-PICKLE",
        category="deserialization",
        severity_hint="high",
        description="Unsafe pickle/cPickle/marshal/yaml deserialization primitive",
        pattern=re.compile(
            r"\b(?:cPickle|pickle)\.(?:loads?|Unpickler)\b|\bmarshal\.loads?\b|\byaml\.load\s*\("
        ),
        extensions=(".py",),
    ),
    SignalRule(
        rule_id="INJ-RAW-SQL",
        category="injection",
        severity_hint="high",
        description="Raw SQL execution or ORM raw/extra call",
        pattern=re.compile(r"\.execute\s*\(|\.raw\s*\(|\.extra\s*\("),
        extensions=(".py",),
    ),
    SignalRule(
        rule_id="INJ-CMD-EVAL",
        category="injection",
        severity_hint="critical",
        description="OS command execution or dynamic code evaluation",
        pattern=re.compile(
            r"\bos\.(?:system|popen\d*|spawn\w*)\s*\(|\bsubprocess\.(?:Popen|call|check_call|check_output|run)\s*\(|\b(?:eval|execfile)\s*\(|\bexec\s+"
        ),
        extensions=(".py",),
    ),
    SignalRule(
        rule_id="XSS-UNSAFE-HTML",
        category="xss_template",
        severity_hint="medium",
        description="Django mark_safe / |safe / autoescape off / raw HTML or script interpolation",
        pattern=re.compile(
            r"\|\s*safe\b|\bmark_safe\s*\(|\{\%\s*autoescape\s+off\s*\%\}|\.innerHTML\s*=|HttpResponse\s*\([^)]*%|<script[^>]*>.*(?:window\.parent|%s|\$)"
        ),
        extensions=(".py", ".html", ".htm", ".js"),
    ),
    SignalRule(
        rule_id="AUTH-CSRF-OR-CRYPTO",
        category="auth_csrf",
        severity_hint="medium",
        description="CSRF exemption or weak hash/PRNG/custom auth primitive",
        pattern=re.compile(
            r"@csrf_exempt\b|\bmd5_constructor\b|hashlib\.md5|hashlib\.sha1|\brandom\.randrange\b|\brandom\.randint\b|\bauthenticate\s*\("
        ),
        extensions=(".py",),
    ),
    SignalRule(
        rule_id="FILE-UPLOAD-PATH",
        category="file_upload_path",
        severity_hint="high",
        description="File upload, direct file write, path join, or static serve with directory listing",
        pattern=re.compile(
            r"\.FILES\b|django\.views\.static\.serve|show_indexes\s*:\s*True|\bopen\s*\([^)]*['\"][wa][b+]*['\"]|\bos\.path\.join\s*\("
        ),
        extensions=(".py",),
    ),
    SignalRule(
        rule_id="XMLRPC-OR-REDIRECT",
        category="xmlrpc_redirect",
        severity_hint="medium",
        description="XML-RPC dispatcher or redirect using request headers/params",
        pattern=re.compile(
            r"\bhandle_xmlrpc\b|SimpleXMLRPCDispatcher|\bxmlrpc_func\b|HttpResponseRedirect\s*\([^)]*(?:HTTP_REFERER|\.GET\b|\.POST\b|\bnext\b)"
        ),
        extensions=(".py",),
    ),
)

ALL_SIGNAL_CATEGORIES = sorted({r.category for r in SIGNAL_RULES})


def scan_security_signals(
    workspace: RepoWorkspace,
    path: str = ".",
    categories: list[str] | None = None,
    max_results: int = 80,
) -> dict[str, Any]:
    """Scan repository for high-signal security hotspots using severity-sorted, category-balanced sampling."""
    selected = set(categories) if categories else None
    if selected:
        unknown = selected - set(ALL_SIGNAL_CATEGORIES)
        if unknown:
            raise ValueError(
                f"Unknown categories: {sorted(unknown)}. Valid: {ALL_SIGNAL_CATEGORIES}"
            )

    active_rules = [r for r in SIGNAL_RULES if selected is None or r.category in selected]
    files, excluded = workspace.iter_files(subpath=path, include_vendor=False)
    limit = max(1, min(int(max_results), 200))

    by_category: dict[str, list[dict[str, Any]]] = {}
    counts_by_category: dict[str, int] = {}
    total_signals = 0

    for rel in files:
        lower = rel.lower()
        matching_ext_rules = [r for r in active_rules if lower.endswith(r.extensions)]
        if not matching_ext_rules:
            continue
        try:
            lines, _, _ = workspace.read_lines(rel)
        except (ValueError, OSError):
            continue

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for rule in matching_ext_rules:
                if rule.pattern.search(line):
                    total_signals += 1
                    counts_by_category[rule.category] = counts_by_category.get(rule.category, 0) + 1
                    by_category.setdefault(rule.category, []).append(
                        {
                            "rule_id": rule.rule_id,
                            "category": rule.category,
                            "severity_hint": rule.severity_hint,
                            "file_path": rel,
                            "line": idx,
                            "description": rule.description,
                            "snippet": stripped[:220],
                        }
                    )

    # Sort each category by severity first, then pick round-robin across categories so no class starves.
    for cat, items in by_category.items():
        items.sort(key=lambda s: (SEVERITY_RANK.get(s["severity_hint"], 99), s["file_path"], s["line"]))

    ordered_cats = sorted(
        by_category.keys(),
        key=lambda c: (
            SEVERITY_RANK.get(by_category[c][0]["severity_hint"], 99),
            len(by_category[c]),
            c,
        ),
    )

    balanced: list[dict[str, Any]] = []
    cursors = {c: 0 for c in ordered_cats}
    while len(balanced) < limit:
        progressed = False
        for c in ordered_cats:
            idx = cursors[c]
            if idx < len(by_category[c]):
                balanced.append(by_category[c][idx])
                cursors[c] = idx + 1
                progressed = True
                if len(balanced) >= limit:
                    break
        if not progressed:
            break

    return {
        "scanned_path": path,
        "excluded_vendor_or_binary": excluded,
        "total_signals": total_signals,
        "returned": len(balanced),
        "truncated": total_signals > len(balanced),
        "sampling_strategy": "severity_sorted_round_robin_by_category",
        "counts_by_category": counts_by_category,
        "signals": balanced,
    }


_PATTERNS_PREFIX_RE = re.compile(r"patterns\s*\(\s*(['\"])(.*?)\1")
_INCLUDE_RE = re.compile(
    r"include\s*\(\s*(['\"])([^'\"]+)\1(?:\s*,\s*namespace\s*=\s*(['\"])([^'\"]+)\3)?\s*\)"
)
_URL_ENTRY_RE = re.compile(r"(?:url\s*)?\(\s*r?(['\"])(.*?)\1\s*,\s*([^,)]+)")
_FROM_IMPORT_RE = re.compile(r"^\s*from\s+([A-Za-z0-9_.]+)\s+import\s+(.+)$")


def _parse_url_imports(lines: list[str]) -> dict[str, str]:
    imports: dict[str, str] = {}
    for raw in lines:
        code = raw.split("#", 1)[0].strip()
        m = _FROM_IMPORT_RE.match(code)
        if not m:
            continue
        mod, names_raw = m.group(1), m.group(2)
        for item in names_raw.split(","):
            part = item.strip()
            if not part or part == "*":
                continue
            if " as " in part:
                orig, alias = [x.strip() for x in part.split(" as ", 1)]
                imports[alias] = f"{mod}.{orig}"
            else:
                imports[part] = f"{mod}.{part}"
    return imports


def extract_django_routes(
    workspace: RepoWorkspace,
    path: str = ".",
) -> dict[str, Any]:
    """Extract Django 1.x `patterns()` / `url()` / `include()` routes without Python 3 AST."""
    files, _ = workspace.iter_files(subpath=path, include_vendor=False, extensions={".py"})
    url_files = [f for f in files if Path(f).name == "urls.py"]

    routes: list[dict[str, Any]] = []
    includes: list[dict[str, Any]] = []

    for rel in url_files:
        try:
            lines, _, _ = workspace.read_lines(rel)
        except (ValueError, OSError):
            continue

        imported_symbols = _parse_url_imports(lines)
        current_prefix = ""
        for idx, raw_line in enumerate(lines, start=1):
            code = raw_line.split("#", 1)[0].strip()
            if not code:
                continue

            prefix_match = _PATTERNS_PREFIX_RE.search(code)
            if prefix_match:
                current_prefix = prefix_match.group(2)

            inc_match = _INCLUDE_RE.search(code)
            url_match = _URL_ENTRY_RE.search(code)

            if inc_match and url_match:
                includes.append(
                    {
                        "file_path": rel,
                        "line": idx,
                        "url_prefix": url_match.group(2),
                        "target_module": inc_match.group(2),
                        "namespace": inc_match.group(4) or None,
                    }
                )
                continue

            if url_match and not prefix_match:
                regex_pat = url_match.group(2)
                raw_view = url_match.group(3).strip().strip("'\"")
                if raw_view.startswith("include("):
                    continue
                if raw_view in imported_symbols:
                    full_view = imported_symbols[raw_view]
                elif current_prefix and "." not in raw_view and not raw_view.endswith("()"):
                    full_view = f"{current_prefix}.{raw_view}"
                else:
                    full_view = raw_view
                name_match = re.search(r"name\s*=\s*(['\"])([^'\"]+)\1", code)
                routes.append(
                    {
                        "file_path": rel,
                        "line": idx,
                        "pattern": regex_pat,
                        "view": full_view,
                        "name": name_match.group(2) if name_match else None,
                    }
                )

    return {
        "url_files_count": len(url_files),
        "url_files": url_files,
        "includes_count": len(includes),
        "includes": includes,
        "routes_count": len(routes),
        "routes": routes,
    }


def _resolve_dotted_symbol_file(
    dotted: str,
    url_file_rel: str,
    all_py_set: set[str],
) -> tuple[str | None, str | None]:
    """Resolve `module.func` or bare `func` to `(rel_py_path, func_name)` inside repo."""
    if not dotted or dotted.endswith("()") or dotted.startswith("django."):
        return None, None

    if "." not in dotted:
        sibling = (Path(url_file_rel).parent / "views.py").as_posix()
        return (sibling, dotted) if sibling in all_py_set else (None, dotted)

    mod_path, func_name = dotted.rsplit(".", 1)
    parts = mod_path.split(".")
    candidates: list[str] = []
    for start in range(min(2, len(parts))):
        sub = "/".join(parts[start:])
        if not sub:
            continue
        candidates.extend(
            [
                f"{sub}.py",
                f"app/{sub}.py",
                f"lib/{sub}.py",
                f"{sub}/__init__.py",
                f"app/{sub}/__init__.py",
                f"lib/{sub}/__init__.py",
            ]
        )
    for cand in candidates:
        if cand in all_py_set:
            return cand, func_name
    return None, func_name


_DEF_RE = re.compile(r"^def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_TOP_CLASS_OR_DEF_RE = re.compile(r"^(?:def|class)\s+")
_AUTH_DECORATOR_KEYWORDS = (
    "login_required",
    "permission_required",
    "staff_member_required",
    "user_passes_test",
    "superuser",
)


def _inspect_view_function(lines: list[str], func_name: str) -> dict[str, Any] | None:
    """Locate top-level `def func_name(` and inspect preceding decorators and lightweight body flags."""
    def_idx: int | None = None
    for i, line in enumerate(lines):
        m = _DEF_RE.match(line)
        if m and m.group(1) == func_name:
            def_idx = i
            break
    if def_idx is None:
        return None

    decorators: list[str] = []
    cursor = def_idx - 1
    while cursor >= 0:
        s = lines[cursor].strip()
        if s.startswith("@"):
            decorators.append(s)
            cursor -= 1
        elif s == "" or s.startswith("#"):
            cursor -= 1
        else:
            break
    decorators.reverse()

    end_idx = def_idx + 1
    while end_idx < len(lines):
        if _TOP_CLASS_OR_DEF_RE.match(lines[end_idx]) or lines[end_idx].startswith("@"):
            break
        end_idx += 1

    body_text = "\n".join(lines[def_idx:end_idx])
    has_auth_decorator = any(
        any(kw in dec for kw in _AUTH_DECORATOR_KEYWORDS)
        for dec in decorators
    )
    has_csrf_exempt = any("csrf_exempt" in dec for dec in decorators)

    body_flags: list[str] = []
    if re.search(r"\.method\s*[!=]=\s*['\"]POST['\"]", body_text):
        body_flags.append("checks_post_method")
    if ".FILES" in body_text:
        body_flags.append("uses_files")
    if re.search(r"\bos\.(?:system|popen)|subprocess\.", body_text):
        body_flags.append("uses_os_cmd")
    if re.search(r"\.(?:execute|raw|extra)\s*\(", body_text):
        body_flags.append("uses_raw_sql")
    if ".delete()" in body_text:
        body_flags.append("uses_delete")
    if "HttpResponseRedirect" in body_text:
        body_flags.append("uses_redirect")

    return {
        "line": def_idx + 1,
        "end_line": end_idx,
        "decorators": decorators,
        "has_auth_decorator": has_auth_decorator,
        "has_csrf_exempt": has_csrf_exempt,
        "flags": body_flags,
    }


def _collect_tuple_strings(lines: list[str], var_name: str) -> list[str]:
    """Extract active string items from a Python tuple/list assignment, ignoring commented lines."""
    items: list[str] = []
    start_re = re.compile(rf"^\s*{re.escape(var_name)}\s*=\s*[\(\[]")
    in_block = False
    for raw in lines:
        code = raw.split("#", 1)[0].strip()
        if not in_block:
            if start_re.match(code):
                in_block = True
                if code.endswith((")", "]")) and len(code) > len(var_name) + 2:
                    items.extend(re.findall(r"['\"]([^'\"]+)['\"]", code))
                    in_block = False
            continue
        if code:
            items.extend(re.findall(r"['\"]([^'\"]+)['\"]", code))
        if ")" in code or "]" in code:
            break
    return items


def _collect_xmlrpc_methods(
    lines: list[str],
    all_py_set: set[str],
) -> list[dict[str, Any]]:
    methods: list[dict[str, Any]] = []
    start_re = re.compile(r"^\s*XMLRPC_METHODS\s*=\s*[\(\[]")
    pair_re = re.compile(r"\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]\s*\)")
    in_block = False
    for idx, raw in enumerate(lines, start=1):
        code = raw.split("#", 1)[0].strip()
        if not in_block:
            if start_re.match(code):
                in_block = True
            continue
        for dotted, rpc_name in pair_re.findall(code):
            fpath, fn = _resolve_dotted_symbol_file(dotted, "urls.py", all_py_set)
            methods.append(
                {
                    "rpc_name": rpc_name,
                    "handler": dotted,
                    "file_path": fpath,
                    "function": fn,
                    "settings_line": idx,
                }
            )
        if code.startswith(")"):
            break
    return methods


def inspect_django_attack_surface(
    workspace: RepoWorkspace,
    path: str = ".",
    only_unprotected: bool = False,
) -> dict[str, Any]:
    """Build a Django security baseline (settings, middleware, XML-RPC) and route->view->decorator map."""
    py_files, _ = workspace.iter_files(subpath=path, include_vendor=False, extensions={".py"})
    all_py_set = set(py_files)

    # 1. Settings security baseline
    settings_baselines: list[dict[str, Any]] = []
    xmlrpc_methods: list[dict[str, Any]] = []
    for rel in py_files:
        if Path(rel).name != "settings.py":
            continue
        try:
            lines, _, _ = workspace.read_lines(rel)
        except (ValueError, OSError):
            continue

        middlewares = _collect_tuple_strings(lines, "MIDDLEWARE_CLASSES") or _collect_tuple_strings(
            lines, "MIDDLEWARE"
        )
        auth_backends = _collect_tuple_strings(lines, "AUTHENTICATION_BACKENDS")
        debug_line = next((i + 1 for i, l in enumerate(lines) if re.match(r"^\s*DEBUG\s*=\s*True\b", l)), None)
        xmlrpc_debug_line = next(
            (i + 1 for i, l in enumerate(lines) if re.match(r"^\s*XMLRPC_DEBUG\s*=\s*True\b", l)), None
        )
        secret_line = next(
            (i + 1 for i, l in enumerate(lines) if re.match(r"^\s*SECRET_KEY\s*=\s*['\"][^'\"]+['\"]", l)),
            None,
        )
        db_pw_line = next(
            (i + 1 for i, l in enumerate(lines) if re.search(r"['\"]PASSWORD['\"]\s*:\s*['\"][^'\"]+['\"]", l)),
            None,
        )
        rpc_list = _collect_xmlrpc_methods(lines, all_py_set)
        xmlrpc_methods.extend(rpc_list)

        settings_baselines.append(
            {
                "file_path": rel,
                "debug_true_line": debug_line,
                "xmlrpc_debug_true_line": xmlrpc_debug_line,
                "hardcoded_secret_key_line": secret_line,
                "hardcoded_db_password_line": db_pw_line,
                "middlewares": middlewares,
                "has_csrf_middleware": any("CsrfViewMiddleware" in m for m in middlewares),
                "authentication_backends": auth_backends,
                "xmlrpc_methods_count": len(rpc_list),
            }
        )

    # 2. Route -> View -> Decorator resolution
    route_data = extract_django_routes(workspace, path=path)
    file_cache: dict[str, list[str]] = {}
    route_views: list[dict[str, Any]] = []
    resolved_count = 0
    unprotected_count = 0

    for r in route_data["routes"]:
        view_file, func_name = _resolve_dotted_symbol_file(r["view"], r["file_path"], all_py_set)
        view_info: dict[str, Any] | None = None
        if view_file and func_name:
            if view_file not in file_cache:
                try:
                    file_cache[view_file] = workspace.read_lines(view_file)[0]
                except (ValueError, OSError):
                    file_cache[view_file] = []
            if file_cache[view_file]:
                view_info = _inspect_view_function(file_cache[view_file], func_name)

        if view_info is not None:
            resolved_count += 1
            if not view_info["has_auth_decorator"]:
                unprotected_count += 1
            if only_unprotected and view_info["has_auth_decorator"]:
                continue
        elif only_unprotected:
            continue

        entry: dict[str, Any] = {
            "url": f"{r['file_path']}:{r['line']}",
            "pattern": r["pattern"],
            "view": r["view"],
        }
        if view_file and view_info is not None:
            entry["target"] = f"{view_file}:{view_info['line']}-{view_info['end_line']}"
            entry["has_auth"] = view_info["has_auth_decorator"]
            if view_info["decorators"]:
                entry["decorators"] = view_info["decorators"]
            if view_info["has_csrf_exempt"]:
                entry["csrf_exempt"] = True
            if view_info["flags"]:
                entry["flags"] = view_info["flags"]
        route_views.append(entry)

    return {
        "settings_baselines": settings_baselines,
        "xmlrpc_methods": xmlrpc_methods,
        "includes_count": len(route_data["includes"]),
        "total_routes": route_data["routes_count"],
        "resolved_views": resolved_count,
        "unprotected_views_count": unprotected_count,
        "returned_routes": len(route_views),
        "route_views": route_views,
    }
