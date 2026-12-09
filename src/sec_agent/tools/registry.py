"""OpenAI-compatible tool registry with JSON schema export and safe dispatch."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[..., Any]

    def to_openai_schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


class ToolRegistry:
    """Stores tool definitions, exports schemas, and executes validated tool calls."""

    MAX_OUTPUT_CHARS = 28_000

    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        if spec.name in self._tools:
            raise ValueError(f"Duplicate tool name: {spec.name}")
        self._tools[spec.name] = spec

    def schemas(self) -> list[dict[str, Any]]:
        return [spec.to_openai_schema() for spec in self._tools.values()]

    def names(self) -> list[str]:
        return list(self._tools.keys())

    def execute(self, name: str, arguments: dict[str, Any]) -> str:
        """Execute a tool call and always return a JSON string suitable for a `tool` message."""
        if "__parse_error__" in arguments:
            return json.dumps(
                {"ok": False, "error": arguments["__parse_error__"]},
                ensure_ascii=False,
            )

        spec = self._tools.get(name)
        if spec is None:
            return json.dumps(
                {
                    "ok": False,
                    "error": f"Unknown tool '{name}'. Available: {self.names()}",
                },
                ensure_ascii=False,
            )

        try:
            result = spec.handler(**arguments)
            payload = json.dumps({"ok": True, "result": result}, ensure_ascii=False)
        except TypeError as exc:
            payload = json.dumps(
                {"ok": False, "error": f"Invalid arguments for '{name}': {exc}"},
                ensure_ascii=False,
            )
        except Exception as exc:  # noqa: BLE001
            payload = json.dumps(
                {"ok": False, "error": f"{type(exc).__name__}: {exc}"},
                ensure_ascii=False,
            )

        if len(payload) > self.MAX_OUTPUT_CHARS:
            truncated = payload[: self.MAX_OUTPUT_CHARS - 256]
            return json.dumps(
                {
                    "ok": True,
                    "truncated_output": True,
                    "note": "Tool output exceeded max size; narrow path/line range.",
                    "partial": truncated,
                },
                ensure_ascii=False,
            )
        return payload
