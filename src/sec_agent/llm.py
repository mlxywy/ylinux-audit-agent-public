"""OpenAI-compatible Tool Calling client with retry and structured parsing."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx


@dataclass
class ToolCall:
    """Normalized tool call emitted by an LLM."""

    id: str
    name: str
    arguments: dict[str, Any]
    raw_arguments: str = ""


@dataclass
class LLMResponse:
    """Normalized assistant turn from chat completions."""

    content: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    finish_reason: str = "stop"
    usage: dict[str, int] = field(default_factory=dict)


class LLMClient(Protocol):
    """Protocol implemented by live OpenAI-compatible client and deterministic test doubles."""

    def chat_completion(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        ...


class LLMError(RuntimeError):
    """Raised when the LLM backend fails after retries."""


def _parse_tool_arguments(raw: Any) -> tuple[dict[str, Any], str]:
    if isinstance(raw, dict):
        return raw, json.dumps(raw, ensure_ascii=False)
    if raw is None or raw == "":
        return {}, ""
    if not isinstance(raw, str):
        return {"__parse_error__": f"Unexpected argument type: {type(raw).__name__}"}, str(raw)
    try:
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return {"__parse_error__": "Tool arguments JSON must decode to an object."}, raw
        return parsed, raw
    except json.JSONDecodeError as exc:
        return {"__parse_error__": f"Invalid JSON in tool arguments: {exc}"}, raw


class OpenAICompatClient:
    """HTTP client for `/chat/completions` supporting OpenAI Tool Calling."""

    def __init__(
        self,
        api_key: str,
        base_url: str,
        model: str,
        timeout_sec: float = 120.0,
        temperature: float = 0.1,
        max_retries: int = 3,
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._timeout_sec = timeout_sec
        self._temperature = temperature
        self._max_retries = max_retries
        self._client = httpx.Client(timeout=httpx.Timeout(timeout_sec, connect=20.0))

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "OpenAICompatClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def chat_completion(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> LLMResponse:
        endpoint = f"{self._base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": self._model,
            "messages": messages,
            "temperature": self._temperature,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        last_err: Exception | None = None
        for attempt in range(self._max_retries + 1):
            try:
                resp = self._client.post(endpoint, headers=headers, json=payload)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_err = exc
                if attempt < self._max_retries:
                    time.sleep(min(2.0 ** attempt, 8.0))
                    continue
                raise LLMError(f"Network/timeout calling {endpoint}: {exc}") from exc

            if resp.status_code in {429, 500, 502, 503, 504}:
                last_err = LLMError(
                    f"HTTP {resp.status_code} from LLM endpoint: {resp.text[:300]}"
                )
                if attempt < self._max_retries:
                    retry_after = resp.headers.get("Retry-After")
                    delay = (
                        float(retry_after)
                        if retry_after and retry_after.isdigit()
                        else min(2.0 ** attempt, 8.0)
                    )
                    time.sleep(delay)
                    continue
                raise last_err

            if resp.status_code >= 400:
                # Never include auth headers in exceptions.
                raise LLMError(
                    f"LLM API rejected request (HTTP {resp.status_code}): {resp.text[:500]}"
                )

            try:
                data = resp.json()
            except ValueError as exc:
                raise LLMError(f"LLM API returned non-JSON body: {resp.text[:300]}") from exc

            choices = data.get("choices") or []
            if not choices:
                raise LLMError(f"LLM API response missing choices: {str(data)[:400]}")

            choice = choices[0]
            msg = choice.get("message") or {}
            content = msg.get("content")
            raw_calls = msg.get("tool_calls") or []
            parsed_calls: list[ToolCall] = []
            for idx, tc in enumerate(raw_calls):
                fn = tc.get("function") or {}
                args, raw_args = _parse_tool_arguments(fn.get("arguments"))
                parsed_calls.append(
                    ToolCall(
                        id=str(tc.get("id") or f"call_{idx}"),
                        name=str(fn.get("name") or ""),
                        arguments=args,
                        raw_arguments=raw_args,
                    )
                )

            usage_raw = data.get("usage") or {}
            usage = {
                "prompt_tokens": int(usage_raw.get("prompt_tokens") or 0),
                "completion_tokens": int(usage_raw.get("completion_tokens") or 0),
                "total_tokens": int(usage_raw.get("total_tokens") or 0),
            }
            return LLMResponse(
                content=content,
                tool_calls=parsed_calls,
                finish_reason=str(choice.get("finish_reason") or "stop"),
                usage=usage,
            )

        raise LLMError(f"LLM request failed after retries: {last_err}")
