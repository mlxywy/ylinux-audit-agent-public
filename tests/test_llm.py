"""Wire-protocol checks with httpx MockTransport; no external API calls."""

import json

import httpx
import pytest

from sec_agent.llm import LLMError, OpenAICompatClient


def test_tool_schema_arguments_and_tool_result_roundtrip():
    requests = []

    def handler(request):
        payload = json.loads(request.content)
        requests.append(payload)
        assert request.url.path == "/v1/chat/completions"
        assert payload["tool_choice"] == "auto"
        assert payload["tools"][0]["function"]["name"] == "read_file"
        if len(requests) == 1:
            return httpx.Response(200, json={
                "choices": [{"message": {"content": None, "tool_calls": [{
                    "id": "read-1", "type": "function", "function": {
                        "name": "read_file", "arguments": '{"path":"settings.py","start_line":1}',
                    },
                }]}, "finish_reason": "tool_calls"}],
                "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
            })
        assert payload["messages"][-1]["role"] == "tool"
        assert payload["messages"][-1]["tool_call_id"] == "read-1"
        return httpx.Response(200, json={
            "choices": [{"message": {"content": "Observed tool result."}, "finish_reason": "stop"}],
        })

    with OpenAICompatClient(api_key="test", base_url="https://test.invalid/v1", model="test") as client:
        client._client.close()
        client._client = httpx.Client(transport=httpx.MockTransport(handler))
        tools = [{"type": "function", "function": {
            "name": "read_file", "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
        }}]
        messages = [{"role": "user", "content": "Inspect configuration."}]
        response = client.chat_completion(messages, tools)
        call = response.tool_calls[0]
        assert call.name == "read_file"
        assert call.arguments == {"path": "settings.py", "start_line": 1}
        assert response.usage["total_tokens"] == 18
        messages.extend([
            {"role": "assistant", "content": None, "tool_calls": [{
                "id": call.id, "type": "function", "function": {"name": call.name, "arguments": call.raw_arguments},
            }]},
            {"role": "tool", "tool_call_id": call.id, "content": '{"ok":true}'},
        ])
        assert client.chat_completion(messages, tools).content == "Observed tool result."
        assert len(requests) == 2


def test_provider_rejection_becomes_llm_error():
    with OpenAICompatClient(api_key="test", base_url="https://test.invalid/v1", model="test") as client:
        client._client.close()
        client._client = httpx.Client(transport=httpx.MockTransport(
            lambda request: httpx.Response(401, json={"error": "invalid credentials"}),
        ))
        with pytest.raises(LLMError, match="HTTP 401"):
            client.chat_completion([{"role": "user", "content": "test"}], [])
