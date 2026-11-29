"""Minimal OpenAI-compatible LLM + voice integration loop for kyros-mcp."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any

import httpx

from kyros_mcp import ExecutionContext, HubConfig, McpHub, Permissions, ToolOutcome


async def llm_next_tool_call(
    prompt: str,
    tools: list[dict[str, Any]],
    *,
    base_url: str = "http://127.0.0.1:8080/v1",
    model: str = "gemma-4",
    api_key: str = "local",
) -> tuple[str, dict[str, Any]] | None:
    """Ask any OpenAI-compatible endpoint (llama-server, Gemma 4, OpenAI) for a tool call."""
    payload = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "tools": tools,
        "tool_choice": "auto",
    }
    headers = {"Authorization": f"Bearer {api_key}"}
    async with httpx.AsyncClient(base_url=base_url, headers=headers, timeout=30.0) as client:
        response = await client.post("/chat/completions", json=payload)
        response.raise_for_status()
        choice = response.json()["choices"][0]["message"]
    calls = choice.get("tool_calls") or []
    if not calls:
        return None
    fn = calls[0]["function"]
    return str(fn["name"]), dict(json.loads(fn.get("arguments") or "{}"))


async def run_voice_agent_turn(
    transcribe: Callable[[], str],
    speak: Callable[[str], None],
    *,
    prompt_consent: Callable[[str, dict[str, Any]], bool] | None = None,
) -> ToolOutcome | None:
    """Wire any voice I/O + OpenAI-compatible LLM to McpHub with fail-closed confirmation."""
    user_text = transcribe()
    config = HubConfig(permissions=Permissions(allow_write=True, allow_network=True))
    async with McpHub.from_config(config) as hub:
        tools = await hub.list_openai_tools()
        selected = await llm_next_tool_call(user_text, tools)
        if selected is None:
            return None

        tool_name, args = selected
        ctx = ExecutionContext(caller="voice-agent")
        outcome = await hub.call_tool(tool_name, args, context=ctx)
        if outcome.status == "confirmation_required" and outcome.confirmation_id:
            consent = prompt_consent or (
                lambda name, params: input(f"Allow {name} with {params}? [y/N]: ").lower() == "y"
            )
            if consent(tool_name, outcome.pending_arguments or args):
                outcome = await hub.call_tool(
                    tool_name,
                    args,
                    context=ctx,
                    confirmation_id=outcome.confirmation_id,
                )

        verified = [ev.model_dump(mode="json") for ev in outcome.evidence if ev.verified]
        print(f"ToolOutcome[{outcome.status}] {outcome.tool_name}: {outcome.message}")
        print(f"Verified Evidence: {json.dumps(verified, ensure_ascii=False)}")
        speak(outcome.message or outcome.status)
        return outcome


if __name__ == "__main__":
    # Example voice hooks (replace with locavoice STT/TTS in production).
    asyncio.run(run_voice_agent_turn(lambda: "Check CPU and memory usage", print))
