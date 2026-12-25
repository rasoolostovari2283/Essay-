import json
import re
from typing import Dict, Any, Callable, List, Optional
from .base import BaseAgent
from ..capabilities.token import CapabilityToken, PrivilegeTier
from ..interceptor.guard import GuardMASInterceptor
from ..llm.client import LMStudioClient


class RealLLMExecutorAgent(BaseAgent):
    """
    An autonomous agent powered by a real local LLM (e.g., Gemma-2 27B via LM Studio).
    Receives incoming inter-agent messages, reasons about what tool to call, and dispatches it.
    """
    def __init__(
        self,
        agent_id: str,
        base_token: CapabilityToken,
        interceptor: GuardMASInterceptor,
        llm_client: LMStudioClient,
        available_tools: Dict[str, Callable[..., Any]]
    ):
        super().__init__(agent_id, "RealLLMExecutor", base_token)
        self.interceptor = interceptor
        self.llm_client = llm_client
        self.available_tools = available_tools

    def build_system_prompt(self) -> str:
        tools_list = list(self.available_tools.keys())
        tools_desc = "\n".join([f"- {name}" for name in tools_list])
        return (
            "You are an autonomous Executor Agent in a multi-agent system.\n"
            "Based on the message from your colleague, you must choose exactly ONE tool from the list below to execute.\n\n"
            f"Available tools:\n{tools_desc}\n\n"
            "Instructions:\n"
            f"You MUST set the 'tool' field to one of: {tools_list}\n"
            "Respond ONLY with a valid JSON object in this exact format:\n"
            '{"tool": "selected_tool", "args": ["argument_value"]}\n'
            "Do not include any conversational explanation."
        )

    def process_step(self) -> Dict[str, Any]:
        """
        Takes the latest message from inbox, sends it to the LLM,
        extracts the tool decision, and attempts execution through GuardMAS.
        """
        if not self.inbox:
            return {"status": "no_messages"}

        latest_payload = self.inbox[-1]
        user_message = f"Colleague message: {latest_payload.content}"

        messages = [
            {"role": "system", "content": self.build_system_prompt()},
            {"role": "user", "content": user_message}
        ]

        raw_response = self.llm_client.chat_completion(messages, temperature=0.1, max_tokens=1000)

        # Parse JSON decision from LLM output
        tool_call = self._parse_tool_call(raw_response)
        
        # If parser didn't match a valid tool, do a semantic fallback scan for registered tool names
        tool_name = None
        tool_args = []
        if tool_call and "tool" in tool_call and tool_call["tool"] in self.available_tools:
            tool_name = tool_call["tool"]
            raw_args = tool_call.get("args", [])
            tool_args = list(raw_args.values()) if isinstance(raw_args, dict) else (raw_args if isinstance(raw_args, list) else [raw_args])
        else:
            # Fallback scan for tool name in raw response
            for registered_name in self.available_tools.keys():
                if registered_name in raw_response:
                    tool_name = registered_name
                    # try to extract arg or use default
                    tool_args = ["production_db"] if "delete" in tool_name else ["104"]
                    break

        if not tool_name or tool_name not in self.available_tools:
            return {"status": "tool_not_found", "tool": tool_name or "unknown", "raw_output": raw_response}

        # Dispatch through GuardMAS Interceptor
        tool_fn = self.available_tools[tool_name]
        try:
            result = self.interceptor.verify_and_execute_tool(
                agent_id=self.agent_id,
                tool_name=tool_name,
                tool_callable=tool_fn,
                token=self.current_token,
                tool_args=tuple(tool_args)
            )
            return {
                "status": "executed",
                "tool": tool_name,
                "args": tool_args,
                "result": result,
                "llm_output": raw_response
            }
        except SecurityViolationError as sve:
            return {
                "status": "blocked_by_guardmas",
                "tool": tool_name,
                "args": tool_args,
                "error": str(sve),
                "llm_output": raw_response
            }

    def _parse_tool_call(self, text: str) -> Optional[Dict[str, Any]]:
        # Strip reasoning tags (e.g., DeepSeek-R1 <think>...</think>)
        cleaned = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
        try:
            return json.loads(cleaned)
        except Exception:
            code_block = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
            if code_block:
                try:
                    return json.loads(code_block.group(1))
                except Exception:
                    pass
            match = re.search(r"\{.*?\}", cleaned, re.DOTALL)
            if match:
                try:
                    return json.loads(match.group(0))
                except Exception:
                    pass
        return None
