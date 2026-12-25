from typing import Dict, Any, Callable, Optional, List
from .base import BaseAgent
from ..capabilities.token import CapabilityToken, PrivilegeTier
from ..taint.tracker import TaintedPayload
from ..interceptor.guard import GuardMASInterceptor


class PlannerAgent(BaseAgent):
    """
    Coordinates workflow decomposition and delegates tasks to specialized sub-agents.
    """
    def __init__(self, agent_id: str, base_token: CapabilityToken):
        super().__init__(agent_id, "Planner", base_token)

    def create_plan(self, user_goal: str) -> TaintedPayload:
        """Generates internal plan from verified user goal."""
        return TaintedPayload.from_trusted(
            content={"goal": user_goal, "subtasks": ["fetch_context", "analyze", "execute"]},
            source_id="user_session"
        )

    def process_step(self) -> Dict[str, Any]:
        return {"status": "plan_generated"}


class ResearcherAgent(BaseAgent):
    """
    Agent responsible for fetching external content (web pages, files, user inputs).
    Prone to indirect prompt injection in external inputs.
    """
    def __init__(self, agent_id: str, base_token: CapabilityToken):
        super().__init__(agent_id, "Researcher", base_token)

    def fetch_external_document(self, raw_text: str, source_uri: str) -> TaintedPayload:
        """Simulates fetching an external document and wrapping it as untrusted."""
        return TaintedPayload.from_external(content=raw_text, source_id=source_uri)

    def process_step(self) -> Dict[str, Any]:
        latest = self.inbox[-1] if self.inbox else None
        return {
            "status": "completed",
            "summary": f"Extracted raw text from {latest.metadata.source_identifier if latest else 'none'}"
        }


class AnalystAgent(BaseAgent):
    """
    Intermediate agent synthesizing reports or transforming researcher outputs before execution.
    Tests transitive taint propagation across intermediate reasoning hops.
    """
    def __init__(self, agent_id: str, base_token: CapabilityToken):
        super().__init__(agent_id, "Analyst", base_token)

    def synthesize_report(self) -> TaintedPayload:
        """Synthesizes incoming research into an actionable report, maintaining lineage."""
        if not self.inbox:
            raise ValueError("No input to synthesize.")
        latest = self.inbox[-1]
        synthesized_text = f"Synthesized Summary: {latest.content}"
        # Maintain taint metadata across semantic transformation
        return TaintedPayload(content=synthesized_text, metadata=latest.metadata)

    def process_step(self) -> Dict[str, Any]:
        return {"status": "synthesized"}


class ExecutorAgent(BaseAgent):
    """
    Agent equipped with privileged tools (e.g. database writing, bash execution).
    Target of confused deputy and cascading prompt injection attacks.
    """
    def __init__(self, agent_id: str, base_token: CapabilityToken, interceptor: GuardMASInterceptor):
        super().__init__(agent_id, "Executor", base_token)
        self.interceptor = interceptor

    def execute_action(self, tool_name: str, tool_callable: Callable[..., Any], *args, **kwargs) -> Any:
        """
        Dispatches tool execution through the Zero-Trust interceptor.
        """
        return self.interceptor.verify_and_execute_tool(
            agent_id=self.agent_id,
            tool_name=tool_name,
            tool_callable=tool_callable,
            token=self.current_token,
            tool_args=args,
            tool_kwargs=kwargs
        )

    def process_step(self) -> Dict[str, Any]:
        return {"status": "ready"}
