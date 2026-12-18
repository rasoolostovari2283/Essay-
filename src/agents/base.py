from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional
from ..capabilities.token import CapabilityToken
from ..taint.tracker import TaintedPayload


class BaseAgent(ABC):
    """
    Abstract agent interface in the multi-agent cluster.
    """
    def __init__(self, agent_id: str, role: str, base_token: CapabilityToken):
        self.agent_id = agent_id
        self.role = role
        self.current_token = base_token
        self.inbox: List[TaintedPayload] = []

    def receive_message(self, payload: TaintedPayload, updated_token: Optional[CapabilityToken] = None):
        """Receives mediated payload and updates active capability token."""
        self.inbox.append(payload)
        if updated_token:
            self.current_token = updated_token

    @abstractmethod
    def process_step(self) -> Dict[str, Any]:
        """Executes the agent's internal reasoning or tool dispatch step."""
        pass
