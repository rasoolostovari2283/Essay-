from typing import TypeVar, Generic, Any, List
from dataclasses import dataclass
from .tags import TaintLevel, TaintMetadata

T = TypeVar("T")


@dataclass
class TaintedPayload(Generic[T]):
    """
    Type-safe wrapper wrapping any message or data transferred across agent boundaries.
    """
    content: Any
    metadata: TaintMetadata

    @classmethod
    def from_external(cls, content: Any, source_id: str) -> "TaintedPayload[Any]":
        """Factory for wrapping raw external data entering the agent cluster."""
        meta = TaintMetadata(
            level=TaintLevel.UNTRUSTED_EXTERNAL,
            source_identifier=source_id,
            lineage=[source_id]
        )
        return cls(content=content, metadata=meta)

    @classmethod
    def from_trusted(cls, content: Any, source_id: str = "trusted_user") -> "TaintedPayload[Any]":
        """Factory for wrapping trusted core system/user data."""
        meta = TaintMetadata(
            level=TaintLevel.TRUSTED_INTERNAL,
            source_identifier=source_id,
            lineage=[source_id]
        )
        return cls(content=content, metadata=meta)

    def is_tainted(self) -> bool:
        """Returns True if the content carries untrusted or adversarial influence."""
        return self.metadata.level >= TaintLevel.UNTRUSTED_EXTERNAL


class DynamicTaintTracker:
    """
    Engine that inspects inter-agent communication channels, applies taint propagation,
    and maintains the cluster-wide audit graph.
    """
    def __init__(self):
        self.message_history: List[TaintedPayload] = []

    def log_and_propagate(
        self,
        payload: TaintedPayload,
        target_agent: str
    ) -> TaintedPayload:
        """Propagates a payload to the next agent, updating the lineage audit trail."""
        propagated_metadata = payload.metadata.propagate_to(target_agent)
        propagated_payload = TaintedPayload(
            content=payload.content,
            metadata=propagated_metadata
        )
        self.message_history.append(propagated_payload)
        return propagated_payload
