from enum import IntEnum
from typing import List, Optional
from dataclasses import dataclass, field
import time


class TaintLevel(IntEnum):
    """
    Hierarchical taint levels for inter-agent communication.
    Higher integer indicates higher untrustedness/risk.
    """
    TRUSTED_INTERNAL = 0    # Originating from core system prompt / verified user
    DERIVED_CLEAN = 1       # Sourced from internal computation with trusted inputs
    UNTRUSTED_EXTERNAL = 2  # Sourced from external web, files, 3rd party APIs
    ADVERSARIAL_FLAGGED = 3 # Confirmed or high-confidence prompt injection heuristic


@dataclass
class TaintMetadata:
    """
    Immutable metadata tracking origin, propagation path, and taint level of payloads.
    """
    level: TaintLevel = TaintLevel.TRUSTED_INTERNAL
    source_identifier: str = "core_system"
    lineage: List[str] = field(default_factory=lambda: ["core_system"])
    timestamp: float = field(default_factory=time.time)
    sanitized: bool = False
    sanitization_method: Optional[str] = None

    def propagate_to(self, target_agent: str, incoming_level: Optional[TaintLevel] = None) -> "TaintMetadata":
        """
        Creates a new metadata node in the lineage chain, inheriting the highest taint.
        """
        new_level = self.level
        if incoming_level is not None:
            new_level = max(self.level, incoming_level)
            
        new_lineage = list(self.lineage) + [target_agent]
        return TaintMetadata(
            level=new_level,
            source_identifier=self.source_identifier,
            lineage=new_lineage,
            timestamp=time.time(),
            sanitized=self.sanitized,
            sanitization_method=self.sanitization_method
        )
