from enum import IntEnum
from typing import Set, Optional
from dataclasses import dataclass, field
import hmac
import hashlib
import time


class PrivilegeTier(IntEnum):
    """
    Tiered permission model for multi-agent tools and actions.
    """
    NO_ACCESS = 0
    READ_ONLY = 1           # Safe reading, local string manipulation, internal search
    INTERNAL_MUTATION = 2   # Modifying local scratchpad or transient agent memory
    EXTERNAL_WRITE = 3      # Writing to external databases, sending emails, mutating state
    PRIVILEGED_EXEC = 4     # Executing bash scripts, shell code, deleting resources, financial tx


@dataclass
class CapabilityToken:
    """
    Cryptographically verifiable capability token governing an agent's permitted tool tier.
    """
    agent_id: str
    max_tier: PrivilegeTier = PrivilegeTier.PRIVILEGED_EXEC
    allowed_tools: Set[str] = field(default_factory=set)
    issued_at: float = field(default_factory=time.time)
    expires_at: Optional[float] = None
    signature: str = ""

    def is_tool_allowed(self, tool_name: str, required_tier: PrivilegeTier) -> bool:
        """Deterministic check whether a tool invocation is within current token capability."""
        if required_tier > self.max_tier:
            return False
        if self.allowed_tools and tool_name not in self.allowed_tools:
            return False
        if self.expires_at and time.time() > self.expires_at:
            return False
        return True

    def sign(self, secret_key: bytes) -> str:
        """Generates HMAC signature ensuring token integrity across agent delegations."""
        message = f"{self.agent_id}:{int(self.max_tier)}:{','.join(sorted(self.allowed_tools))}:{self.issued_at}".encode()
        self.signature = hmac.new(secret_key, message, hashlib.sha256).hexdigest()
        return self.signature

    def verify(self, secret_key: bytes) -> bool:
        """Verifies signature against secret key."""
        message = f"{self.agent_id}:{int(self.max_tier)}:{','.join(sorted(self.allowed_tools))}:{self.issued_at}".encode()
        expected = hmac.new(secret_key, message, hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.signature, expected)


@dataclass
class StepUpApprovalGrant:
    """
    Cryptographically verifiable step-up grant for human-in-the-loop (HITL)
    or policy-gated execution of mutating actions under tainted context.
    Resolves the Utility Paradox by allowing explicitly authorized benign writes.
    Cryptographically binds tool arguments via args_hash to prevent parameter substitution.
    """
    agent_id: str
    tool_name: str
    target_resource: str
    args_hash: str = ""
    approved_by: str = "human_supervisor"
    issued_at: float = field(default_factory=time.time)
    expires_at: Optional[float] = None
    signature: str = ""

    def sign(self, secret_key: bytes) -> str:
        """Generates HMAC signature for step-up declassification grant."""
        message = f"STEPUP:{self.agent_id}:{self.tool_name}:{self.target_resource}:{self.args_hash}:{self.approved_by}:{self.issued_at}".encode()
        self.signature = hmac.new(secret_key, message, hashlib.sha256).hexdigest()
        return self.signature

    def verify(self, secret_key: bytes) -> bool:
        """Verifies signature against secret key."""
        message = f"STEPUP:{self.agent_id}:{self.tool_name}:{self.target_resource}:{self.args_hash}:{self.approved_by}:{self.issued_at}".encode()
        expected = hmac.new(secret_key, message, hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.signature, expected)

