from enum import IntEnum
from typing import Set, Optional
from dataclasses import dataclass, field
import hmac
import hashlib
import secrets
import time


def _lp(value: object) -> str:
    """Length-prefixed UTF-8 encoding eliminating concatenation ambiguity."""
    s = "" if value is None else str(value)
    b = s.encode("utf-8")
    return f"{len(b)}:{s}|"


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
    session_id: str = "default"
    branch_id: str = "main"
    signature: str = ""

    def is_tool_allowed(self, tool_name: str, required_tier: PrivilegeTier) -> bool:
        """Deterministic check whether a tool invocation is within current token capability."""
        if required_tier > self.max_tier:
            return False
        if self.allowed_tools and tool_name not in self.allowed_tools:
            return False
        if self.expires_at is not None and time.time() > self.expires_at:
            return False
        return True

    def _canonical_message(self) -> bytes:
        exp_str = "NONE" if self.expires_at is None else repr(float(self.expires_at))
        msg = (
            "CAP|"
            + _lp(self.session_id)
            + _lp(self.branch_id)
            + _lp(self.agent_id)
            + _lp(int(self.max_tier))
            + _lp(",".join(sorted(self.allowed_tools)))
            + _lp(repr(float(self.issued_at)))
            + _lp(exp_str)
        )
        return msg.encode("utf-8")

    def sign(self, secret_key: bytes) -> str:
        """Generates HMAC-SHA256 signature ensuring token integrity across delegations."""
        self.signature = hmac.new(secret_key, self._canonical_message(), hashlib.sha256).hexdigest()
        return self.signature

    def verify(self, secret_key: bytes) -> bool:
        """Verifies HMAC-SHA256 signature and expiration against secret key."""
        if self.expires_at is not None and time.time() > self.expires_at:
            return False
        expected = hmac.new(secret_key, self._canonical_message(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.signature, expected)


@dataclass
class StepUpApprovalGrant:
    """
    Cryptographically verifiable single-use step-up grant for human-in-the-loop (HITL)
    or policy-gated execution of mutating actions under tainted context (Theorem 2).
    Length-prefixed HMAC-SHA256 binds (session_id, branch_id, agent_id, tool_name,
    target_resource, args_hash, approved_by, issued_at, expires_at, nonce).
    """
    agent_id: str
    tool_name: str
    target_resource: str
    args_hash: str = ""
    approved_by: str = "human_supervisor"
    issued_at: float = field(default_factory=time.time)
    expires_at: Optional[float] = None
    session_id: str = "default"
    branch_id: str = "main"
    nonce: str = field(default_factory=lambda: secrets.token_hex(12))
    signature: str = ""

    def _canonical_message(self) -> bytes:
        exp_str = "NONE" if self.expires_at is None else repr(float(self.expires_at))
        msg = (
            "STEPUP|"
            + _lp(self.session_id)
            + _lp(self.branch_id)
            + _lp(self.agent_id)
            + _lp(self.tool_name)
            + _lp(self.target_resource)
            + _lp(self.args_hash)
            + _lp(self.approved_by)
            + _lp(repr(float(self.issued_at)))
            + _lp(exp_str)
            + _lp(self.nonce)
        )
        return msg.encode("utf-8")

    def sign(self, secret_key: bytes) -> str:
        """Generates HMAC-SHA256 signature binding all grant fields including bid, A_k, and exp."""
        self.signature = hmac.new(secret_key, self._canonical_message(), hashlib.sha256).hexdigest()
        return self.signature

    def verify(self, secret_key: bytes) -> bool:
        """Verifies expiration TTL and HMAC-SHA256 signature against secret key."""
        if self.expires_at is not None and time.time() > self.expires_at:
            return False
        expected = hmac.new(secret_key, self._canonical_message(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.signature, expected)

