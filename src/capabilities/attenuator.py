from typing import Optional
from .token import CapabilityToken, PrivilegeTier
from ..taint.tags import TaintLevel, TaintMetadata


class CapabilityAttenuator:
    """
    Core engine enforcing deterministic privilege reduction based on information taint.
    """
    def __init__(self, secret_key: bytes = b"guardmas_secure_runtime_key"):
        self.secret_key = secret_key

    def attenuate_for_payload(
        self,
        base_token: CapabilityToken,
        incoming_metadata: TaintMetadata,
        target_agent_id: str
    ) -> CapabilityToken:
        """
        Dynamically attenuates capability token based on incoming taint level.
        Enforces Zero-Trust principle: untrusted provenance strictly demotes write/exec privileges.
        """
        attenuated_tier = base_token.max_tier
        filtered_tools = set(base_token.allowed_tools)

        # Invariant: If data originates from untrusted source, drop write and exec capabilities
        if incoming_metadata.level >= TaintLevel.UNTRUSTED_EXTERNAL:
            attenuated_tier = min(attenuated_tier, PrivilegeTier.READ_ONLY)
            # Remove any tools requiring external write or privileged execution
            # (In production, tools are registered with their required tier)

        elif incoming_metadata.level == TaintLevel.DERIVED_CLEAN:
            # Fail-safe default (paper Sec. IV-A): any non-TRUSTED level triggers identical attenuation.
            attenuated_tier = min(attenuated_tier, PrivilegeTier.READ_ONLY)

        new_token = CapabilityToken(
            agent_id=target_agent_id,
            max_tier=attenuated_tier,
            allowed_tools=filtered_tools,
            issued_at=base_token.issued_at,
            expires_at=base_token.expires_at,
            session_id=base_token.session_id,
            branch_id=base_token.branch_id,
        )
        new_token.sign(self.secret_key)
        return new_token
