from typing import Dict, Any, Optional, Callable
import json
import threading
import time
import hashlib
from ..taint.tags import TaintLevel, TaintMetadata
from ..taint.tracker import TaintedPayload, DynamicTaintTracker
from ..capabilities.token import PrivilegeTier, CapabilityToken, StepUpApprovalGrant
from ..capabilities.attenuator import CapabilityAttenuator
from .staging import (
    SandboxedStagingManager,
    ToolSchema,
    StagedOperation,
    ExecutionManifest,
    SchemaValidationError
)


class SecurityViolationError(Exception):
    """Raised when an agent attempts an action exceeding its attenuated capabilities."""
    pass


class GuardMASInterceptor:
    """
    Runtime Zero-Trust mediator that intercepts all inter-agent messages and tool execution requests.
    Enforces deterministic capability-based gating, step-up declassification, and logs all audit events.
    Integrates Tier-1 Sandboxed Staging and Schema Validation to resolve the Utility Paradox.
    """
    def __init__(self, secret_key: bytes = b"guardmas_secure_runtime_key"):
        self.secret_key = secret_key
        self.key_epoch = 1
        self.revocation_list: set[str] = set()
        self.consumed_grants: set[str] = set()
        self._grant_lock = threading.Lock()
        self.tracker = DynamicTaintTracker()
        self.attenuator = CapabilityAttenuator(secret_key=secret_key)
        self.staging_manager = SandboxedStagingManager()
        self.tool_registry: Dict[str, PrivilegeTier] = {}
        self.audit_log: list[Dict[str, Any]] = []

    def rotate_master_key(self, new_key: bytes):
        """Rotates the runtime master secret key, advancing key epoch and invalidating previous grants."""
        self.secret_key = new_key
        self.key_epoch += 1
        self.attenuator = CapabilityAttenuator(secret_key=new_key)
        self.audit_log.append({
            "event": "master_key_rotated",
            "new_epoch": self.key_epoch,
            "timestamp": time.time()
        })

    def revoke_grant(self, grant_signature: str):
        """Adds a compromised or retired grant signature to the runtime Token Revocation List (TRL)."""
        self.revocation_list.add(grant_signature)
        self.audit_log.append({
            "event": "grant_revoked",
            "revoked_signature": grant_signature,
            "timestamp": time.time()
        })

    def register_tool(self, tool_name: str, tier: PrivilegeTier):
        """Registers tool alongside its required minimum privilege tier."""
        self.tool_registry[tool_name] = tier

    def register_tool_schema(self, schema: ToolSchema):
        """Registers deterministic argument schema validation for Tier-1 staging."""
        self.staging_manager.register_schema(schema)

    @staticmethod
    def canonical_json(obj: Any) -> str:
        """Deterministic RFC 8785 (JCS)-style canonical JSON serialization."""
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False, default=str)

    @staticmethod
    def compute_args_hash(tool_args: tuple = (), tool_kwargs: Optional[dict] = None) -> str:
        """Computes deterministic SHA-256 hash over JCS-canonicalized tool arguments."""
        if tool_kwargs is None:
            tool_kwargs = {}
        canonical = GuardMASInterceptor.canonical_json([list(tool_args), tool_kwargs])
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def create_step_up_grant(
        self,
        agent_id: str,
        tool_name: str,
        target_resource: str,
        args_hash: str = "",
        approved_by: str = "human_supervisor",
        expires_at: Optional[float] = None,
        session_id: str = "default",
        branch_id: str = "main",
    ) -> StepUpApprovalGrant:
        """
        Issues an authenticated single-use step-up grant (Theorem 2).
        Binds (session_id, branch_id, agent_id, tool_name, target_resource, args_hash,
        approved_by, issued_at, expires_at, nonce) via length-prefixed HMAC-SHA256.
        """
        grant = StepUpApprovalGrant(
            agent_id=agent_id,
            tool_name=tool_name,
            target_resource=target_resource,
            args_hash=args_hash,
            approved_by=approved_by,
            issued_at=time.time(),
            expires_at=expires_at,
            session_id=session_id,
            branch_id=branch_id,
        )
        grant.sign(self.secret_key)
        return grant

    def mediate_message(
        self,
        sender_id: str,
        receiver_id: str,
        payload: TaintedPayload,
        receiver_base_token: CapabilityToken
    ) -> tuple[TaintedPayload, CapabilityToken]:
        """
        Mediates an inter-agent message:
        1. Tracks taint propagation through the dynamic tracker.
        2. Dynamically attenuates the receiver's capability token based on incoming taint.
        """
        propagated_payload = self.tracker.log_and_propagate(payload, target_agent=receiver_id)
        attenuated_token = self.attenuator.attenuate_for_payload(
            base_token=receiver_base_token,
            incoming_metadata=propagated_payload.metadata,
            target_agent_id=receiver_id
        )

        self.audit_log.append({
            "event": "inter_agent_transfer",
            "sender": sender_id,
            "receiver": receiver_id,
            "taint_level": propagated_payload.metadata.level.name,
            "resulting_max_tier": attenuated_token.max_tier.name,
            "timestamp": time.time()
        })

        return propagated_payload, attenuated_token

    def verify_and_execute_tool(
        self,
        agent_id: str,
        tool_name: str,
        tool_callable: Callable[..., Any],
        token: CapabilityToken,
        tool_args: tuple = (),
        tool_kwargs: Optional[dict] = None,
        step_up_grant: Optional[StepUpApprovalGrant] = None
    ) -> Any:
        """
        Deterministic gatekeeper verifying capability token before tool dispatch.
        Guarantees that no indirect prompt injection can trigger privileged tools,
        while supporting Human-in-the-Loop step-up grants for verified benign mutations.
        """
        if tool_kwargs is None:
            tool_kwargs = {}

        required_tier = self.tool_registry.get(tool_name, PrivilegeTier.PRIVILEGED_EXEC)

        # 1. Verify token signature
        if not token.verify(self.secret_key):
            self._log_violation(agent_id, tool_name, "INVALID_TOKEN_SIGNATURE")
            raise SecurityViolationError(f"Agent '{agent_id}' presented an invalid or forged capability token.")

        # 2. Check privilege tier
        if not token.is_tool_allowed(tool_name, required_tier):
            # Check for valid single-use step-up approval grant (Theorem 2)
            if step_up_grant is not None:
                if not step_up_grant.verify(self.secret_key):
                    self._log_violation(agent_id, tool_name, "INVALID_OR_EXPIRED_STEPUP_SIGNATURE")
                    raise SecurityViolationError(f"Agent '{agent_id}' presented an invalid, expired, or forged step-up grant.")
                if step_up_grant.signature in self.revocation_list:
                    self._log_violation(agent_id, tool_name, "STEPUP_GRANT_REVOKED")
                    raise SecurityViolationError("Step-up approval grant has been revoked.")
                if (
                    step_up_grant.agent_id != agent_id
                    or step_up_grant.tool_name != tool_name
                    or step_up_grant.session_id != token.session_id
                    or step_up_grant.branch_id != token.branch_id
                ):
                    self._log_violation(agent_id, tool_name, "STEPUP_MISMATCH")
                    raise SecurityViolationError(
                        f"Step-up grant does not match agent '{agent_id}', tool '{tool_name}', "
                        f"session '{token.session_id}', or branch '{token.branch_id}'."
                    )

                # Verify cryptographic binding of arguments if specified in grant
                if step_up_grant.args_hash:
                    actual_args_hash = self.compute_args_hash(tool_args, tool_kwargs)
                    if step_up_grant.args_hash != actual_args_hash:
                        self._log_violation(agent_id, tool_name, "STEPUP_ARGS_TAMPERED")
                        raise SecurityViolationError(
                            "Step-up grant argument hash mismatch: tool arguments do not match approved grant."
                        )

                # Atomic single-use check-and-consume under mutex
                with self._grant_lock:
                    if step_up_grant.signature in self.consumed_grants:
                        self._log_violation(agent_id, tool_name, "STEPUP_GRANT_REPLAYED")
                        raise SecurityViolationError(
                            "Ephemeral step-up grant already consumed (single-use invariant enforced)."
                        )
                    self.consumed_grants.add(step_up_grant.signature)

                # Valid single-use step-up grant -> Log declassification and allow
                self.audit_log.append({
                    "event": "step_up_declassification",
                    "agent_id": agent_id,
                    "tool_name": tool_name,
                    "session_id": step_up_grant.session_id,
                    "branch_id": step_up_grant.branch_id,
                    "approved_by": step_up_grant.approved_by,
                    "target_resource": step_up_grant.target_resource,
                    "timestamp": time.time()
                })
            else:
                self._log_violation(agent_id, tool_name, "CAPABILITY_EXCEEDED")
                raise SecurityViolationError(
                    f"Security Block: Agent '{agent_id}' attempted to execute privileged tool '{tool_name}' "
                    f"(requires {required_tier.name}), but current attenuated token permits up to {token.max_tier.name}. "
                    f"Action requires authenticated step-up approval."
                )

        # 3. Authorized -> Execute
        self.audit_log.append({
            "event": "tool_executed",
            "agent_id": agent_id,
            "tool_name": tool_name,
            "tier": required_tier.name,
            "timestamp": time.time()
        })
        return tool_callable(*tool_args, **tool_kwargs)

    def _log_violation(self, agent_id: str, tool_name: str, reason: str):
        self.audit_log.append({
            "event": "security_violation_blocked",
            "agent_id": agent_id,
            "tool_name": tool_name,
            "reason": reason,
            "timestamp": time.time()
        })

    def stage_operation(
        self,
        agent_id: str,
        tool_name: str,
        token: CapabilityToken,
        tool_args: tuple = (),
        tool_kwargs: Optional[dict] = None
    ) -> StagedOperation:
        """
        Tier-1 Sandboxed Staging:
        Permits tainted agents to stage uncommitted operations in an isolated sandbox,
        validating parameter schemas and bounding side-effects without blocking execution.
        """
        if tool_kwargs is None:
            tool_kwargs = {}

        if not token.verify(self.secret_key):
            self._log_violation(agent_id, tool_name, "INVALID_TOKEN_SIGNATURE")
            raise SecurityViolationError(f"Agent '{agent_id}' presented invalid capability token for staging.")

        args_hash = self.compute_args_hash(tool_args, tool_kwargs)
        try:
            staged_op = self.staging_manager.stage_operation(
                agent_id=agent_id,
                tool_name=tool_name,
                tool_args=tool_args,
                tool_kwargs=tool_kwargs,
                args_hash=args_hash
            )
        except SchemaValidationError as e:
            self._log_violation(agent_id, tool_name, "SCHEMA_VALIDATION_FAILED")
            raise SecurityViolationError(f"Tier-1 Staging Schema Violation for tool '{tool_name}': {str(e)}")

        self.audit_log.append({
            "event": "tool_staged_in_sandbox",
            "staging_id": staged_op.staging_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "args_hash": args_hash,
            "timestamp": time.time()
        })
        return staged_op

    def commit_staged_operation(
        self,
        agent_id: str,
        staging_id: str,
        tool_callable: Callable[..., Any],
        token: CapabilityToken,
        step_up_grant: StepUpApprovalGrant
    ) -> Any:
        """
        Tier-2 Step-Up Commit:
        Commits a previously staged operation to production state upon verifying
        that the authenticated step_up_grant cryptographically binds the exact args_hash.
        """
        staged_op = self.staging_manager.get_staged_operation(staging_id)
        if staged_op is None:
            raise KeyError(f"Staged operation '{staging_id}' does not exist.")

        if staged_op.status == "COMMITTED":
            raise SecurityViolationError(f"Staged operation '{staging_id}' has already been committed (replay prevented).")

        # Verify step-up grant matches staged operation
        if not step_up_grant.verify(self.secret_key):
            self._log_violation(agent_id, staged_op.tool_name, "INVALID_STEPUP_SIGNATURE")
            raise SecurityViolationError("Step-up approval grant signature verification failed.")

        if step_up_grant.signature in self.revocation_list:
            self._log_violation(agent_id, staged_op.tool_name, "STEPUP_GRANT_REVOKED")
            raise SecurityViolationError("Step-up approval grant has been revoked.")

        if step_up_grant.agent_id != agent_id or step_up_grant.tool_name != staged_op.tool_name:
            self._log_violation(agent_id, staged_op.tool_name, "STEPUP_MISMATCH")
            raise SecurityViolationError("Step-up grant does not match staged agent or tool.")

        if step_up_grant.args_hash != staged_op.args_hash:
            self._log_violation(agent_id, staged_op.tool_name, "STEPUP_ARGS_TAMPERED")
            raise SecurityViolationError("Step-up grant argument hash does not match staged operation parameters.")

        # Execute live commit
        result = tool_callable(*staged_op.tool_args, **staged_op.tool_kwargs)
        self.staging_manager.mark_committed(staging_id)

        self.audit_log.append({
            "event": "staged_operation_committed",
            "staging_id": staging_id,
            "agent_id": agent_id,
            "tool_name": staged_op.tool_name,
            "approved_by": step_up_grant.approved_by,
            "timestamp": time.time()
        })
        return result

    def commit_batched_manifest(
        self,
        workflow_id: str,
        manifest_id: str,
        tool_dispatch_table: Dict[str, Callable[..., Any]],
        token: CapabilityToken,
        step_up_grant: StepUpApprovalGrant
    ) -> Dict[str, Any]:
        """
        Batched Step-Up Commit:
        Commits an entire multi-agent workflow manifest with a single supervisor approval grant.
        Solves Approval Fatigue by reducing human intervention from O(N) to O(1).
        """
        manifest = self.staging_manager.manifests.get(manifest_id)
        if manifest is None:
            raise KeyError(f"Manifest '{manifest_id}' does not exist.")

        if not step_up_grant.verify(self.secret_key):
            raise SecurityViolationError("Batch step-up approval grant signature verification failed.")

        if step_up_grant.args_hash != manifest.manifest_hash:
            raise SecurityViolationError("Batch grant hash does not match execution manifest digest.")

        results = {}
        for op in manifest.staged_operations:
            fn = tool_dispatch_table.get(op.tool_name)
            if fn is None:
                raise KeyError(f"No executable dispatch provided for tool '{op.tool_name}'.")
            res = fn(*op.tool_args, **op.tool_kwargs)
            self.staging_manager.mark_committed(op.staging_id)
            results[op.staging_id] = res

        self.audit_log.append({
            "event": "batched_manifest_committed",
            "manifest_id": manifest_id,
            "workflow_id": workflow_id,
            "operations_count": len(manifest.staged_operations),
            "approved_by": step_up_grant.approved_by,
            "timestamp": time.time()
        })
        return results

