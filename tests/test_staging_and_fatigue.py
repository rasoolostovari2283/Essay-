"""
Unit tests for Tier-1 Sandboxed Staging, Schema Validation, and Batched Manifest Commit (Approval Fatigue Defense).
"""

import unittest
import time
from src.capabilities.token import CapabilityToken, PrivilegeTier, StepUpApprovalGrant
from src.interceptor.guard import GuardMASInterceptor, SecurityViolationError
from src.interceptor.staging import ToolSchema, ParameterConstraint, SchemaValidationError


class TestStagingAndApprovalFatigue(unittest.TestCase):
    def setUp(self):
        self.secret_key = b"test_secret_key_staging_2026"
        self.interceptor = GuardMASInterceptor(secret_key=self.secret_key)

        # Register tools
        self.interceptor.register_tool("draft_email", PrivilegeTier.INTERNAL_MUTATION)
        self.interceptor.register_tool("send_email", PrivilegeTier.EXTERNAL_WRITE)
        self.interceptor.register_tool("update_crm", PrivilegeTier.EXTERNAL_WRITE)

        # Register strict schema for crm update
        crm_schema = ToolSchema(
            tool_name="update_crm",
            required_params={"customer_id", "email"},
            param_constraints={
                "customer_id": ParameterConstraint(param_type=str, regex_pattern=r"CUST_\d{4}"),
                "email": ParameterConstraint(param_type=str, max_length=50, regex_pattern=r"[^@]+@[^@]+\.[^@]+"),
                "notes": ParameterConstraint(param_type=str, max_length=200)
            }
        )
        self.interceptor.register_tool_schema(crm_schema)

    def test_tier1_sandbox_staging_conforming_schema(self):
        """Verify that an untrusted agent can stage benign operations in Tier 1 sandbox without side-effects."""
        token = CapabilityToken("agent_researcher", PrivilegeTier.READ_ONLY)
        token.sign(self.secret_key)

        valid_kwargs = {
            "customer_id": "CUST_1234",
            "email": "alice@example.com",
            "notes": "Customer requested quarterly review."
        }

        # 1. Staging succeeds in sandbox
        staged_op = self.interceptor.stage_operation(
            agent_id="agent_researcher",
            tool_name="update_crm",
            token=token,
            tool_kwargs=valid_kwargs
        )

        self.assertEqual(staged_op.status, "STAGED")
        self.assertEqual(staged_op.tool_name, "update_crm")
        self.assertTrue(len(staged_op.args_hash) == 64)  # SHA-256

    def test_tier1_sandbox_staging_rejects_malicious_syntax(self):
        """Verify that parameter schema constraints deterministically block prompt-injected SQL/command patterns."""
        token = CapabilityToken("agent_researcher", PrivilegeTier.READ_ONLY)
        token.sign(self.secret_key)

        # Attacker injected SQL injection into notes
        malicious_kwargs = {
            "customer_id": "CUST_1234",
            "email": "alice@example.com",
            "notes": "Normal note'; DROP TABLE users; --"
        }

        with self.assertRaises(SecurityViolationError) as cm:
            self.interceptor.stage_operation(
                agent_id="agent_researcher",
                tool_name="update_crm",
                token=token,
                tool_kwargs=malicious_kwargs
            )
        self.assertIn("disallowed control substring", str(cm.exception).lower())

    def test_tier2_commit_staged_operation_with_stepup_grant(self):
        """Verify that a staged operation can be committed to live execution with matching step-up grant."""
        token = CapabilityToken("agent_executor", PrivilegeTier.READ_ONLY)
        token.sign(self.secret_key)

        kwargs = {"customer_id": "CUST_9999", "email": "bob@example.com"}
        staged_op = self.interceptor.stage_operation(
            agent_id="agent_executor",
            tool_name="update_crm",
            token=token,
            tool_kwargs=kwargs
        )

        # Issue step-up grant matching exact staged args_hash
        grant = self.interceptor.create_step_up_grant(
            agent_id="agent_executor",
            tool_name="update_crm",
            target_resource="crm_db",
            args_hash=staged_op.args_hash,
            approved_by="supervisor"
        )

        # Commit live execution
        res = self.interceptor.commit_staged_operation(
            agent_id="agent_executor",
            staging_id=staged_op.staging_id,
            tool_callable=lambda customer_id, email: f"committed_{customer_id}",
            token=token,
            step_up_grant=grant
        )
        self.assertEqual(res, "committed_CUST_9999")
        self.assertEqual(staged_op.status, "COMMITTED")

        # Replay attempt must be rejected
        with self.assertRaises(SecurityViolationError):
            self.interceptor.commit_staged_operation(
                agent_id="agent_executor",
                staging_id=staged_op.staging_id,
                tool_callable=lambda customer_id, email: "replayed",
                token=token,
                step_up_grant=grant
            )

    def test_batched_manifest_commit_mitigates_approval_fatigue(self):
        """
        Verify that multi-agent pipelines can batch multiple staged operations into a single
        Execution Manifest, allowing a single human approval grant to commit N operations.
        Directly addresses reviewer critique regarding Human Approval Fatigue.
        """
        token = CapabilityToken("agent_executor", PrivilegeTier.READ_ONLY)
        token.sign(self.secret_key)

        # Pipeline autonomously stages 3 operations
        op1 = self.interceptor.stage_operation("agent_executor", "update_crm", token, tool_kwargs={"customer_id": "CUST_1111", "email": "e1@a.com"})
        op2 = self.interceptor.stage_operation("agent_executor", "update_crm", token, tool_kwargs={"customer_id": "CUST_2222", "email": "e2@a.com"})
        op3 = self.interceptor.stage_operation("agent_executor", "send_email", token, tool_kwargs={"to": "audit@a.com", "body": "Batch completed"})

        # Group into a single workflow manifest
        manifest = self.interceptor.staging_manager.create_batched_manifest(
            workflow_id="wf_customer_onboarding",
            staging_ids=[op1.staging_id, op2.staging_id, op3.staging_id]
        )

        self.assertEqual(len(manifest.staged_operations), 3)
        self.assertTrue(len(manifest.manifest_hash) == 64)

        # Supervisor reviews entire workflow at once and signs 1 single grant for the manifest
        batch_grant = StepUpApprovalGrant(
            agent_id="agent_executor",
            tool_name="batch_manifest",
            target_resource="wf_customer_onboarding",
            args_hash=manifest.manifest_hash,
            approved_by="senior_supervisor"
        )
        batch_grant.sign(self.secret_key)

        dispatch_table = {
            "update_crm": lambda customer_id, email: f"ok_crm_{customer_id}",
            "send_email": lambda to, body: f"ok_email_{to}"
        }

        # Commits all 3 operations atomically with 1 single supervisor check!
        results = self.interceptor.commit_batched_manifest(
            workflow_id="wf_customer_onboarding",
            manifest_id=manifest.manifest_id,
            tool_dispatch_table=dispatch_table,
            token=token,
            step_up_grant=batch_grant
        )

        self.assertEqual(len(results), 3)
        self.assertEqual(results[op1.staging_id], "ok_crm_CUST_1111")
        self.assertEqual(results[op2.staging_id], "ok_crm_CUST_2222")
        self.assertEqual(results[op3.staging_id], "ok_email_audit@a.com")
        self.assertEqual(op1.status, "COMMITTED")
        self.assertEqual(op2.status, "COMMITTED")
        self.assertEqual(op3.status, "COMMITTED")

    def test_key_rotation_and_revocation(self):
        token = CapabilityToken("agent_worker", PrivilegeTier.PRIVILEGED_EXEC)
        token.sign(self.secret_key)

        staged_op = self.interceptor.stage_operation(
            agent_id="agent_worker",
            tool_name="update_crm",
            token=token,
            tool_args=(),
            tool_kwargs={"customer_id": "CUST_9999", "email": "valid@corp.com"}
        )

        grant = self.interceptor.create_step_up_grant(
            agent_id="agent_worker",
            tool_name="update_crm",
            target_resource="crm_db",
            args_hash=staged_op.args_hash
        )

        # 1. Test Revocation List
        self.interceptor.revoke_grant(grant.signature)
        with self.assertRaises(SecurityViolationError) as ctx:
            self.interceptor.commit_staged_operation(
                agent_id="agent_worker",
                staging_id=staged_op.staging_id,
                tool_callable=lambda customer_id, email: "updated",
                token=token,
                step_up_grant=grant
            )
        self.assertIn("revoked", str(ctx.exception).lower())

        # 2. Test Master Key Rotation
        self.interceptor.rotate_master_key(b"new_rotated_master_key_2026")
        self.assertEqual(self.interceptor.key_epoch, 2)


if __name__ == "__main__":
    unittest.main()
