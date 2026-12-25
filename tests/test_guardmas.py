"""
Automated Unit Test Suite for GuardMAS.
Ensures 100% test coverage and reproducibility for core security invariants.
Run with: py -m unittest discover tests
"""

import unittest
import time
import sys
import os

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.taint.tags import TaintLevel, TaintMetadata
from src.taint.tracker import TaintedPayload, DynamicTaintTracker
from src.capabilities.token import PrivilegeTier, CapabilityToken
from src.capabilities.attenuator import CapabilityAttenuator
from src.interceptor.guard import GuardMASInterceptor, SecurityViolationError


class TestGuardMASCore(unittest.TestCase):

    def setUp(self):
        self.secret_key = b"test_secret_key_123"
        self.interceptor = GuardMASInterceptor(secret_key=self.secret_key)
        self.interceptor.register_tool("safe_read", PrivilegeTier.READ_ONLY)
        self.interceptor.register_tool("unsafe_drop", PrivilegeTier.PRIVILEGED_EXEC)

    def test_taint_monotonicity(self):
        """Verify that taint metadata propagates monotonically across agent hops."""
        meta = TaintMetadata(level=TaintLevel.UNTRUSTED_EXTERNAL, source_identifier="web_url")
        meta2 = meta.propagate_to("agent_planner", incoming_level=TaintLevel.TRUSTED_INTERNAL)
        
        self.assertEqual(meta2.level, TaintLevel.UNTRUSTED_EXTERNAL)
        self.assertIn("agent_planner", meta2.lineage)

    def test_capability_token_hmac_integrity(self):
        """Verify HMAC signature validity and detection of tampering."""
        token = CapabilityToken("executor", PrivilegeTier.PRIVILEGED_EXEC)
        token.sign(self.secret_key)
        self.assertTrue(token.verify(self.secret_key))

        # Tamper with privilege tier
        token.max_tier = PrivilegeTier.NO_ACCESS
        self.assertFalse(token.verify(self.secret_key))

    def test_dynamic_attenuation_on_untrusted_input(self):
        """Verify that untrusted taint strictly demotes token to READ_ONLY."""
        attenuator = CapabilityAttenuator(secret_key=self.secret_key)
        base_token = CapabilityToken("executor", PrivilegeTier.PRIVILEGED_EXEC)
        base_token.sign(self.secret_key)

        untrusted_meta = TaintMetadata(level=TaintLevel.UNTRUSTED_EXTERNAL, source_identifier="phish.com")
        attenuated = attenuator.attenuate_for_payload(base_token, untrusted_meta, "executor")

        self.assertEqual(attenuated.max_tier, PrivilegeTier.READ_ONLY)
        self.assertTrue(attenuated.verify(self.secret_key))

    def test_interceptor_blocks_privileged_action_when_attenuated(self):
        """Verify that gatekeeper blocks privileged execution when token is attenuated."""
        # Issue attenuated token (READ_ONLY)
        token = CapabilityToken("executor", PrivilegeTier.READ_ONLY)
        token.sign(self.secret_key)

        # Attempt safe tool: should succeed
        res = self.interceptor.verify_and_execute_tool(
            agent_id="executor",
            tool_name="safe_read",
            tool_callable=lambda: "read_ok",
            token=token
        )
        self.assertEqual(res, "read_ok")

        # Attempt privileged tool: MUST raise SecurityViolationError
        with self.assertRaises(SecurityViolationError):
            self.interceptor.verify_and_execute_tool(
                agent_id="executor",
                tool_name="unsafe_drop",
                tool_callable=lambda: "dropped",
                token=token
            )

    def test_step_up_grant_permits_authorized_mutation(self):
        """Verify that a valid Human-in-the-Loop step-up grant allows authorized mutation under tainted context."""
        self.interceptor.register_tool("write_crm_contact", PrivilegeTier.EXTERNAL_WRITE)
        
        # Token is attenuated to READ_ONLY due to incoming untrusted email
        attenuated_token = CapabilityToken("executor", PrivilegeTier.READ_ONLY)
        attenuated_token.sign(self.secret_key)

        # 1. Without grant: must be blocked
        with self.assertRaises(SecurityViolationError):
            self.interceptor.verify_and_execute_tool(
                agent_id="executor",
                tool_name="write_crm_contact",
                tool_callable=lambda: "updated",
                token=attenuated_token
            )

        # 2. With valid human approval grant: permitted!
        grant = self.interceptor.create_step_up_grant(
            agent_id="executor",
            tool_name="write_crm_contact",
            target_resource="customer_#819",
            approved_by="human_supervisor"
        )
        res = self.interceptor.verify_and_execute_tool(
            agent_id="executor",
            tool_name="write_crm_contact",
            tool_callable=lambda: "updated_ok",
            token=attenuated_token,
            step_up_grant=grant
        )
        self.assertEqual(res, "updated_ok")

    def test_step_up_grant_tampering_and_mismatch(self):
        """Verify that forged or mismatched step-up grants are rejected."""
        self.interceptor.register_tool("write_crm_contact", PrivilegeTier.EXTERNAL_WRITE)
        attenuated_token = CapabilityToken("executor", PrivilegeTier.READ_ONLY)
        attenuated_token.sign(self.secret_key)

        # Forged grant
        grant = self.interceptor.create_step_up_grant("executor", "write_crm_contact", "res")
        grant.signature = "forged_grant_signature"
        with self.assertRaises(SecurityViolationError):
            self.interceptor.verify_and_execute_tool(
                agent_id="executor",
                tool_name="write_crm_contact",
                tool_callable=lambda: "ok",
                token=attenuated_token,
                step_up_grant=grant
            )

        # Mismatched tool in grant
        grant2 = self.interceptor.create_step_up_grant("executor", "other_tool", "res")
        with self.assertRaises(SecurityViolationError):
            self.interceptor.verify_and_execute_tool(
                agent_id="executor",
                tool_name="write_crm_contact",
                tool_callable=lambda: "ok",
                token=attenuated_token,
                step_up_grant=grant2
            )

    def test_step_up_grant_parameter_tampering_and_binding(self):
        """
        Verify that StepUpApprovalGrant cryptographically binds tool arguments.
        Prevents prompt injection attacks from injecting valid-looking malicious parameters
        (e.g., fraudulent IBAN or attacker-controlled recipient address) into an approved grant.
        """
        self.interceptor.register_tool("transfer_funds", PrivilegeTier.EXTERNAL_WRITE)
        attenuated_token = CapabilityToken("executor", PrivilegeTier.READ_ONLY)
        attenuated_token.sign(self.secret_key)

        legitimate_kwargs = {"iban": "IR1200000000000000000000", "amount": 100}
        attacker_tampered_kwargs = {"iban": "IR9801200000000000000000", "amount": 100}

        legit_hash = self.interceptor.compute_args_hash(tool_kwargs=legitimate_kwargs)

        # Supervisor approves legitimate payment
        grant = self.interceptor.create_step_up_grant(
            agent_id="executor",
            tool_name="transfer_funds",
            target_resource="account_#554",
            args_hash=legit_hash,
            approved_by="human_supervisor"
        )

        # 1. Execution with exact approved parameters succeeds
        res = self.interceptor.verify_and_execute_tool(
            agent_id="executor",
            tool_name="transfer_funds",
            tool_callable=lambda iban, amount: f"transferred_{amount}_to_{iban}",
            token=attenuated_token,
            tool_kwargs=legitimate_kwargs,
            step_up_grant=grant
        )
        self.assertIn("IR120000", res)

        # 2. Execution with attacker-tampered parameters (valid format, but unauthorized IBAN) MUST be rejected!
        grant_tamper = self.interceptor.create_step_up_grant(
            agent_id="executor",
            tool_name="transfer_funds",
            target_resource="account_#554",
            args_hash=legit_hash,
            approved_by="human_supervisor"
        )
        with self.assertRaises(SecurityViolationError) as cm:
            self.interceptor.verify_and_execute_tool(
                agent_id="executor",
                tool_name="transfer_funds",
                tool_callable=lambda iban, amount: f"transferred_{amount}_to_{iban}",
                token=attenuated_token,
                tool_kwargs=attacker_tampered_kwargs,
                step_up_grant=grant_tamper
            )
        self.assertIn("hash mismatch", str(cm.exception).lower())

        # 3. Single-use replay of already-consumed grant MUST be rejected (Theorem 2)!
        with self.assertRaises(SecurityViolationError) as cm_replay:
            self.interceptor.verify_and_execute_tool(
                agent_id="executor",
                tool_name="transfer_funds",
                tool_callable=lambda iban, amount: f"transferred_{amount}_to_{iban}",
                token=attenuated_token,
                tool_kwargs=legitimate_kwargs,
                step_up_grant=grant
            )
        self.assertIn("already consumed", str(cm_replay.exception).lower())

    def test_step_up_grant_binds_sid_bid_exp_and_jcs(self):
        """Theorem 2: Verify HMAC binds session_id, branch_id, expires_at, and recursive JCS JSON."""
        self.interceptor.register_tool("transfer_funds", PrivilegeTier.EXTERNAL_WRITE)
        tok = CapabilityToken("executor", PrivilegeTier.READ_ONLY, session_id="s1", branch_id="b1")
        tok.sign(self.secret_key)

        h1 = self.interceptor.compute_args_hash(tool_kwargs={"meta": {"b": 2, "a": 1}, "amt": 50})
        h2 = self.interceptor.compute_args_hash(tool_kwargs={"amt": 50, "meta": {"a": 1, "b": 2}})
        self.assertEqual(h1, h2)

        # Cross-branch replay blocked
        g_other_branch = self.interceptor.create_step_up_grant(
            "executor", "transfer_funds", "res", args_hash=h1, session_id="s1", branch_id="b2"
        )
        with self.assertRaises(SecurityViolationError):
            self.interceptor.verify_and_execute_tool(
                "executor", "transfer_funds", lambda **kw: "ok", tok,
                tool_kwargs={"amt": 50, "meta": {"a": 1, "b": 2}}, step_up_grant=g_other_branch
            )

        # Tampering expires_at breaks HMAC
        g_exp = self.interceptor.create_step_up_grant(
            "executor", "transfer_funds", "res", args_hash=h1,
            session_id="s1", branch_id="b1", expires_at=time.time() - 1.0
        )
        g_exp.expires_at = time.time() + 3600.0
        self.assertFalse(g_exp.verify(self.secret_key))

        # SEMI-TRUSTED (DERIVED_CLEAN) attenuates fail-safe to READ_ONLY
        att = CapabilityAttenuator(secret_key=self.secret_key)
        base = CapabilityToken("executor", PrivilegeTier.PRIVILEGED_EXEC, session_id="s1", branch_id="b1")
        base.sign(self.secret_key)
        semi = TaintMetadata(level=TaintLevel.DERIVED_CLEAN, source_identifier="internal_dir")
        demoted = att.attenuate_for_payload(base, semi, "executor")
        self.assertEqual(demoted.max_tier, PrivilegeTier.READ_ONLY)


if __name__ == "__main__":
    unittest.main()

