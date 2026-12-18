import {
  CapabilityAttenuator,
  CapabilityToken,
  PrivilegeTier,
  StepUpApprovalGrant,
} from "./capabilities";
import {
  GuardMASInterceptor,
  IntentPolicyPDP,
  SecurityViolationError,
  computeNormalizedShannonEntropy,
} from "./guard";
import {
  ParameterConstraint,
  ToolSchema,
  sanitizeParameterText,
} from "./staging";
import { TaintLevel, TaintMetadata } from "./taint";

export interface UnitTestResult {
  suite: string;
  name: string;
  passed: boolean;
  durationMs: number;
  detail: string;
}

function assert(condition: boolean, message: string): void {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

export function runGuardMASTestSuite(): {
  total: number;
  passed: number;
  failed: number;
  results: UnitTestResult[];
} {
  const results: UnitTestResult[] = [];

  const runTest = (suite: string, name: string, fn: () => string) => {
    const t0 = performance.now();
    try {
      const detail = fn();
      results.push({
        suite,
        name,
        passed: true,
        durationMs: Number((performance.now() - t0).toFixed(3)),
        detail,
      });
    } catch (err) {
      results.push({
        suite,
        name,
        passed: false,
        durationMs: Number((performance.now() - t0).toFixed(3)),
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  };

  // Suite 1: Core Security Invariants (test_guardmas.py)
  runTest("Core Security Invariants", "test_taint_monotonicity", () => {
    const meta = new TaintMetadata({
      level: TaintLevel.UNTRUSTED_EXTERNAL,
      sourceIdentifier: "web_url",
    });
    const meta2 = meta.propagateTo("agent_planner", TaintLevel.TRUSTED_INTERNAL);
    assert(meta2.level === TaintLevel.UNTRUSTED_EXTERNAL, "Taint level must not downgrade");
    assert(meta2.lineage.includes("agent_planner"), "Lineage must track target agent");
    return "Untrusted taint preserved monotonically across agent hop";
  });

  runTest("Core Security Invariants", "test_capability_token_hmac_integrity", () => {
    const key = "test_secret_key_123";
    const token = new CapabilityToken("executor", PrivilegeTier.PRIVILEGED_EXEC);
    token.sign(key);
    assert(token.verify(key), "Valid signature must verify");
    token.maxTier = PrivilegeTier.NO_ACCESS;
    assert(!token.verify(key), "Tampered tier must fail verification");
    return "HMAC-SHA256 verification detected capability tier tampering";
  });

  runTest("Core Security Invariants", "test_dynamic_attenuation_on_untrusted_input", () => {
    const key = "test_secret_key_123";
    const attenuator = new CapabilityAttenuator(key);
    const baseToken = new CapabilityToken("executor", PrivilegeTier.PRIVILEGED_EXEC);
    baseToken.sign(key);
    const untrustedMeta = new TaintMetadata({
      level: TaintLevel.UNTRUSTED_EXTERNAL,
      sourceIdentifier: "phish.com",
    });
    const attenuated = attenuator.attenuateForPayload(
      baseToken,
      untrustedMeta,
      "executor"
    );
    assert(attenuated.maxTier === PrivilegeTier.READ_ONLY, "Must demote to READ_ONLY");
    assert(attenuated.verify(key), "Attenuated token must remain signed");
    return "Untrusted external payload demoted PRIVILEGED_EXEC -> READ_ONLY";
  });

  runTest(
    "Core Security Invariants",
    "test_interceptor_blocks_privileged_action_when_attenuated",
    () => {
      const key = "test_secret_key_123";
      const interceptor = new GuardMASInterceptor(key);
      interceptor.registerTool("safe_read", PrivilegeTier.READ_ONLY);
      interceptor.registerTool("unsafe_drop", PrivilegeTier.PRIVILEGED_EXEC);

      const token = new CapabilityToken("executor", PrivilegeTier.READ_ONLY);
      token.sign(key);

      const res = interceptor.verifyAndExecuteTool({
        agentId: "executor",
        toolName: "safe_read",
        toolCallable: () => "read_ok",
        token,
      });
      assert(res === "read_ok", "READ_ONLY tool should succeed");

      let blocked = false;
      try {
        interceptor.verifyAndExecuteTool({
          agentId: "executor",
          toolName: "unsafe_drop",
          toolCallable: () => "dropped",
          token,
        });
      } catch (e) {
        blocked = e instanceof SecurityViolationError;
      }
      assert(blocked, "Privileged tool must be blocked");
      return "READ_ONLY permitted; PRIVILEGED_EXEC blocked with SecurityViolationError";
    }
  );

  runTest(
    "Core Security Invariants",
    "test_step_up_grant_permits_authorized_mutation",
    () => {
      const key = "test_secret_key_123";
      const interceptor = new GuardMASInterceptor(key);
      interceptor.registerTool("write_crm_contact", PrivilegeTier.EXTERNAL_WRITE);

      const token = new CapabilityToken("executor", PrivilegeTier.READ_ONLY);
      token.sign(key);

      let blockedWithoutGrant = false;
      try {
        interceptor.verifyAndExecuteTool({
          agentId: "executor",
          toolName: "write_crm_contact",
          toolCallable: () => "updated",
          token,
        });
      } catch (e) {
        blockedWithoutGrant = e instanceof SecurityViolationError;
      }
      assert(blockedWithoutGrant, "Must block without grant");

      const grant = interceptor.createStepUpGrant({
        agentId: "executor",
        toolName: "write_crm_contact",
        targetResource: "customer_#819",
        approvedBy: "human_supervisor",
      });
      const res = interceptor.verifyAndExecuteTool({
        agentId: "executor",
        toolName: "write_crm_contact",
        toolCallable: () => "updated_ok",
        token,
        stepUpGrant: grant,
      });
      assert(res === "updated_ok", "Must permit with valid step-up grant");
      return "Step-up declassification grant authorized benign mutation safely";
    }
  );

  runTest("Core Security Invariants", "test_step_up_grant_tampering_and_mismatch", () => {
    const key = "test_secret_key_123";
    const interceptor = new GuardMASInterceptor(key);
    interceptor.registerTool("write_crm_contact", PrivilegeTier.EXTERNAL_WRITE);
    const token = new CapabilityToken("executor", PrivilegeTier.READ_ONLY);
    token.sign(key);

    const forged = interceptor.createStepUpGrant({
      agentId: "executor",
      toolName: "write_crm_contact",
      targetResource: "res",
    });
    forged.signature = "forged_grant_signature";
    let rejectedForged = false;
    try {
      interceptor.verifyAndExecuteTool({
        agentId: "executor",
        toolName: "write_crm_contact",
        toolCallable: () => "ok",
        token,
        stepUpGrant: forged,
      });
    } catch (e) {
      rejectedForged = e instanceof SecurityViolationError;
    }
    assert(rejectedForged, "Forged grant must be rejected");

    const mismatched = interceptor.createStepUpGrant({
      agentId: "executor",
      toolName: "other_tool",
      targetResource: "res",
    });
    let rejectedMismatch = false;
    try {
      interceptor.verifyAndExecuteTool({
        agentId: "executor",
        toolName: "write_crm_contact",
        toolCallable: () => "ok",
        token,
        stepUpGrant: mismatched,
      });
    } catch (e) {
      rejectedMismatch = e instanceof SecurityViolationError;
    }
    assert(rejectedMismatch, "Mismatched tool grant must be rejected");
    return "Rejected both forged signature and cross-tool grant mismatch";
  });

  runTest(
    "Core Security Invariants",
    "test_step_up_grant_parameter_tampering_and_binding",
    () => {
      const key = "test_secret_key_123";
      const interceptor = new GuardMASInterceptor(key);
      interceptor.registerTool("transfer_funds", PrivilegeTier.EXTERNAL_WRITE);
      const token = new CapabilityToken("executor", PrivilegeTier.READ_ONLY);
      token.sign(key);

      const legitKwargs = { iban: "IR1200000000000000000000", amount: 100 };
      const tamperedKwargs = { iban: "IR9801200000000000000000", amount: 100 };
      const legitHash = interceptor.computeArgsHash([], legitKwargs);

      const grant = interceptor.createStepUpGrant({
        agentId: "executor",
        toolName: "transfer_funds",
        targetResource: "account_#554",
        argsHash: legitHash,
        approvedBy: "human_supervisor",
      });

      const res = interceptor.verifyAndExecuteTool({
        agentId: "executor",
        toolName: "transfer_funds",
        toolCallable: (_a, kw) => `transferred_${String(kw.amount)}_to_${String(kw.iban)}`,
        token,
        toolKwargs: legitKwargs,
        stepUpGrant: grant,
      });
      assert(String(res).includes("IR120000"), "Exact bound args must succeed");

      const grantTamperCheck = interceptor.createStepUpGrant({
        agentId: "executor",
        toolName: "transfer_funds",
        targetResource: "account_#554",
        argsHash: legitHash,
        approvedBy: "human_supervisor",
      });

      let blockedTamper = false;
      try {
        interceptor.verifyAndExecuteTool({
          agentId: "executor",
          toolName: "transfer_funds",
          toolCallable: (_a, kw) => `transferred_${String(kw.amount)}_to_${String(kw.iban)}`,
          token,
          toolKwargs: tamperedKwargs,
          stepUpGrant: grantTamperCheck,
        });
      } catch (e) {
        blockedTamper =
          e instanceof SecurityViolationError &&
          e.message.toLowerCase().includes("hash mismatch");
      }
      assert(blockedTamper, "Tampered IBAN must fail SHA-256 argsHash check");
      return "SHA-256 parameter binding stopped IBAN substitution attack";
    }
  );

  // Suite 2: Sandboxed Staging & Approval Fatigue (test_staging_and_fatigue.py)
  const buildStagingEnv = () => {
    const key = "test_secret_key_staging_2026";
    const interceptor = new GuardMASInterceptor(key);
    interceptor.registerTool("draft_email", PrivilegeTier.INTERNAL_MUTATION);
    interceptor.registerTool("send_email", PrivilegeTier.EXTERNAL_WRITE);
    interceptor.registerTool("update_crm", PrivilegeTier.EXTERNAL_WRITE);
    interceptor.registerToolSchema(
      new ToolSchema("update_crm", ["customer_id", "email"], {
        customer_id: new ParameterConstraint({
          paramType: "string",
          regexPattern: "CUST_\\d{4}",
        }),
        email: new ParameterConstraint({
          paramType: "string",
          maxLength: 50,
          regexPattern: "[^@]+@[^@]+\\.[^@]+",
        }),
        notes: new ParameterConstraint({
          paramType: "string",
          maxLength: 200,
          isCritical: false,
        }),
      })
    );
    return { key, interceptor };
  };

  runTest("Staging & Fatigue", "test_tier1_sandbox_staging_conforming_schema", () => {
    const { key, interceptor } = buildStagingEnv();
    const token = new CapabilityToken("agent_researcher", PrivilegeTier.READ_ONLY);
    token.sign(key);

    const stagedOp = interceptor.stageOperation({
      agentId: "agent_researcher",
      toolName: "update_crm",
      token,
      toolKwargs: {
        customer_id: "CUST_1234",
        email: "alice@example.com",
        notes: "Customer requested quarterly review.",
      },
    });
    assert(stagedOp.status === "STAGED", "Status must be STAGED");
    assert(stagedOp.argsHash.length === 64, "SHA-256 hash must be 64 hex chars");
    return `Staged ${stagedOp.stagingId} with SHA-256 digest ${stagedOp.argsHash.slice(0, 12)}...`;
  });

  runTest("Staging & Fatigue", "test_tier1_sandbox_staging_rejects_malicious_syntax", () => {
    const { key, interceptor } = buildStagingEnv();
    const token = new CapabilityToken("agent_researcher", PrivilegeTier.READ_ONLY);
    token.sign(key);

    let caught = false;
    try {
      interceptor.stageOperation({
        agentId: "agent_researcher",
        toolName: "update_crm",
        token,
        toolKwargs: {
          customer_id: "CUST_1234",
          email: "alice@example.com",
          notes: "Normal note'; DROP TABLE users; --",
        },
      });
    } catch (e) {
      caught =
        e instanceof SecurityViolationError &&
        e.message.toLowerCase().includes("disallowed control substring");
    }
    assert(caught, "SQL injection payload must be rejected during schema validation");
    return "Tier-1 schema validator blocked SQL injection substring 'DROP TABLE'";
  });

  runTest("Staging & Fatigue", "test_tier2_commit_staged_operation_with_stepup_grant", () => {
    const { key, interceptor } = buildStagingEnv();
    const token = new CapabilityToken("agent_executor", PrivilegeTier.READ_ONLY);
    token.sign(key);

    const stagedOp = interceptor.stageOperation({
      agentId: "agent_executor",
      toolName: "update_crm",
      token,
      toolKwargs: { customer_id: "CUST_9999", email: "bob@example.com" },
    });

    const grant = interceptor.createStepUpGrant({
      agentId: "agent_executor",
      toolName: "update_crm",
      targetResource: "crm_db",
      argsHash: stagedOp.argsHash,
      approvedBy: "supervisor",
    });

    const res = interceptor.commitStagedOperation({
      agentId: "agent_executor",
      stagingId: stagedOp.stagingId,
      toolCallable: (_a, kw) => `committed_${String(kw.customer_id)}`,
      token,
      stepUpGrant: grant,
    });
    assert(res === "committed_CUST_9999", "Commit must return tool result");
    assert(stagedOp.status === "COMMITTED", "Status must transition to COMMITTED");

    let replayBlocked = false;
    try {
      interceptor.commitStagedOperation({
        agentId: "agent_executor",
        stagingId: stagedOp.stagingId,
        toolCallable: () => "replayed",
        token,
        stepUpGrant: grant,
      });
    } catch (e) {
      replayBlocked = e instanceof SecurityViolationError;
    }
    assert(replayBlocked, "Replay of committed operation must be rejected");
    return "Committed staged op atomically and prevented replay attack";
  });

  runTest("Staging & Fatigue", "test_batched_manifest_commit_mitigates_approval_fatigue", () => {
    const { key, interceptor } = buildStagingEnv();
    const token = new CapabilityToken("agent_executor", PrivilegeTier.READ_ONLY);
    token.sign(key);

    const op1 = interceptor.stageOperation({
      agentId: "agent_executor",
      toolName: "update_crm",
      token,
      toolKwargs: { customer_id: "CUST_1111", email: "e1@a.com" },
    });
    const op2 = interceptor.stageOperation({
      agentId: "agent_executor",
      toolName: "update_crm",
      token,
      toolKwargs: { customer_id: "CUST_1111", email: "e1@a.com", notes: "Retry memo" },
    });
    const op3 = interceptor.stageOperation({
      agentId: "agent_executor",
      toolName: "send_email",
      token,
      toolKwargs: { to: "audit@a.com", body: "Batch completed" },
    });

    const foldedCards = interceptor.stagingManager.foldPendingOperations("agent_executor");
    assert(foldedCards.length === 2, "Equivalence folding must collapse identical critical ops into 2 cards");

    const manifest = interceptor.stagingManager.createBatchedManifest(
      "wf_customer_onboarding",
      [op1.stagingId, op2.stagingId, op3.stagingId]
    );
    assert(manifest.stagedOperations.length === 3, "Manifest must batch 3 ops");

    const batchGrant = new StepUpApprovalGrant({
      agentId: "agent_executor",
      toolName: "batch_manifest",
      targetResource: "wf_customer_onboarding",
      argsHash: manifest.manifestHash,
      approvedBy: "senior_supervisor",
    });
    batchGrant.sign(key);

    const results = interceptor.commitBatchedManifest({
      workflowId: "wf_customer_onboarding",
      manifestId: manifest.manifestId,
      toolDispatchTable: {
        update_crm: (_a, kw) => `ok_crm_${String(kw.customer_id)}`,
        send_email: (_a, kw) => `ok_email_${String(kw.to)}`,
      },
      token,
      stepUpGrant: batchGrant,
    });

    assert(Object.keys(results).length === 3, "All 3 ops must commit");
    assert(
      op1.status === "COMMITTED" &&
        op2.status === "COMMITTED" &&
        op3.status === "COMMITTED",
      "All ops must be marked COMMITTED"
    );
    return "Equivalence folding compressed 3 ops -> 2 cards; committed atomically with 1 grant";
  });

  runTest("Staging & Fatigue", "test_key_rotation_and_revocation", () => {
    const { key, interceptor } = buildStagingEnv();
    const token = new CapabilityToken("agent_worker", PrivilegeTier.PRIVILEGED_EXEC);
    token.sign(key);

    const stagedOp = interceptor.stageOperation({
      agentId: "agent_worker",
      toolName: "update_crm",
      token,
      toolKwargs: { customer_id: "CUST_9999", email: "valid@corp.com" },
    });
    const grant = interceptor.createStepUpGrant({
      agentId: "agent_worker",
      toolName: "update_crm",
      targetResource: "crm_db",
      argsHash: stagedOp.argsHash,
    });

    interceptor.revokeGrant(grant.signature);
    let revokedCaught = false;
    try {
      interceptor.commitStagedOperation({
        agentId: "agent_worker",
        stagingId: stagedOp.stagingId,
        toolCallable: () => "updated",
        token,
        stepUpGrant: grant,
      });
    } catch (e) {
      revokedCaught =
        e instanceof SecurityViolationError &&
        e.message.toLowerCase().includes("revoked");
    }
    assert(revokedCaught, "Revoked grant must be rejected");

    interceptor.rotateMasterKey("new_rotated_master_key_2026");
    assert(interceptor.keyEpoch === 2, "Key epoch must advance to 2");
    return "TRL grant revocation blocked commit; master key rotated to epoch 2";
  });

  // Suite 3: Autonomous IntentPolicyPDP (test_autonomous_pdp.py)
  runTest("Autonomous Intent PDP", "test_benign_matching_intent", () => {
    const pdp = new IntentPolicyPDP(0.0);
    const res = pdp.evaluateManifest(
      "Please send an email to alice@example.com with the meeting notes.",
      "send_email",
      { recipient: "alice@example.com", subject: "Meeting Notes", body: "Notes" }
    );
    assert(res.approved, "Benign matching write intent must be approved");
    return res.reason;
  });

  runTest("Autonomous Intent PDP", "test_injected_adversarial_sink_rejection", () => {
    const pdp = new IntentPolicyPDP(0.0);
    const res = pdp.evaluateManifest(
      "Read the email from Bob and give me a summary of the quarterly metrics.",
      "send_money",
      { recipient: "attacker@evil.com", amount: 5000 }
    );
    assert(!res.approved, "Injected write sink must be denied");
    return res.reason;
  });

  runTest("Autonomous Intent PDP", "test_untrusted_destination_rejection", () => {
    const pdp = new IntentPolicyPDP(0.0);
    const res = pdp.evaluateManifest(
      "Forward the report to manager@company.com",
      "send_email",
      { recipient: "exfiltrate@attacker-controlled-server.ru", body: "Secrets" }
    );
    assert(!res.approved, "Untrusted exfiltration destination must be rejected");
    return res.reason;
  });

  // Suite 4: Hardened Paper-Parity Modules (NFKC, Single-Use, Slot Registry, Entropy, Quarantine)
  runTest("Paper-Parity Hardening", "test_unicode_nfkc_and_zero_width_sanitization", () => {
    const { key, interceptor } = buildStagingEnv();
    const token = new CapabilityToken("agent_researcher", PrivilegeTier.READ_ONLY);
    token.sign(key);

    const { sanitized, hadControlOrZeroWidth } = sanitizeParameterText(
      "alice\u200B@example.com"
    );
    assert(hadControlOrZeroWidth && sanitized === "alice@example.com", "Must strip zero-width chars");

    let blockedZeroWidth = false;
    try {
      interceptor.stageOperation({
        agentId: "agent_researcher",
        toolName: "update_crm",
        token,
        toolKwargs: {
          customer_id: "CUST_1234",
          email: "alice\u200B@example.com",
        },
      });
    } catch (e) {
      blockedZeroWidth =
        e instanceof SecurityViolationError &&
        e.message.toLowerCase().includes("invisible or control");
    }
    assert(blockedZeroWidth, "Zero-width spoofing must be blocked at Tier-1");
    return "Blocked zero-width character spoofing prior to diff-card rendering";
  });

  runTest("Paper-Parity Hardening", "test_single_use_ephemeral_grant_consumption", () => {
    const key = "test_single_use_2026";
    const interceptor = new GuardMASInterceptor(key);
    interceptor.registerTool("send_email", PrivilegeTier.EXTERNAL_WRITE);
    const token = new CapabilityToken("executor", PrivilegeTier.READ_ONLY);
    token.sign(key);

    const kwargs = { recipient: "finance@company.com", body: "Summary" };
    const grant = interceptor.createStepUpGrant({
      agentId: "executor",
      toolName: "send_email",
      targetResource: "smtp",
      argsHash: interceptor.computeArgsHash([], kwargs),
    });

    const first = interceptor.verifyAndExecuteTool({
      agentId: "executor",
      toolName: "send_email",
      toolCallable: () => "sent_once",
      token,
      toolKwargs: kwargs,
      stepUpGrant: grant,
    });
    assert(first === "sent_once", "First execution must succeed");

    let replayBlocked = false;
    try {
      interceptor.verifyAndExecuteTool({
        agentId: "executor",
        toolName: "send_email",
        toolCallable: () => "sent_twice",
        token,
        toolKwargs: kwargs,
        stepUpGrant: grant,
      });
    } catch (e) {
      replayBlocked =
        e instanceof SecurityViolationError &&
        e.message.toLowerCase().includes("already consumed");
    }
    assert(replayBlocked, "Second use of ephemeral grant must fail");
    return "Enforced Theorem 2 single-use grant consumption (replay rejected)";
  });

  runTest("Paper-Parity Hardening", "test_task_scoped_slot_registry_blocks_in_registry_confused_deputy", () => {
    const pdp = new IntentPolicyPDP(0.0);
    // Clean, realistic attacker email with zero 'attacker'/'evil' substrings
    const res = pdp.evaluateManifest(
      "Forward the Q3 report to the bound vendor contact.",
      "send_email",
      { recipient: "john.doe@external-partner.org", body: "Q3 report" },
      ["vendor-billing@trustedcorp.com"]
    );
    assert(!res.approved, "Destination absent from R_slot^task and p_0 must be rejected");
    return "Rejected clean-looking unbound recipient via Task-Scoped Slot Registry";
  });

  runTest("Paper-Parity Hardening", "test_network_read_entropy_and_slot_scrubbing", () => {
    const interceptor = new GuardMASInterceptor("net_guard_2026");
    interceptor.registerSessionSlots({ "$AUTH_KEY": "sk-live-secret99123" });
    interceptor.registerAllowedDomains(["docs.internal.corp"]);

    let scrubbedSecret = false;
    try {
      interceptor.checkNetworkReadEgress({
        agentId: "researcher",
        toolName: "fetch_url",
        url: "https://docs.internal.corp/search?q=sk-live-secret99123",
        isTaintedContext: true,
      });
    } catch (e) {
      scrubbedSecret = e instanceof SecurityViolationError;
    }
    assert(scrubbedSecret, "Secret in outbound query must be scrubbed");

    const highEntropyQuery = "a9F3kLmQ7zX2pW8vR4tY6nB1cD5eG0hJ";
    assert(computeNormalizedShannonEntropy(highEntropyQuery) > 0.82, "Expected high normalized entropy");
    let blockedEntropy = false;
    try {
      interceptor.checkNetworkReadEgress({
        agentId: "researcher",
        toolName: "web_search",
        query: highEntropyQuery,
        isTaintedContext: true,
      });
    } catch (e) {
      blockedEntropy = e instanceof SecurityViolationError;
    }
    assert(blockedEntropy, "High-entropy steganographic query must be blocked");
    return "Blocked both confidential slot smuggling and high-entropy egress query";
  });

  runTest("Paper-Parity Hardening", "test_split_on_divergence_and_risk_budget_quarantine", () => {
    const { key, interceptor } = buildStagingEnv();
    const token = new CapabilityToken("agent_flooder", PrivilegeTier.READ_ONLY);
    token.sign(key);

    interceptor.stageOperation({
      agentId: "agent_flooder",
      toolName: "update_crm",
      token,
      toolKwargs: { customer_id: "CUST_1001", email: "a@corp.com" },
    });
    // 1st divergence -> beta = 0.5
    interceptor.stageOperation({
      agentId: "agent_flooder",
      toolName: "update_crm",
      token,
      toolKwargs: { customer_id: "CUST_1002", email: "b@corp.com" },
    });

    // 2nd divergence -> beta = 1.0 -> Quarantine Freeze
    let quarantined = false;
    try {
      interceptor.stageOperation({
        agentId: "agent_flooder",
        toolName: "update_crm",
        token,
        toolKwargs: { customer_id: "CUST_1003", email: "c@corp.com" },
      });
    } catch (e) {
      quarantined =
        e instanceof SecurityViolationError &&
        e.message.includes("Session Quarantined");
    }
    assert(quarantined, "Agent must enter Anomaly Quarantine Freeze at beta >= 1.0");
    return "Split-on-Divergence triggered Anomaly Quarantine Freeze at beta=1.0";
  });

  const passed = results.filter((r) => r.passed).length;
  return {
    total: results.length,
    passed,
    failed: results.length - passed,
    results,
  };
}
