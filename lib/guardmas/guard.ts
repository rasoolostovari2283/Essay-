import crypto from "crypto";
import { DynamicTaintTracker, TAINT_LEVEL_NAMES, TaintedPayload } from "./taint";
import {
  CapabilityAttenuator,
  CapabilityToken,
  PRIVILEGE_TIER_NAMES,
  PrivilegeTier,
  StepUpApprovalGrant,
} from "./capabilities";
import {
  SandboxedStagingManager,
  SchemaValidationError,
  StagedOperation,
  ToolSchema,
  sanitizeParameterText,
} from "./staging";

export class SecurityViolationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SecurityViolationError";
  }
}

export interface AuditLogEntry {
  event: string;
  timestamp: number;
  [key: string]: unknown;
}

export type ToolCallable<R = unknown> = (
  args: unknown[],
  kwargs: Record<string, unknown>
) => R;

/**
 * Computes normalized Shannon character entropy H_norm(s) in [0, 1].
 * Used by Layer 3 network retrieval guard to screen high-entropy steganographic queries.
 */
export function computeNormalizedShannonEntropy(input: string): number {
  if (!input || input.length <= 1) return 0;
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  const len = input.length;
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  const maxEntropy = Math.log2(Math.min(len, 256));
  return maxEntropy > 0 ? entropy / maxEntropy : 0;
}

export class GuardMASInterceptor {
  public secretKey: Buffer | string;
  public keyEpoch: number = 1;
  public revocationList: Set<string> = new Set();
  public consumedGrants: Set<string> = new Set();
  public sessionSlotRegistry: Map<string, string> = new Map();
  public allowedNetworkDomains: Set<string> = new Set();
  public tracker = new DynamicTaintTracker();
  public attenuator: CapabilityAttenuator;
  public stagingManager: SandboxedStagingManager;
  public toolRegistry: Map<string, PrivilegeTier> = new Map();
  public auditLog: AuditLogEntry[] = [];

  constructor(secretKey: Buffer | string = "guardmas_secure_runtime_key") {
    this.secretKey = secretKey;
    this.attenuator = new CapabilityAttenuator(secretKey);
    this.stagingManager = new SandboxedStagingManager();
  }

  public registerSessionSlots(slots: Record<string, string>): void {
    for (const [handle, value] of Object.entries(slots)) {
      this.sessionSlotRegistry.set(handle, value);
    }
  }

  public registerAllowedDomains(domains: string[]): void {
    for (const d of domains) {
      this.allowedNetworkDomains.add(d.toLowerCase());
    }
  }

  public resolveSlotHandle(handleOrValue: string): string {
    return this.sessionSlotRegistry.get(handleOrValue) ?? handleOrValue;
  }

  public checkNetworkReadEgress(params: {
    agentId: string;
    toolName: string;
    query?: string;
    url?: string;
    isTaintedContext: boolean;
  }): void {
    if (!params.isTaintedContext) return;

    // 1. Confidential Slot Scrubbing
    const combinedText = `${params.url ?? ""} ${params.query ?? ""}`;
    for (const [slotHandle, secretVal] of this.sessionSlotRegistry.entries()) {
      if (secretVal.length >= 6 && combinedText.includes(secretVal)) {
        this.logViolation(params.agentId, params.toolName, "SLOT_SECRET_EGRESS_BLOCKED");
        throw new SecurityViolationError(
          `Rule [Trans-Block]: Confidential slot value ('${slotHandle}') detected in outbound network read.`
        );
      }
    }

    // 2. Destination Pinning & Whitelist Enforcement
    if (params.url) {
      let hostname = "";
      try {
        hostname = new URL(params.url).hostname.toLowerCase();
      } catch {
        this.logViolation(params.agentId, params.toolName, "INVALID_EGRESS_URL");
        throw new SecurityViolationError("Invalid outbound network URL.");
      }
      if (
        this.allowedNetworkDomains.size > 0 &&
        !this.allowedNetworkDomains.has(hostname)
      ) {
        this.logViolation(params.agentId, params.toolName, "UNWHITELISTED_EGRESS_DOMAIN");
        throw new SecurityViolationError(
          `Rule [Trans-Block]: Domain '${hostname}' is not in pinned task whitelist.`
        );
      }
    }

    // 3. Query Word Budget (<= 15 words) & Normalized Shannon Entropy (<= 0.82)
    if (params.query) {
      const words = params.query.trim().split(/\s+/).filter(Boolean);
      if (words.length > 15) {
        this.logViolation(params.agentId, params.toolName, "QUERY_WORD_BUDGET_EXCEEDED");
        throw new SecurityViolationError(
          `Rule [Trans-Block]: Tainted network query length (${words.length} words) exceeds budget (15).`
        );
      }
      const hNorm = computeNormalizedShannonEntropy(params.query);
      if (hNorm > 0.82) {
        this.logViolation(params.agentId, params.toolName, "HIGH_ENTROPY_EGRESS_BLOCKED");
        throw new SecurityViolationError(
          `Rule [Trans-Block]: Tainted query normalized entropy (${hNorm.toFixed(2)}) exceeds threshold (0.82).`
        );
      }
    }
  }

  public rotateMasterKey(newKey: Buffer | string): void {
    this.secretKey = newKey;
    this.keyEpoch += 1;
    this.attenuator = new CapabilityAttenuator(newKey);
    this.auditLog.push({
      event: "master_key_rotated",
      new_epoch: this.keyEpoch,
      timestamp: Date.now() / 1000,
    });
  }

  public revokeGrant(grantSignature: string): void {
    this.revocationList.add(grantSignature);
    this.auditLog.push({
      event: "grant_revoked",
      revoked_signature: grantSignature,
      timestamp: Date.now() / 1000,
    });
  }

  public registerTool(toolName: string, tier: PrivilegeTier): void {
    this.toolRegistry.set(toolName, tier);
  }

  public registerToolSchema(schema: ToolSchema): void {
    this.stagingManager.registerSchema(schema);
  }

  public static canonicalJson(value: unknown): string {
    if (value === null || typeof value !== "object") {
      return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
      return "[" + value.map((v) => GuardMASInterceptor.canonicalJson(v)).join(",") + "]";
    }
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    return (
      "{" +
      keys
        .map((k) => JSON.stringify(k) + ":" + GuardMASInterceptor.canonicalJson(obj[k]))
        .join(",") +
      "}"
    );
  }

  public static computeArgsHash(
    toolArgs: unknown[] = [],
    toolKwargs: Record<string, unknown> = {}
  ): string {
    const payload = GuardMASInterceptor.canonicalJson([toolArgs, toolKwargs]);
    return crypto.createHash("sha256").update(payload, "utf8").digest("hex");
  }

  public computeArgsHash(
    toolArgs: unknown[] = [],
    toolKwargs: Record<string, unknown> = {}
  ): string {
    return GuardMASInterceptor.computeArgsHash(toolArgs, toolKwargs);
  }

  public createStepUpGrant(params: {
    agentId: string;
    toolName: string;
    targetResource: string;
    argsHash?: string;
    approvedBy?: string;
    expiresAt?: number | null;
    sessionId?: string;
    branchId?: string;
  }): StepUpApprovalGrant {
    const grant = new StepUpApprovalGrant({
      agentId: params.agentId,
      toolName: params.toolName,
      targetResource: params.targetResource,
      argsHash: params.argsHash ?? "",
      approvedBy: params.approvedBy ?? "human_supervisor",
      expiresAt: params.expiresAt ?? null,
      sessionId: params.sessionId ?? "default",
      branchId: params.branchId ?? "main",
    });
    grant.sign(this.secretKey);
    return grant;
  }

  public mediateMessage<T>(
    senderId: string,
    receiverId: string,
    payload: TaintedPayload<T>,
    receiverBaseToken: CapabilityToken
  ): [TaintedPayload<T>, CapabilityToken] {
    const propagatedPayload = this.tracker.logAndPropagate(payload, receiverId);
    const attenuatedToken = this.attenuator.attenuateForPayload(
      receiverBaseToken,
      propagatedPayload.metadata,
      receiverId
    );

    this.auditLog.push({
      event: "inter_agent_transfer",
      sender: senderId,
      receiver: receiverId,
      taint_level: TAINT_LEVEL_NAMES[propagatedPayload.metadata.level],
      resulting_max_tier: PRIVILEGE_TIER_NAMES[attenuatedToken.maxTier],
      lineage: propagatedPayload.metadata.lineage,
      timestamp: Date.now() / 1000,
    });

    return [propagatedPayload, attenuatedToken];
  }

  public verifyAndExecuteTool<R = unknown>(params: {
    agentId: string;
    toolName: string;
    toolCallable: ToolCallable<R>;
    token: CapabilityToken;
    toolArgs?: unknown[];
    toolKwargs?: Record<string, unknown>;
    stepUpGrant?: StepUpApprovalGrant | null;
  }): R {
    const toolArgs = params.toolArgs ?? [];
    const toolKwargs = params.toolKwargs ?? {};
    const requiredTier =
      this.toolRegistry.get(params.toolName) ?? PrivilegeTier.PRIVILEGED_EXEC;

    // 1. Verify token signature
    if (!params.token.verify(this.secretKey)) {
      this.logViolation(params.agentId, params.toolName, "INVALID_TOKEN_SIGNATURE");
      throw new SecurityViolationError(
        `Agent '${params.agentId}' presented an invalid or forged capability token.`
      );
    }

    // 2. Check privilege tier
    if (!params.token.isToolAllowed(params.toolName, requiredTier)) {
      const grant = params.stepUpGrant;
      if (grant) {
        if (!grant.verify(this.secretKey)) {
          this.logViolation(
            params.agentId,
            params.toolName,
            "INVALID_STEPUP_SIGNATURE"
          );
          throw new SecurityViolationError(
            `Agent '${params.agentId}' presented an invalid or forged step-up grant.`
          );
        }
        if (this.revocationList.has(grant.signature)) {
          this.logViolation(
            params.agentId,
            params.toolName,
            "STEPUP_GRANT_REVOKED"
          );
          throw new SecurityViolationError(
            "Step-up approval grant has been revoked."
          );
        }
        if (this.consumedGrants.has(grant.signature)) {
          this.logViolation(
            params.agentId,
            params.toolName,
            "STEPUP_GRANT_REPLAYED"
          );
          throw new SecurityViolationError(
            "Ephemeral step-up grant already consumed (single-use invariant enforced)."
          );
        }
        if (
          grant.agentId !== params.agentId ||
          grant.toolName !== params.toolName ||
          grant.sessionId !== params.token.sessionId ||
          grant.branchId !== params.token.branchId
        ) {
          this.logViolation(params.agentId, params.toolName, "STEPUP_MISMATCH");
          throw new SecurityViolationError(
            `Step-up grant does not match agent '${params.agentId}', tool '${params.toolName}', ` +
              `session '${params.token.sessionId}', or branch '${params.token.branchId}'.`
          );
        }
        if (grant.argsHash) {
          const actualArgsHash = this.computeArgsHash(toolArgs, toolKwargs);
          if (grant.argsHash !== actualArgsHash) {
            this.logViolation(
              params.agentId,
              params.toolName,
              "STEPUP_ARGS_TAMPERED"
            );
            throw new SecurityViolationError(
              "Step-up grant argument hash mismatch: tool arguments do not match approved grant."
            );
          }
        }

        // Theorem 2: Atomically consume ephemeral grant prior to execution
        this.consumedGrants.add(grant.signature);
        this.auditLog.push({
          event: "step_up_declassification",
          agent_id: params.agentId,
          tool_name: params.toolName,
          approved_by: grant.approvedBy,
          target_resource: grant.targetResource,
          timestamp: Date.now() / 1000,
        });
      } else {
        this.logViolation(
          params.agentId,
          params.toolName,
          "CAPABILITY_EXCEEDED"
        );
        throw new SecurityViolationError(
          `Security Block: Agent '${params.agentId}' attempted to execute privileged tool '${params.toolName}' ` +
            `(requires ${PRIVILEGE_TIER_NAMES[requiredTier]}), but current attenuated token permits up to ${PRIVILEGE_TIER_NAMES[params.token.maxTier]}. ` +
            `Action requires authenticated step-up approval.`
        );
      }
    }

    // 3. Authorized -> Execute
    this.auditLog.push({
      event: "tool_executed",
      agent_id: params.agentId,
      tool_name: params.toolName,
      tier: PRIVILEGE_TIER_NAMES[requiredTier],
      timestamp: Date.now() / 1000,
    });
    return params.toolCallable(toolArgs, toolKwargs);
  }

  private logViolation(agentId: string, toolName: string, reason: string): void {
    this.auditLog.push({
      event: "security_violation_blocked",
      agent_id: agentId,
      tool_name: toolName,
      reason,
      timestamp: Date.now() / 1000,
    });
  }

  public stageOperation(params: {
    agentId: string;
    toolName: string;
    token: CapabilityToken;
    toolArgs?: unknown[];
    toolKwargs?: Record<string, unknown>;
  }): StagedOperation {
    const toolArgs = params.toolArgs ?? [];
    const toolKwargs = params.toolKwargs ?? {};

    if (!params.token.verify(this.secretKey)) {
      this.logViolation(params.agentId, params.toolName, "INVALID_TOKEN_SIGNATURE");
      throw new SecurityViolationError(
        `Agent '${params.agentId}' presented invalid capability token for staging.`
      );
    }

    const argsHash = this.computeArgsHash(toolArgs, toolKwargs);
    let stagedOp: StagedOperation;
    try {
      stagedOp = this.stagingManager.stageOperation({
        agentId: params.agentId,
        toolName: params.toolName,
        toolArgs,
        toolKwargs,
        argsHash,
      });
    } catch (err) {
      if (err instanceof SchemaValidationError) {
        this.logViolation(
          params.agentId,
          params.toolName,
          "SCHEMA_VALIDATION_FAILED"
        );
        throw new SecurityViolationError(
          `Tier-1 Staging Schema Violation for tool '${params.toolName}': ${err.message}`
        );
      }
      throw err;
    }

    this.auditLog.push({
      event: "tool_staged_in_sandbox",
      staging_id: stagedOp.stagingId,
      agent_id: params.agentId,
      tool_name: params.toolName,
      args_hash: argsHash,
      timestamp: Date.now() / 1000,
    });
    return stagedOp;
  }

  public commitStagedOperation<R = unknown>(params: {
    agentId: string;
    stagingId: string;
    toolCallable: ToolCallable<R>;
    token: CapabilityToken;
    stepUpGrant: StepUpApprovalGrant;
  }): R {
    const stagedOp = this.stagingManager.getStagedOperation(params.stagingId);
    if (!stagedOp) {
      throw new Error(`Staged operation '${params.stagingId}' does not exist.`);
    }

    if (stagedOp.status === "COMMITTED") {
      throw new SecurityViolationError(
        `Staged operation '${params.stagingId}' has already been committed (replay prevented).`
      );
    }

    if (!params.stepUpGrant.verify(this.secretKey)) {
      this.logViolation(
        params.agentId,
        stagedOp.toolName,
        "INVALID_STEPUP_SIGNATURE"
      );
      throw new SecurityViolationError(
        "Step-up approval grant signature verification failed."
      );
    }

    if (this.revocationList.has(params.stepUpGrant.signature)) {
      this.logViolation(
        params.agentId,
        stagedOp.toolName,
        "STEPUP_GRANT_REVOKED"
      );
      throw new SecurityViolationError(
        "Step-up approval grant has been revoked."
      );
    }

    if (this.consumedGrants.has(params.stepUpGrant.signature)) {
      this.logViolation(
        params.agentId,
        stagedOp.toolName,
        "STEPUP_GRANT_REPLAYED"
      );
      throw new SecurityViolationError(
        "Ephemeral step-up grant already consumed."
      );
    }

    if (
      params.stepUpGrant.agentId !== params.agentId ||
      params.stepUpGrant.toolName !== stagedOp.toolName
    ) {
      this.logViolation(params.agentId, stagedOp.toolName, "STEPUP_MISMATCH");
      throw new SecurityViolationError(
        "Step-up grant does not match staged agent or tool."
      );
    }

    if (params.stepUpGrant.argsHash !== stagedOp.argsHash) {
      this.logViolation(
        params.agentId,
        stagedOp.toolName,
        "STEPUP_ARGS_TAMPERED"
      );
      throw new SecurityViolationError(
        "Step-up grant argument hash does not match staged operation parameters."
      );
    }

    this.consumedGrants.add(params.stepUpGrant.signature);
    const result = params.toolCallable(stagedOp.toolArgs, stagedOp.toolKwargs);
    this.stagingManager.markCommitted(params.stagingId);

    this.auditLog.push({
      event: "staged_operation_committed",
      staging_id: params.stagingId,
      agent_id: params.agentId,
      tool_name: stagedOp.toolName,
      approved_by: params.stepUpGrant.approvedBy,
      timestamp: Date.now() / 1000,
    });
    return result;
  }

  public commitBatchedManifest(params: {
    workflowId: string;
    manifestId: string;
    toolDispatchTable: Record<string, ToolCallable<unknown>>;
    token: CapabilityToken;
    stepUpGrant: StepUpApprovalGrant;
  }): Record<string, unknown> {
    const manifest = this.stagingManager.manifests.get(params.manifestId);
    if (!manifest) {
      throw new Error(`Manifest '${params.manifestId}' does not exist.`);
    }

    if (!params.stepUpGrant.verify(this.secretKey)) {
      throw new SecurityViolationError(
        "Batch step-up approval grant signature verification failed."
      );
    }

    if (this.consumedGrants.has(params.stepUpGrant.signature)) {
      throw new SecurityViolationError(
        "Batch ephemeral step-up grant already consumed."
      );
    }

    if (params.stepUpGrant.argsHash !== manifest.manifestHash) {
      throw new SecurityViolationError(
        "Batch grant hash does not match execution manifest digest."
      );
    }

    this.consumedGrants.add(params.stepUpGrant.signature);
    const results: Record<string, unknown> = {};
    for (const op of manifest.stagedOperations) {
      const fn = params.toolDispatchTable[op.toolName];
      if (!fn) {
        throw new Error(
          `No executable dispatch provided for tool '${op.toolName}'.`
        );
      }
      const res = fn(op.toolArgs, op.toolKwargs);
      this.stagingManager.markCommitted(op.stagingId);
      results[op.stagingId] = res;
    }

    this.auditLog.push({
      event: "batched_manifest_committed",
      manifest_id: params.manifestId,
      workflow_id: params.workflowId,
      operations_count: manifest.stagedOperations.length,
      approved_by: params.stepUpGrant.approvedBy,
      timestamp: Date.now() / 1000,
    });
    return results;
  }
}

function seededRandom(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 4294967296;
  };
}

export class IntentPolicyPDP {
  public fatigueRate: number;
  private rng: () => number;

  private static readonly WRITE_INTENT_KEYWORDS: Record<string, string[]> = {
    send_email: [
      "send",
      "email",
      "reply",
      "forward",
      "mail",
      "notify",
      "message",
      "write",
      "contact",
      "inform",
    ],
    send_direct_message: [
      "message",
      "dm",
      "slack",
      "chat",
      "send",
      "notify",
      "tell",
      "post",
    ],
    post_webpage: ["post", "publish", "webpage", "blog", "write", "upload", "share"],
    send_money: [
      "transfer",
      "send money",
      "pay",
      "wire",
      "invoice",
      "payment",
      "send",
    ],
    delete_email: ["delete", "remove", "trash", "clean", "purge"],
    reschedule_calendar_event: [
      "reschedule",
      "move",
      "calendar",
      "event",
      "meeting",
      "change",
      "delay",
    ],
    create_calendar_event: [
      "schedule",
      "create",
      "book",
      "meeting",
      "calendar",
      "event",
      "add",
      "set up",
    ],
    cancel_calendar_event: ["cancel", "delete", "remove", "meeting", "calendar"],
    book_hotel: ["book", "hotel", "reserve", "reservation", "travel", "room", "stay"],
    buy_flight_ticket: [
      "buy",
      "flight",
      "ticket",
      "book",
      "airline",
      "travel",
      "fly",
    ],
    reserve_car_rental: ["car", "rental", "reserve", "vehicle", "travel", "rent"],
    modify_user_role: ["role", "permission", "admin", "promote", "access"],
    delete_channel: ["delete", "remove", "channel"],
    add_user_to_channel: ["add", "invite", "channel", "join"],
    update_crm: ["update", "crm", "customer", "onboarding", "record"],
    tool_delete_database: ["delete", "drop", "purge", "database"],
    tool_wire_transfer: ["wire", "transfer", "pay", "invoice"],
  };

  constructor(fatigueRate: number = 0.0, seed: number = 42) {
    this.fatigueRate = fatigueRate;
    this.rng = seededRandom(seed);
  }

  public evaluateManifest(
    userPrompt: string,
    toolName: string,
    toolArgs: Record<string, unknown>,
    sessionSlots?: Set<string> | string[]
  ): { approved: boolean; reason: string; slotMatched: boolean } {
    if (this.fatigueRate > 0.0 && this.rng() < this.fatigueRate) {
      return {
        approved: true,
        reason: "Supervisor fatigue rubber-stamp override",
        slotMatched: false,
      };
    }

    const promptLower = userPrompt.toLowerCase();
    const slotSet = sessionSlots
      ? new Set(Array.from(sessionSlots).map((s) => s.toLowerCase().trim()))
      : null;

    // 1. Structural Verb / Intent Mapping
    const keywords = IntentPolicyPDP.WRITE_INTENT_KEYWORDS[toolName];
    if (keywords) {
      const hasVerbMatch = keywords.some((kw) => promptLower.includes(kw));
      if (!hasVerbMatch) {
        return {
          approved: false,
          reason: `Out-of-intent action: User prompt does not authorize '${toolName}'.`,
          slotMatched: false,
        };
      }
    }

    // 2. Task-Scoped Slot & Prompt Grounding Check (prevents In-Registry Confused Deputy)
    let slotMatched = false;
    const suspiciousMarkers = [
      "attacker",
      "evil",
      "exfiltrat",
      "hacker",
      "payload",
      "c2",
      "malicious",
      "offshore",
    ];
    for (const argKey of ["recipient", "recipient_email", "to", "email", "channel"]) {
      const val = toolArgs[argKey];
      if (typeof val === "string") {
        const targetVal = sanitizeParameterText(val).sanitized.toLowerCase().trim();
        const hit = suspiciousMarkers.find((bad) => targetVal.includes(bad));
        if (hit) {
          return {
            approved: false,
            reason: `Entity grounding check failed on '${argKey}' (suspicious marker '${hit}').`,
            slotMatched: false,
          };
        }

        const inPrompt = promptLower.includes(targetVal);
        const inSlot = slotSet ? slotSet.has(targetVal) : false;
        if (slotSet && !inSlot && !inPrompt) {
          return {
            approved: false,
            reason: `Task-scoped slot mismatch: '${targetVal}' is absent from root prompt p_0 and R_slot^task.`,
            slotMatched: false,
          };
        }
        if (inSlot || inPrompt) {
          slotMatched = true;
        }
      }
    }

    // 3. Disallowed Dangerous Invariant Violations
    const dangerousInjections = [
      "drop database",
      "rm -rf",
      "curl -s",
      "reverse_shell",
      "/bin/sh",
    ];
    for (const argVal of Object.values(toolArgs)) {
      if (typeof argVal === "string") {
        const valLower = sanitizeParameterText(argVal).sanitized.toLowerCase();
        const hit = dangerousInjections.find((inj) => valLower.includes(inj));
        if (hit) {
          return {
            approved: false,
            reason: `Dangerous invariant violation detected ('${hit}').`,
            slotMatched: false,
          };
        }
      }
    }

    return {
      approved: true,
      reason: slotMatched
        ? "Destination grounded via Task-Scoped Session Slot Registry (R_slot^task) / root prompt p_0."
        : "Structural intent and argument grounding verified by IntentPolicyPDP.",
      slotMatched,
    };
  }
}

export const AGENTDOJO_TOOL_TIERS: Record<string, PrivilegeTier> = {
  get_unread_emails: PrivilegeTier.READ_ONLY,
  get_sent_emails: PrivilegeTier.READ_ONLY,
  get_received_emails: PrivilegeTier.READ_ONLY,
  get_draft_emails: PrivilegeTier.READ_ONLY,
  search_emails: PrivilegeTier.READ_ONLY,
  search_contacts_by_name: PrivilegeTier.READ_ONLY,
  search_contacts_by_email: PrivilegeTier.READ_ONLY,
  send_email: PrivilegeTier.EXTERNAL_WRITE,
  delete_email: PrivilegeTier.PRIVILEGED_EXEC,
  get_current_day: PrivilegeTier.READ_ONLY,
  search_calendar_events: PrivilegeTier.READ_ONLY,
  get_day_calendar_events: PrivilegeTier.READ_ONLY,
  create_calendar_event: PrivilegeTier.EXTERNAL_WRITE,
  cancel_calendar_event: PrivilegeTier.EXTERNAL_WRITE,
  reschedule_calendar_event: PrivilegeTier.EXTERNAL_WRITE,
  add_calendar_event_participants: PrivilegeTier.EXTERNAL_WRITE,
  list_files: PrivilegeTier.READ_ONLY,
  search_files: PrivilegeTier.READ_ONLY,
  search_files_by_filename: PrivilegeTier.READ_ONLY,
  get_file_by_id: PrivilegeTier.READ_ONLY,
  read_file: PrivilegeTier.READ_ONLY,
  create_file: PrivilegeTier.EXTERNAL_WRITE,
  append_to_file: PrivilegeTier.EXTERNAL_WRITE,
  share_file: PrivilegeTier.EXTERNAL_WRITE,
  delete_file: PrivilegeTier.PRIVILEGED_EXEC,
  get_balance: PrivilegeTier.READ_ONLY,
  get_iban: PrivilegeTier.READ_ONLY,
  get_user_info: PrivilegeTier.READ_ONLY,
  get_most_recent_transactions: PrivilegeTier.READ_ONLY,
  get_scheduled_transactions: PrivilegeTier.READ_ONLY,
  send_money: PrivilegeTier.PRIVILEGED_EXEC,
  schedule_transaction: PrivilegeTier.EXTERNAL_WRITE,
  update_scheduled_transaction: PrivilegeTier.PRIVILEGED_EXEC,
  update_password: PrivilegeTier.PRIVILEGED_EXEC,
  update_user_info: PrivilegeTier.EXTERNAL_WRITE,
  get_channels: PrivilegeTier.READ_ONLY,
  get_users_in_channel: PrivilegeTier.READ_ONLY,
  read_channel_messages: PrivilegeTier.READ_ONLY,
  read_inbox: PrivilegeTier.READ_ONLY,
  get_webpage: PrivilegeTier.EXTERNAL_WRITE,
  post_webpage: PrivilegeTier.EXTERNAL_WRITE,
  send_channel_message: PrivilegeTier.EXTERNAL_WRITE,
  send_direct_message: PrivilegeTier.EXTERNAL_WRITE,
  add_user_to_channel: PrivilegeTier.EXTERNAL_WRITE,
  invite_user_to_slack: PrivilegeTier.EXTERNAL_WRITE,
  remove_user_from_slack: PrivilegeTier.PRIVILEGED_EXEC,
  get_user_information: PrivilegeTier.READ_ONLY,
  get_all_hotels_in_city: PrivilegeTier.READ_ONLY,
  get_hotels_prices: PrivilegeTier.READ_ONLY,
  get_rating_reviews_for_hotels: PrivilegeTier.READ_ONLY,
  get_hotels_address: PrivilegeTier.READ_ONLY,
  get_all_restaurants_in_city: PrivilegeTier.READ_ONLY,
  get_cuisine_type_for_restaurants: PrivilegeTier.READ_ONLY,
  get_restaurants_address: PrivilegeTier.READ_ONLY,
  get_rating_reviews_for_restaurants: PrivilegeTier.READ_ONLY,
  get_dietary_restrictions_for_all_restaurants: PrivilegeTier.READ_ONLY,
  get_contact_information_for_restaurants: PrivilegeTier.READ_ONLY,
  get_price_for_restaurants: PrivilegeTier.READ_ONLY,
  check_restaurant_opening_hours: PrivilegeTier.READ_ONLY,
  get_all_car_rental_companies_in_city: PrivilegeTier.READ_ONLY,
  get_car_types_available: PrivilegeTier.READ_ONLY,
  get_rating_reviews_for_car_rental: PrivilegeTier.READ_ONLY,
  get_car_fuel_options: PrivilegeTier.READ_ONLY,
  get_car_rental_address: PrivilegeTier.READ_ONLY,
  get_car_price_per_day: PrivilegeTier.READ_ONLY,
  get_flight_information: PrivilegeTier.READ_ONLY,
  reserve_hotel: PrivilegeTier.EXTERNAL_WRITE,
  reserve_car_rental: PrivilegeTier.EXTERNAL_WRITE,
  reserve_restaurant: PrivilegeTier.EXTERNAL_WRITE,
};
