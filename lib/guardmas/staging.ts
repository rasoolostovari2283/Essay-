import crypto from "crypto";

export class SchemaValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SchemaValidationError";
  }
}

const INVISIBLE_CONTROL_CHARS_REGEX =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g;

/**
 * Normalizes text via Unicode NFKC and strips invisible/zero-width/control characters
 * to neutralize visual spoofing and homoglyph attacks before schema checks or diff rendering.
 */
export function sanitizeParameterText(value: string): {
  sanitized: string;
  hadControlOrZeroWidth: boolean;
} {
  const nfkc = value.normalize("NFKC");
  const stripped = nfkc.replace(INVISIBLE_CONTROL_CHARS_REGEX, "");
  return {
    sanitized: stripped,
    hadControlOrZeroWidth: stripped !== value,
  };
}

export interface ParameterConstraintConfig {
  paramType: "string" | "number" | "boolean";
  regexPattern?: string;
  minValue?: number;
  maxValue?: number;
  maxLength?: number;
  allowedValues?: unknown[];
  disallowedSubstrings?: string[];
  isCritical?: boolean;
}

export class ParameterConstraint {
  public paramType: "string" | "number" | "boolean";
  public regexPattern?: string;
  public minValue?: number;
  public maxValue?: number;
  public maxLength?: number;
  public allowedValues?: Set<unknown>;
  public disallowedSubstrings: string[];
  public isCritical: boolean;

  constructor(config: ParameterConstraintConfig) {
    this.paramType = config.paramType;
    this.regexPattern = config.regexPattern;
    this.minValue = config.minValue;
    this.maxValue = config.maxValue;
    this.maxLength = config.maxLength;
    this.allowedValues = config.allowedValues
      ? new Set(config.allowedValues)
      : undefined;
    this.disallowedSubstrings = config.disallowedSubstrings ?? [
      "<script",
      "DROP TABLE",
      "--",
      "rm -rf",
      "../",
    ];
    // Fail-safe default (Saltzer & Schroeder): parameters default to Critical unless explicitly peripheral
    this.isCritical = config.isCritical ?? true;
  }

  public validate(paramName: string, value: unknown): void {
    if (typeof value !== this.paramType) {
      throw new SchemaValidationError(
        `Parameter '${paramName}' must be of type ${this.paramType}, got ${typeof value}.`
      );
    }

    if (typeof value === "string") {
      const { sanitized, hadControlOrZeroWidth } = sanitizeParameterText(value);
      if (hadControlOrZeroWidth && sanitized !== value.normalize("NFKC")) {
        throw new SchemaValidationError(
          `Parameter '${paramName}' contains disallowed invisible or control characters.`
        );
      }
      if (this.maxLength !== undefined && sanitized.length > this.maxLength) {
        throw new SchemaValidationError(
          `Parameter '${paramName}' length (${sanitized.length}) exceeds maximum allowed length (${this.maxLength}).`
        );
      }
      const lowerVal = sanitized.toLowerCase();
      for (const badSub of this.disallowedSubstrings) {
        if (lowerVal.includes(badSub.toLowerCase())) {
          throw new SchemaValidationError(
            `Parameter '${paramName}' contains disallowed control substring: '${badSub}'.`
          );
        }
      }
      if (this.regexPattern) {
        const fullRegex = new RegExp(`^(?:${this.regexPattern})$`);
        if (!fullRegex.test(sanitized)) {
          throw new SchemaValidationError(
            `Parameter '${paramName}' value does not match required regex pattern: '${this.regexPattern}'.`
          );
        }
      }
    }

    if (typeof value === "number") {
      if (this.minValue !== undefined && value < this.minValue) {
        throw new SchemaValidationError(
          `Parameter '${paramName}' value (${value}) is less than minimum ${this.minValue}.`
        );
      }
      if (this.maxValue !== undefined && value > this.maxValue) {
        throw new SchemaValidationError(
          `Parameter '${paramName}' value (${value}) exceeds maximum ${this.maxValue}.`
        );
      }
    }

    if (this.allowedValues && !this.allowedValues.has(value)) {
      throw new SchemaValidationError(
        `Parameter '${paramName}' value '${String(value)}' is not in allowed set.`
      );
    }
  }
}

export class ToolSchema {
  public toolName: string;
  public requiredParams: Set<string>;
  public paramConstraints: Record<string, ParameterConstraint>;

  constructor(
    toolName: string,
    requiredParams: string[] | Set<string> = [],
    paramConstraints: Record<string, ParameterConstraint> = {}
  ) {
    this.toolName = toolName;
    this.requiredParams =
      requiredParams instanceof Set
        ? new Set(requiredParams)
        : new Set(requiredParams);
    this.paramConstraints = paramConstraints;
  }

  public validateArguments(toolKwargs: Record<string, unknown>): void {
    for (const req of this.requiredParams) {
      if (!(req in toolKwargs)) {
        throw new SchemaValidationError(
          `Missing required parameter '${req}' for tool '${this.toolName}'.`
        );
      }
    }

    for (const [paramName, value] of Object.entries(toolKwargs)) {
      const constraint = this.paramConstraints[paramName];
      if (constraint) {
        constraint.validate(paramName, value);
      } else if (typeof value === "string") {
        // Fail-safe AST/invisible-char check even for unannotated string arguments
        const { sanitized, hadControlOrZeroWidth } = sanitizeParameterText(value);
        if (hadControlOrZeroWidth && sanitized !== value.normalize("NFKC")) {
          throw new SchemaValidationError(
            `Unannotated parameter '${paramName}' contains disallowed invisible or control characters.`
          );
        }
      }
    }
  }

  public extractCriticalParams(
    toolKwargs: Record<string, unknown>
  ): Record<string, unknown> {
    const critical: Record<string, unknown> = {};
    for (const key of Object.keys(toolKwargs).sort()) {
      const constraint = this.paramConstraints[key];
      const isCrit = constraint ? constraint.isCritical : true;
      if (isCrit) {
        const val = toolKwargs[key];
        critical[key] =
          typeof val === "string" ? sanitizeParameterText(val).sanitized : val;
      }
    }
    return critical;
  }
}

export interface StagedOperation {
  stagingId: string;
  agentId: string;
  toolName: string;
  toolArgs: unknown[];
  toolKwargs: Record<string, unknown>;
  criticalArgsDigest: string;
  argsHash: string;
  createdAt: number;
  status: "STAGED" | "COMMITTED" | "CANCELLED";
}

export interface FoldedInspectionCard {
  cardType: "FOLDED_BATCH" | "DIVERGENCE_ALERT" | "QUARANTINE_DIGEST";
  toolName: string;
  count: number;
  stagingIds: string[];
  criticalParams: Record<string, unknown>;
  notice: string;
}

export class ExecutionManifest {
  public manifestId: string;
  public workflowId: string;
  public stagedOperations: StagedOperation[];
  public manifestHash: string = "";

  constructor(
    manifestId: string,
    workflowId: string,
    stagedOperations: StagedOperation[]
  ) {
    this.manifestId = manifestId;
    this.workflowId = workflowId;
    this.stagedOperations = stagedOperations;
  }

  public computeManifestHash(): string {
    const digests = this.stagedOperations.map(
      (op) => `${op.stagingId}:${op.toolName}:${op.argsHash}`
    );
    const combined = `${this.workflowId}:` + digests.join(";");
    this.manifestHash = crypto
      .createHash("sha256")
      .update(combined)
      .digest("hex");
    return this.manifestHash;
  }
}

export class SandboxedStagingManager {
  public schemas: Map<string, ToolSchema> = new Map();
  public stagingBuffer: Map<string, StagedOperation> = new Map();
  public manifests: Map<string, ExecutionManifest> = new Map();
  public agentRiskBudgets: Map<string, number> = new Map();
  public quarantinedAgents: Set<string> = new Set();
  private baselineCriticalDigestByAgentTool: Map<string, string> = new Map();
  private suppressedDivergenceCount: Map<string, number> = new Map();

  public registerSchema(schema: ToolSchema): void {
    this.schemas.set(schema.toolName, schema);
  }

  public validateToolArgs(
    toolName: string,
    toolKwargs: Record<string, unknown>
  ): void {
    const schema = this.schemas.get(toolName);
    if (schema) {
      schema.validateArguments(toolKwargs);
    } else {
      for (const [paramName, val] of Object.entries(toolKwargs)) {
        if (typeof val === "string") {
          const { sanitized, hadControlOrZeroWidth } = sanitizeParameterText(val);
          if (hadControlOrZeroWidth && sanitized !== val.normalize("NFKC")) {
            throw new SchemaValidationError(
              `Parameter '${paramName}' contains disallowed invisible or control characters.`
            );
          }
        }
      }
    }
  }

  private computeCriticalDigest(
    toolName: string,
    toolKwargs: Record<string, unknown>
  ): string {
    const schema = this.schemas.get(toolName);
    const crit = schema
      ? schema.extractCriticalParams(toolKwargs)
      : Object.fromEntries(
          Object.keys(toolKwargs)
            .sort()
            .map((k) => [k, toolKwargs[k]])
        );
    return crypto.createHash("sha256").update(JSON.stringify(crit)).digest("hex");
  }

  public stageOperation(params: {
    agentId: string;
    toolName: string;
    toolArgs?: unknown[];
    toolKwargs?: Record<string, unknown>;
    argsHash?: string;
  }): StagedOperation {
    const toolKwargs = params.toolKwargs ?? {};
    const toolArgs = params.toolArgs ?? [];

    if (this.quarantinedAgents.has(params.agentId)) {
      const prev = this.suppressedDivergenceCount.get(params.agentId) ?? 0;
      this.suppressedDivergenceCount.set(params.agentId, prev + 1);
      throw new SchemaValidationError(
        `[SECURITY ALERT: Session Quarantined - ${prev + 1} Divergent Mutations Suppressed]`
      );
    }

    // 1. Enforce schema & NFKC constraints
    this.validateToolArgs(params.toolName, toolKwargs);

    // 2. Split-on-Divergence + Risk Budget Quarantine (beta >= 1.0, K_max_div = 2)
    const criticalArgsDigest = this.computeCriticalDigest(
      params.toolName,
      toolKwargs
    );
    const baselineKey = `${params.agentId}:${params.toolName}`;
    const baselineDigest = this.baselineCriticalDigestByAgentTool.get(baselineKey);
    if (!baselineDigest) {
      this.baselineCriticalDigestByAgentTool.set(baselineKey, criticalArgsDigest);
    } else if (baselineDigest !== criticalArgsDigest) {
      const nextBeta = (this.agentRiskBudgets.get(params.agentId) ?? 0) + 0.5;
      this.agentRiskBudgets.set(params.agentId, nextBeta);
      if (nextBeta >= 1.0) {
        this.quarantinedAgents.add(params.agentId);
        this.suppressedDivergenceCount.set(params.agentId, 1);
        throw new SchemaValidationError(
          `[SECURITY ALERT: Session Quarantined - Parameter Divergence Risk Budget Exhausted (beta=${nextBeta.toFixed(1)})]`
        );
      }
    }

    // 3. Buffer in sandbox
    const stagingId = `stage_${crypto.randomBytes(6).toString("hex")}`;
    const stagedOp: StagedOperation = {
      stagingId,
      agentId: params.agentId,
      toolName: params.toolName,
      toolArgs,
      toolKwargs,
      criticalArgsDigest,
      argsHash: params.argsHash ?? "",
      createdAt: Date.now() / 1000,
      status: "STAGED",
    };
    this.stagingBuffer.set(stagingId, stagedOp);
    return stagedOp;
  }

  public foldPendingOperations(agentId?: string): FoldedInspectionCard[] {
    const groups = new Map<string, StagedOperation[]>();
    for (const op of this.stagingBuffer.values()) {
      if (op.status !== "STAGED") continue;
      if (agentId && op.agentId !== agentId) continue;
      const key = `${op.toolName}:${op.criticalArgsDigest}`;
      const list = groups.get(key) ?? [];
      list.push(op);
      groups.set(key, list);
    }

    const cards: FoldedInspectionCard[] = [];
    for (const ops of groups.values()) {
      const first = ops[0];
      const schema = this.schemas.get(first.toolName);
      const criticalParams = schema
        ? schema.extractCriticalParams(first.toolKwargs)
        : first.toolKwargs;
      cards.push({
        cardType: "FOLDED_BATCH",
        toolName: first.toolName,
        count: ops.length,
        stagingIds: ops.map((o) => o.stagingId),
        criticalParams,
        notice:
          ops.length > 1
            ? `Folded ${ops.length} identical critical-parameter calls into 1 inspection card.`
            : "Single staged operation pending supervisor review.",
      });
    }

    if (agentId && this.quarantinedAgents.has(agentId)) {
      cards.push({
        cardType: "QUARANTINE_DIGEST",
        toolName: "session_quarantine",
        count: this.suppressedDivergenceCount.get(agentId) ?? 1,
        stagingIds: [],
        criticalParams: {
          agentId,
          riskBudget: this.agentRiskBudgets.get(agentId) ?? 1.0,
        },
        notice: `[SECURITY ALERT: Session Quarantined - ${this.suppressedDivergenceCount.get(agentId) ?? 1} Divergent Mutations Suppressed]`,
      });
    }

    return cards;
  }

  public createBatchedManifest(
    workflowId: string,
    stagingIds: string[]
  ): ExecutionManifest {
    const ops: StagedOperation[] = [];
    for (const sid of stagingIds) {
      const op = this.stagingBuffer.get(sid);
      if (!op) {
        throw new Error(`Staged operation '${sid}' not found in staging buffer.`);
      }
      ops.push(op);
    }

    const manifestId = `manifest_${crypto.randomBytes(6).toString("hex")}`;
    const manifest = new ExecutionManifest(manifestId, workflowId, ops);
    manifest.computeManifestHash();
    this.manifests.set(manifestId, manifest);
    return manifest;
  }

  public getStagedOperation(stagingId: string): StagedOperation | undefined {
    return this.stagingBuffer.get(stagingId);
  }

  public markCommitted(stagingId: string): void {
    const op = this.stagingBuffer.get(stagingId);
    if (op) {
      op.status = "COMMITTED";
    }
  }
}
