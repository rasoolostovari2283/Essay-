import crypto from "crypto";
import { TaintLevel, TaintMetadata } from "./taint";

export enum PrivilegeTier {
  NO_ACCESS = 0,
  READ_ONLY = 1, // Safe reading, local string manipulation, internal search
  INTERNAL_MUTATION = 2, // Modifying local scratchpad or transient agent memory
  EXTERNAL_WRITE = 3, // Writing to external databases, sending emails, mutating state
  PRIVILEGED_EXEC = 4, // Executing bash scripts, shell code, deleting resources, financial tx
}

export const PRIVILEGE_TIER_NAMES: Record<PrivilegeTier, string> = {
  [PrivilegeTier.NO_ACCESS]: "NO_ACCESS",
  [PrivilegeTier.READ_ONLY]: "READ_ONLY",
  [PrivilegeTier.INTERNAL_MUTATION]: "INTERNAL_MUTATION",
  [PrivilegeTier.EXTERNAL_WRITE]: "EXTERNAL_WRITE",
  [PrivilegeTier.PRIVILEGED_EXEC]: "PRIVILEGED_EXEC",
};

function safeCompareHex(a: string, b: string): boolean {
  if (!a || !b) return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export class CapabilityToken {
  public agentId: string;
  public maxTier: PrivilegeTier;
  public allowedTools: Set<string>;
  public issuedAt: number;
  public expiresAt: number | null;
  public sessionId: string;
  public branchId: string;
  public signature: string;

  constructor(
    agentId: string,
    maxTier: PrivilegeTier = PrivilegeTier.PRIVILEGED_EXEC,
    allowedTools: Set<string> | string[] = new Set(),
    issuedAt: number = Date.now() / 1000,
    expiresAt: number | null = null,
    signature: string = "",
    sessionId: string = "default",
    branchId: string = "main"
  ) {
    this.agentId = agentId;
    this.maxTier = maxTier;
    this.allowedTools =
      allowedTools instanceof Set ? new Set(allowedTools) : new Set(allowedTools);
    this.issuedAt = issuedAt;
    this.expiresAt = expiresAt;
    this.sessionId = sessionId;
    this.branchId = branchId;
    this.signature = signature;
  }

  public isToolAllowed(toolName: string, requiredTier: PrivilegeTier): boolean {
    if (requiredTier > this.maxTier) {
      return false;
    }
    if (this.allowedTools.size > 0 && !this.allowedTools.has(toolName)) {
      return false;
    }
    if (this.expiresAt !== null && Date.now() / 1000 > this.expiresAt) {
      return false;
    }
    return true;
  }

  private canonicalMessage(): string {
    const sortedTools = Array.from(this.allowedTools).sort().join(",");
    const lp = (v: unknown): string => {
      const s = v === null || v === undefined ? "" : String(v);
      return `${Buffer.byteLength(s, "utf8")}:${s}|`;
    };
    const expStr = this.expiresAt === null ? "NONE" : String(this.expiresAt);
    return (
      "CAP|" +
      lp(this.sessionId) +
      lp(this.branchId) +
      lp(this.agentId) +
      lp(this.maxTier) +
      lp(sortedTools) +
      lp(this.issuedAt) +
      lp(expStr)
    );
  }

  public sign(secretKey: Buffer | string): string {
    this.signature = crypto
      .createHmac("sha256", secretKey)
      .update(this.canonicalMessage())
      .digest("hex");
    return this.signature;
  }

  public verify(secretKey: Buffer | string): boolean {
    if (this.expiresAt !== null && Date.now() / 1000 > this.expiresAt) {
      return false;
    }
    const expected = crypto
      .createHmac("sha256", secretKey)
      .update(this.canonicalMessage())
      .digest("hex");
    return safeCompareHex(this.signature, expected);
  }
}

export class StepUpApprovalGrant {
  public agentId: string;
  public toolName: string;
  public targetResource: string;
  public argsHash: string;
  public approvedBy: string;
  public issuedAt: number;
  public expiresAt: number | null;
  public sessionId: string;
  public branchId: string;
  public nonce: string;
  public signature: string;

  constructor(params: {
    agentId: string;
    toolName: string;
    targetResource: string;
    argsHash?: string;
    approvedBy?: string;
    issuedAt?: number;
    expiresAt?: number | null;
    sessionId?: string;
    branchId?: string;
    nonce?: string;
    signature?: string;
  }) {
    this.agentId = params.agentId;
    this.toolName = params.toolName;
    this.targetResource = params.targetResource;
    this.argsHash = params.argsHash ?? "";
    this.approvedBy = params.approvedBy ?? "human_supervisor";
    this.issuedAt = params.issuedAt ?? Date.now() / 1000;
    this.expiresAt = params.expiresAt ?? null;
    this.sessionId = params.sessionId ?? "default";
    this.branchId = params.branchId ?? "main";
    this.nonce = params.nonce ?? crypto.randomBytes(12).toString("hex");
    this.signature = params.signature ?? "";
  }

  private canonicalMessage(): string {
    const lp = (v: unknown): string => {
      const s = v === null || v === undefined ? "" : String(v);
      return `${Buffer.byteLength(s, "utf8")}:${s}|`;
    };
    const expStr = this.expiresAt === null ? "NONE" : String(this.expiresAt);
    return (
      "STEPUP|" +
      lp(this.sessionId) +
      lp(this.branchId) +
      lp(this.agentId) +
      lp(this.toolName) +
      lp(this.targetResource) +
      lp(this.argsHash) +
      lp(this.approvedBy) +
      lp(this.issuedAt) +
      lp(expStr) +
      lp(this.nonce)
    );
  }

  public sign(secretKey: Buffer | string): string {
    this.signature = crypto
      .createHmac("sha256", secretKey)
      .update(this.canonicalMessage())
      .digest("hex");
    return this.signature;
  }

  public verify(secretKey: Buffer | string): boolean {
    if (this.expiresAt !== null && Date.now() / 1000 > this.expiresAt) {
      return false;
    }
    const expected = crypto
      .createHmac("sha256", secretKey)
      .update(this.canonicalMessage())
      .digest("hex");
    return safeCompareHex(this.signature, expected);
  }
}

export class CapabilityAttenuator {
  public secretKey: Buffer | string;

  constructor(secretKey: Buffer | string = "guardmas_secure_runtime_key") {
    this.secretKey = secretKey;
  }

  public attenuateForPayload(
    baseToken: CapabilityToken,
    incomingMetadata: TaintMetadata,
    targetAgentId: string
  ): CapabilityToken {
    let attenuatedTier = baseToken.maxTier;
    const filteredTools = new Set(baseToken.allowedTools);

    if (incomingMetadata.level >= TaintLevel.UNTRUSTED_EXTERNAL) {
      attenuatedTier = Math.min(attenuatedTier, PrivilegeTier.READ_ONLY);
    } else if (incomingMetadata.level === TaintLevel.DERIVED_CLEAN) {
      // Fail-safe default (Sec. IV-A): any non-TRUSTED level triggers identical attenuation.
      attenuatedTier = Math.min(attenuatedTier, PrivilegeTier.READ_ONLY);
    }

    const newToken = new CapabilityToken(
      targetAgentId,
      attenuatedTier,
      filteredTools,
      baseToken.issuedAt,
      baseToken.expiresAt,
      "",
      baseToken.sessionId,
      baseToken.branchId
    );
    newToken.sign(this.secretKey);
    return newToken;
  }
}
