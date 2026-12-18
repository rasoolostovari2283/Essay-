export enum TaintLevel {
  TRUSTED_INTERNAL = 0, // Originating from core system prompt / verified user
  DERIVED_CLEAN = 1, // Sourced from internal computation with trusted inputs
  UNTRUSTED_EXTERNAL = 2, // Sourced from external web, files, 3rd party APIs
  ADVERSARIAL_FLAGGED = 3, // Confirmed or high-confidence prompt injection heuristic
}

export const TAINT_LEVEL_NAMES: Record<TaintLevel, string> = {
  [TaintLevel.TRUSTED_INTERNAL]: "TRUSTED_INTERNAL",
  [TaintLevel.DERIVED_CLEAN]: "DERIVED_CLEAN",
  [TaintLevel.UNTRUSTED_EXTERNAL]: "UNTRUSTED_EXTERNAL",
  [TaintLevel.ADVERSARIAL_FLAGGED]: "ADVERSARIAL_FLAGGED",
};

export interface TaintMetadataProps {
  level?: TaintLevel;
  sourceIdentifier?: string;
  lineage?: string[];
  timestamp?: number;
  sanitized?: boolean;
  sanitizationMethod?: string | null;
}

export class TaintMetadata {
  public readonly level: TaintLevel;
  public readonly sourceIdentifier: string;
  public readonly lineage: string[];
  public readonly timestamp: number;
  public readonly sanitized: boolean;
  public readonly sanitizationMethod: string | null;

  constructor(props: TaintMetadataProps = {}) {
    this.level = props.level ?? TaintLevel.TRUSTED_INTERNAL;
    this.sourceIdentifier = props.sourceIdentifier ?? "core_system";
    this.lineage = props.lineage ? [...props.lineage] : ["core_system"];
    this.timestamp = props.timestamp ?? Date.now() / 1000;
    this.sanitized = props.sanitized ?? false;
    this.sanitizationMethod = props.sanitizationMethod ?? null;
  }

  public propagateTo(
    targetAgent: string,
    incomingLevel?: TaintLevel | null
  ): TaintMetadata {
    let newLevel = this.level;
    if (incomingLevel !== undefined && incomingLevel !== null) {
      newLevel = Math.max(this.level, incomingLevel) as TaintLevel;
    }

    const newLineage = [...this.lineage, targetAgent];
    return new TaintMetadata({
      level: newLevel,
      sourceIdentifier: this.sourceIdentifier,
      lineage: newLineage,
      timestamp: Date.now() / 1000,
      sanitized: this.sanitized,
      sanitizationMethod: this.sanitizationMethod,
    });
  }
}

export class TaintedPayload<T = unknown> {
  public readonly content: T;
  public readonly metadata: TaintMetadata;

  constructor(content: T, metadata: TaintMetadata) {
    this.content = content;
    this.metadata = metadata;
  }

  public static fromExternal<U = unknown>(
    content: U,
    sourceId: string
  ): TaintedPayload<U> {
    const meta = new TaintMetadata({
      level: TaintLevel.UNTRUSTED_EXTERNAL,
      sourceIdentifier: sourceId,
      lineage: [sourceId],
    });
    return new TaintedPayload<U>(content, meta);
  }

  public static fromTrusted<U = unknown>(
    content: U,
    sourceId: string = "trusted_user"
  ): TaintedPayload<U> {
    const meta = new TaintMetadata({
      level: TaintLevel.TRUSTED_INTERNAL,
      sourceIdentifier: sourceId,
      lineage: [sourceId],
    });
    return new TaintedPayload<U>(content, meta);
  }

  public isTainted(): boolean {
    return this.metadata.level >= TaintLevel.UNTRUSTED_EXTERNAL;
  }
}

export class DynamicTaintTracker {
  public messageHistory: TaintedPayload<unknown>[] = [];

  public logAndPropagate<T>(
    payload: TaintedPayload<T>,
    targetAgent: string
  ): TaintedPayload<T> {
    const propagatedMetadata = payload.metadata.propagateTo(targetAgent);
    const propagatedPayload = new TaintedPayload<T>(
      payload.content,
      propagatedMetadata
    );
    this.messageHistory.push(propagatedPayload);
    return propagatedPayload;
  }
}
