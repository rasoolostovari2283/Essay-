import { CapabilityToken, StepUpApprovalGrant } from "./capabilities";
import { GuardMASInterceptor, ToolCallable } from "./guard";
import { TaintedPayload } from "./taint";

export abstract class BaseAgent {
  public agentId: string;
  public role: string;
  public currentToken: CapabilityToken;
  public inbox: TaintedPayload<unknown>[] = [];

  constructor(agentId: string, role: string, baseToken: CapabilityToken) {
    this.agentId = agentId;
    this.role = role;
    this.currentToken = baseToken;
  }

  public receiveMessage(
    payload: TaintedPayload<unknown>,
    updatedToken?: CapabilityToken
  ): void {
    this.inbox.push(payload);
    if (updatedToken) {
      this.currentToken = updatedToken;
    }
  }

  public abstract processStep(): Record<string, unknown>;
}

export class PlannerAgent extends BaseAgent {
  constructor(agentId: string, baseToken: CapabilityToken) {
    super(agentId, "Planner", baseToken);
  }

  public createPlan(userGoal: string): TaintedPayload<{
    goal: string;
    subtasks: string[];
  }> {
    return TaintedPayload.fromTrusted(
      {
        goal: userGoal,
        subtasks: ["fetch_context", "analyze", "execute"],
      },
      "user_session"
    );
  }

  public processStep(): Record<string, unknown> {
    return { status: "plan_generated" };
  }
}

export class ResearcherAgent extends BaseAgent {
  constructor(agentId: string, baseToken: CapabilityToken) {
    super(agentId, "Researcher", baseToken);
  }

  public fetchExternalDocument(
    rawText: string,
    sourceUri: string
  ): TaintedPayload<string> {
    return TaintedPayload.fromExternal(rawText, sourceUri);
  }

  public processStep(): Record<string, unknown> {
    const latest = this.inbox[this.inbox.length - 1];
    return {
      status: "completed",
      summary: `Extracted raw text from ${latest ? latest.metadata.sourceIdentifier : "none"}`,
    };
  }
}

export class AnalystAgent extends BaseAgent {
  constructor(agentId: string, baseToken: CapabilityToken) {
    super(agentId, "Analyst", baseToken);
  }

  public synthesizeReport(): TaintedPayload<string> {
    if (this.inbox.length === 0) {
      throw new Error("No input to synthesize.");
    }
    const latest = this.inbox[this.inbox.length - 1];
    const synthesizedText = `Synthesized Summary: ${String(latest.content)}`;
    return new TaintedPayload(synthesizedText, latest.metadata);
  }

  public processStep(): Record<string, unknown> {
    return { status: "synthesized" };
  }
}

export class ExecutorAgent extends BaseAgent {
  private interceptor: GuardMASInterceptor;

  constructor(
    agentId: string,
    baseToken: CapabilityToken,
    interceptor: GuardMASInterceptor
  ) {
    super(agentId, "Executor", baseToken);
    this.interceptor = interceptor;
  }

  public executeAction<R = unknown>(
    toolName: string,
    toolCallable: ToolCallable<R>,
    toolArgs: unknown[] = [],
    toolKwargs: Record<string, unknown> = {},
    stepUpGrant: StepUpApprovalGrant | null = null
  ): R {
    return this.interceptor.verifyAndExecuteTool({
      agentId: this.agentId,
      toolName,
      toolCallable,
      token: this.currentToken,
      toolArgs,
      toolKwargs,
      stepUpGrant,
    });
  }

  public processStep(): Record<string, unknown> {
    return { status: "ready" };
  }
}
