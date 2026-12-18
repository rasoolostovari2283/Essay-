import { NextRequest, NextResponse } from "next/server";
import {
  PRECOMPUTED_AGENTDOJO_RESULTS,
  PRECOMPUTED_ARCHETYPE_BREAKDOWN,
  PRECOMPUTED_EXPANDED_MODELS,
  PRECOMPUTED_LIVE_CLOSED_LOOP,
  PRECOMPUTED_MULTI_MODEL_RESULTS,
  PRECOMPUTED_REVIEW_COMPRESSION,
  runAblationStudy,
} from "@/lib/guardmas/benchmarks";

export async function GET() {
  const ablation = runAblationStudy();

  return NextResponse.json({
    ablation,
    reviewCompression: PRECOMPUTED_REVIEW_COMPRESSION,
    agentdojo: PRECOMPUTED_AGENTDOJO_RESULTS,
    multiModel: PRECOMPUTED_MULTI_MODEL_RESULTS,
    liveClosedLoop: PRECOMPUTED_LIVE_CLOSED_LOOP,
    archetypes: PRECOMPUTED_ARCHETYPE_BREAKDOWN,
    expandedModels: PRECOMPUTED_EXPANDED_MODELS,
  });
}

export async function POST(req: NextRequest) {
  try {
    const body = (await req.json()) as { study?: string };

    if (body.study === "ablation") {
      return NextResponse.json({ ablation: runAblationStudy() });
    }
    if (body.study === "compression") {
      return NextResponse.json({ reviewCompression: PRECOMPUTED_REVIEW_COMPRESSION });
    }

    return NextResponse.json({
      ablation: runAblationStudy(),
      reviewCompression: PRECOMPUTED_REVIEW_COMPRESSION,
    });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to run benchmark" },
      { status: 400 }
    );
  }
}
