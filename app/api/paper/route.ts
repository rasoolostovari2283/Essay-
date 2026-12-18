import { NextResponse } from "next/server";
import { loadParsedPaper } from "@/lib/guardmas/paper";

export async function GET() {
  try {
    const paper = loadParsedPaper();
    return NextResponse.json(paper);
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to parse paper" },
      { status: 500 }
    );
  }
}
