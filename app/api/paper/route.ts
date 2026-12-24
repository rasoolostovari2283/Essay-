import { NextResponse } from "next/server";
import { loadParsedPaper } from "@/lib/guardmas/paper";

export async function GET(req: Request) {
  try {
    const variantParam = new URL(req.url).searchParams.get("variant");
    const variant = variantParam === "tdsc" ? "tdsc" : "full";
    const paper = loadParsedPaper(variant);
    return NextResponse.json(paper);
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to parse paper" },
      { status: 500 }
    );
  }
}
