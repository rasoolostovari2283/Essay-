import { NextResponse } from "next/server";

export async function GET() {
  const hasOpenRouter = Boolean(
    process.env.OPENROUTER_API_KEY?.trim() ||
      process.env.OPENROUTER_API_KEYS?.trim()
  );

  return NextResponse.json({
    status: "ok",
    runtime: "nodejs",
    framework: "GuardMAS TypeScript Engine",
    openrouterConfigured: hasOpenRouter,
  });
}
