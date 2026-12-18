import { NextResponse } from "next/server";
import { runGuardMASTestSuite } from "@/lib/guardmas/tests";

export async function GET() {
  const report = runGuardMASTestSuite();
  return NextResponse.json(report);
}

export async function POST() {
  const report = runGuardMASTestSuite();
  return NextResponse.json(report);
}
