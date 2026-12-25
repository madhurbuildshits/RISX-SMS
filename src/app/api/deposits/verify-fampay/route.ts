import { NextResponse } from "next/server";
import { timingSafeEqualStrings } from "@/lib/secrets";
import { logSecurityEvent } from "@/lib/audit";
import {
  getFamPayEmailConfig,
  syncAndAutoApproveFamPayDeposits,
} from "@/lib/fampay-email";

async function handleVerify(request: Request) {
  const expectedSecret = (process.env.CRON_SECRET || "").trim();
  if (!expectedSecret || expectedSecret.length < 16) {
    await logSecurityEvent({
      action: "FAMPAY_CRON_UNCONFIGURED",
      status: "BLOCKED",
      request,
    });
    return NextResponse.json(
      { error: "CRON_SECRET is not configured" },
      { status: 503, headers: { "Cache-Control": "private, no-store" } }
    );
  }

  const auth = request.headers.get("authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token || !timingSafeEqualStrings(token, expectedSecret)) {
    await logSecurityEvent({
      action: "FAMPAY_CRON_UNAUTHORIZED",
      status: "BLOCKED",
      request,
    });
    return NextResponse.json(
      { error: "Unauthorized" },
      { status: 401, headers: { "Cache-Control": "private, no-store" } }
    );
  }

  const cfg = getFamPayEmailConfig();
  if (!cfg.enabled) {
    return NextResponse.json(
      { ok: false, error: "FamApp email auto-verification is disabled or unconfigured" },
      { status: 200, headers: { "Cache-Control": "private, no-store" } }
    );
  }

  const res = await syncAndAutoApproveFamPayDeposits({
    maxFetch: 30,
    forceSync: true,
  });

  return NextResponse.json(
    { ok: true, ...res },
    { headers: { "Cache-Control": "private, no-store" } }
  );
}

export async function GET(request: Request) {
  return handleVerify(request);
}

export async function POST(request: Request) {
  return handleVerify(request);
}
