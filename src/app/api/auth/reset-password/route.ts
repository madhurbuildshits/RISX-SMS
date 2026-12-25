import { NextRequest, NextResponse } from "next/server";
import { consumePasswordResetToken, verifyPasswordResetToken } from "@/lib/password-reset";
import { validatePasswordStrength } from "@/lib/password";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import {
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";
import { logSecurityEvent } from "@/lib/audit";

export async function GET(request: NextRequest) {
  const ip = getClientIp(request);
  const rl = await consumeRateLimit(`reset-pw:get:${ip}`, 20, 15 * 60 * 1000);
  if (!rl.allowed) {
    return rateLimitExceededResponse(rl);
  }

  const token = request.nextUrl.searchParams.get("token") || "";
  const record = await verifyPasswordResetToken(token);
  if (!record) {
    return NextResponse.json({ valid: false }, { status: 400 });
  }
  return NextResponse.json(
    { valid: true },
    { headers: { "Cache-Control": "private, no-store" } }
  );
}

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const ip = getClientIp(request);
  const rl = await consumeRateLimit(`reset-pw:post:${ip}`, 10, 15 * 60 * 1000);
  if (!rl.allowed) {
    return rateLimitExceededResponse(rl);
  }

  const bodyRes = await readJsonBodyWithLimit<{ token?: unknown; password?: unknown }>(
    request,
    8192
  );
  if (!bodyRes.ok) return bodyRes.response;

  try {
    const token = String(bodyRes.data.token || "").trim();
    const password = String(bodyRes.data.password || "");

    if (!token) {
      return NextResponse.json({ error: "Missing reset token" }, { status: 400 });
    }

    const pwCheck = validatePasswordStrength(password);
    if (!pwCheck.ok) {
      return NextResponse.json({ error: pwCheck.error }, { status: 400 });
    }

    const res = await consumePasswordResetToken(token, password);
    if (!res.ok) {
      return NextResponse.json({ error: res.error }, { status: 400 });
    }

    await logSecurityEvent({
      action: "PASSWORD_RESET_COMPLETED",
      status: "SUCCESS",
      actorUserId: res.userId,
      request,
    });

    return NextResponse.json({ ok: true });
  } catch (err) {
    console.error("Reset password error:", err instanceof Error ? err.message : "unknown");
    return NextResponse.json({ error: "Failed to reset password" }, { status: 500 });
  }
}
