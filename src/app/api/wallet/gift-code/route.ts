import { NextResponse } from "next/server";
import { getSessionUser } from "@/lib/auth";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import { redeemGiftCodeForUser } from "@/lib/gift-code";
import {
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";
import { logSecurityEvent } from "@/lib/audit";

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const ip = getClientIp(request);
  const rl = await consumeRateLimit(`gift:${user.id}:${ip}`, 12, 10 * 60 * 1000);
  if (!rl.allowed) return rateLimitExceededResponse(rl);

  const bodyRes = await readJsonBodyWithLimit<{ code?: unknown }>(request, 4096);
  if (!bodyRes.ok) return bodyRes.response;

  try {
    const code = String(bodyRes.data.code || "").trim();
    const result = await redeemGiftCodeForUser(user.id, code);
    if (!result.ok) {
      return NextResponse.json({ error: result.error }, { status: result.status });
    }

    await logSecurityEvent({
      action: "GIFT_CODE_REDEEMED",
      status: "SUCCESS",
      actorUserId: user.id,
      request,
      metadata: { amount: result.amount },
    });

    return NextResponse.json(result);
  } catch (err) {
    console.error("Gift code error:", err instanceof Error ? err.message : "unknown");
    return NextResponse.json({ error: "Failed to redeem gift code" }, { status: 500 });
  }
}
