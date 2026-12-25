import { NextResponse } from "next/server";
import { getSessionUser } from "@/lib/auth";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import { buyNumberForUser } from "@/lib/orders";
import {
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const ip = getClientIp(request);
  const rl = await consumeRateLimit(`order:buy:${user.id}:${ip}`, 30, 60 * 1000);
  if (!rl.allowed) return rateLimitExceededResponse(rl);

  const bodyRes = await readJsonBodyWithLimit<{
    service?: unknown;
    country?: unknown;
    maxPrice?: unknown;
    operator?: unknown;
    exceptProviders?: unknown;
  }>(request, 8192);
  if (!bodyRes.ok) return bodyRes.response;

  try {
    const body = bodyRes.data;
    const service = String(body.service || "").trim();
    const country = body.country ? String(body.country).trim() : undefined;
    const maxPrice =
      body.maxPrice !== undefined && body.maxPrice !== null && body.maxPrice !== ""
        ? Number(body.maxPrice)
        : undefined;
    const operator = body.operator ? String(body.operator).trim() : undefined;
    const exceptProviders = body.exceptProviders
      ? String(body.exceptProviders).trim()
      : undefined;

    if (!service) {
      return NextResponse.json({ error: "Service code is required" }, { status: 400 });
    }

    const result = await buyNumberForUser({
      userId: user.id,
      service,
      country,
      maxPrice,
      operator,
      exceptProviders,
    });

    if (!result.ok) {
      return NextResponse.json(
        { error: result.message, code: result.code },
        { status: result.status }
      );
    }

    return NextResponse.json(
      { order: result.order, balance: result.balance },
      { status: 201 }
    );
  } catch (err) {
    console.error("Buy number error:", err instanceof Error ? err.message : "unknown");
    return NextResponse.json({ error: "Failed to purchase number" }, { status: 500 });
  }
}
