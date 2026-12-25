import { NextResponse } from "next/server";
import { getSessionUser } from "@/lib/auth";
import { verifyCsrfRequest } from "@/lib/csrf";
import { regetOrderForUser } from "@/lib/orders";
import {
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";

export async function POST(
  request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  const csrfErr = verifyCsrfRequest(request);
  if (csrfErr) return csrfErr;

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const ip = getClientIp(request);
  const rl = await consumeRateLimit(`order:reget:${user.id}:${ip}`, 20, 60 * 1000);
  if (!rl.allowed) return rateLimitExceededResponse(rl);

  const { id } = await params;
  const orderId = Number(id);
  if (!Number.isInteger(orderId) || orderId <= 0) {
    return NextResponse.json({ error: "Invalid order ID" }, { status: 400 });
  }

  const res = await regetOrderForUser(orderId, user.id);
  if (!res.ok) {
    return NextResponse.json({ error: res.message, code: res.code }, { status: 400 });
  }

  return NextResponse.json({
    order: res.order,
    balance: res.balance ?? user.balance,
  });
}
