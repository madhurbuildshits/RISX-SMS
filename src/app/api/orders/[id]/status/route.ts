import { NextResponse } from "next/server";
import { getSessionUser } from "@/lib/auth";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import { decimalToNumber } from "@/lib/money";
import { prisma } from "@/lib/prisma";
import { syncOrderWithUpstream, updateOrderStatusForUser } from "@/lib/orders";
import {
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";

export async function GET(
  _request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  const { id } = await params;
  const orderId = Number(id);
  if (!Number.isInteger(orderId) || orderId <= 0) {
    return NextResponse.json({ error: "Invalid order ID" }, { status: 400 });
  }

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const existing = await prisma.order.findFirst({
    where: { id: orderId, userId: user.id },
  });
  if (!existing) {
    return NextResponse.json({ error: "Order not found" }, { status: 404 });
  }

  const synced = await syncOrderWithUpstream(orderId);
  const balance =
    synced && synced.refunded && !existing.refunded
      ? decimalToNumber(
          (
            await prisma.user.findUnique({
              where: { id: user.id },
              select: { balance: true },
            })
          )?.balance ?? user.balance
        )
      : user.balance;

  return NextResponse.json(
    {
      order: synced,
      balance,
    },
    { headers: { "Cache-Control": "private, no-store" } }
  );
}

export async function POST(
  request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const { id } = await params;
  const orderId = Number(id);
  if (!Number.isInteger(orderId) || orderId <= 0) {
    return NextResponse.json({ error: "Invalid order ID" }, { status: 400 });
  }

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const ip = getClientIp(request);
  const rl = await consumeRateLimit(`order:status:${user.id}:${ip}`, 60, 60 * 1000);
  if (!rl.allowed) return rateLimitExceededResponse(rl);

  const bodyRes = await readJsonBodyWithLimit<{ status?: unknown }>(request, 4096);
  if (!bodyRes.ok) return bodyRes.response;

  const order = await prisma.order.findFirst({
    where: { id: orderId, userId: user.id },
  });
  if (!order) {
    return NextResponse.json({ error: "Order not found" }, { status: 404 });
  }

  const statusAction = Number(bodyRes.data.status);

  const res = await updateOrderStatusForUser({ order, statusAction });
  if (!res.ok) {
    return NextResponse.json(
      { error: res.message, code: res.code, waitSeconds: res.waitSeconds },
      { status: 400 }
    );
  }

  return NextResponse.json({
    code: res.code,
    order: res.order,
    balance: res.balance ?? user.balance,
  });
}
