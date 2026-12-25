import { NextRequest, NextResponse } from "next/server";
import { getSessionUser } from "@/lib/auth";
import { decimalToNumber } from "@/lib/money";
import { prisma } from "@/lib/prisma";
import { consumeRateLimit } from "@/lib/rate-limit";
import {
  getFamPayEmailConfig,
  syncAndAutoApproveFamPayDeposits,
} from "@/lib/fampay-email";

const ALLOWED_TX_TYPES = new Set([
  "all",
  "DEPOSIT",
  "SPEND",
  "REFUND",
  "COMMISSION",
  "BONUS",
  "ADMIN_CREDIT",
]);

export async function GET(request: NextRequest) {
  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json(
      { error: "Unauthorized" },
      { status: 401, headers: { "Cache-Control": "private, no-store" } }
    );
  }

  const sp = request.nextUrl.searchParams;
  const rawType = sp.get("type") || "all";
  const type = ALLOWED_TX_TYPES.has(rawType) ? rawType : "all";
  const page = Math.max(1, Math.min(1000, Number(sp.get("page") || 1) || 1));
  const limit = Math.min(200, Math.max(10, Number(sp.get("limit") || 200) || 200));

  const where: Record<string, unknown> = { userId: user.id };
  if (type !== "all") {
    where.type = type;
  }

  if (getFamPayEmailConfig().enabled) {
    const hasPendingUpi = await prisma.depositRequest.findFirst({
      where: {
        userId: user.id,
        method: "UPI",
        status: "PENDING",
        createdAt: { gte: new Date(Date.now() - 48 * 60 * 60 * 1000) },
      },
      select: { id: true },
    });
    if (hasPendingUpi) {
      const rl = await consumeRateLimit("fampay:tx-poll", 1, 12_000);
      if (rl.allowed) {
        await syncAndAutoApproveFamPayDeposits({ maxFetch: 15 }).catch(() => {});
      }
    }
  }

  const [transactions, depositRequests, totalTransactions] = await Promise.all([
    prisma.transaction.findMany({
      where,
      select: {
        id: true,
        type: true,
        amount: true,
        balanceBefore: true,
        balanceAfter: true,
        description: true,
        referenceId: true,
        createdAt: true,
      },
      orderBy: { createdAt: "desc" },
      skip: (page - 1) * limit,
      take: limit,
    }),
    prisma.depositRequest.findMany({
      where: { userId: user.id },
      select: {
        id: true,
        method: true,
        amount: true,
        feeAmount: true,
        referenceCode: true,
        status: true,
        adminNote: true,
        createdAt: true,
      },
      orderBy: { createdAt: "desc" },
      take: 30,
    }),
    prisma.transaction.count({ where }),
  ]);

  return NextResponse.json(
    {
      transactions: transactions.map((t) => ({
        ...t,
        amount: decimalToNumber(t.amount),
        balanceBefore: decimalToNumber(t.balanceBefore),
        balanceAfter: decimalToNumber(t.balanceAfter),
      })),
      depositRequests: depositRequests.map((d) => ({
        ...d,
        amount: decimalToNumber(d.amount),
        feeAmount: decimalToNumber(d.feeAmount),
      })),
      totalTransactions,
    },
    { headers: { "Cache-Control": "private, no-store" } }
  );
}
