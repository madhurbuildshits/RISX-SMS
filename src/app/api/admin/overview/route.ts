import { NextRequest, NextResponse } from "next/server";
import { requireAdminSession } from "@/lib/auth";
import { getSystemConfig } from "@/lib/config";
import { decimalToNumber, round2 } from "@/lib/money";
import { prisma } from "@/lib/prisma";
import { fetchUpstreamBalance } from "@/lib/sastasms";

export async function GET(request: NextRequest) {
  const adminCheck = await requireAdminSession();
  if (!adminCheck.ok) return adminCheck.response;

  const checkBalance = request.nextUrl.searchParams.get("checkBalance") === "1";
  const userSearch = (request.nextUrl.searchParams.get("userSearch") || "").trim().slice(0, 100);
  const userWhere = userSearch
    ? {
        OR: [
          { name: { contains: userSearch, mode: "insensitive" as const } },
          { email: { contains: userSearch, mode: "insensitive" as const } },
        ],
      }
    : undefined;

  const [cfg, deposits, users, giftCodes, orderAgg, totalUsers, pendingDeposits] = await Promise.all([
    getSystemConfig(),
    prisma.depositRequest.findMany({
      include: { user: { select: { name: true, email: true } } },
      orderBy: { createdAt: "desc" },
      take: 100,
    }),
    prisma.user.findMany({
      where: userWhere,
      select: {
        id: true,
        name: true,
        email: true,
        role: true,
        twoFactorEnabled: true,
        balance: true,
        createdAt: true,
        _count: { select: { orders: true } },
      },
      orderBy: { createdAt: "desc" },
      take: 100,
    }),
    prisma.giftCode.findMany({ orderBy: { createdAt: "desc" }, take: 50 }),
    prisma.order.aggregate({
      _count: { id: true },
      _sum: { sellPrice: true, upstreamPrice: true },
      where: { refunded: false },
    }),
    prisma.user.count(),
    prisma.depositRequest.count({ where: { status: "PENDING" } }),
  ]);

  let upstreamBalance: { ok: boolean; balance?: number; error?: string } | null = null;
  if (checkBalance) {
    const res = await fetchUpstreamBalance();
    upstreamBalance = res.ok
      ? { ok: true, balance: res.data.balance }
      : { ok: false, error: res.message };
  }

  const sortedDeposits = [...deposits].sort((a, b) => {
    if (a.status === "PENDING" && b.status !== "PENDING") return -1;
    if (a.status !== "PENDING" && b.status === "PENDING") return 1;
    return b.createdAt.getTime() - a.createdAt.getTime();
  });

  return NextResponse.json(
    {
      config: {
        siteName: cfg.siteName,
        upstreamApiUrl: cfg.upstreamApiUrl,
        hasUpstreamApiKey: Boolean(cfg.effectiveUpstreamApiKey),
        upstreamApiKeyMasked: cfg.effectiveUpstreamApiKey
          ? `${cfg.effectiveUpstreamApiKey.slice(0, 6)}••••${cfg.effectiveUpstreamApiKey.slice(-4)}`
          : "",
        markupPercent: cfg.markupPercent,
        minMarkupInr: cfg.minMarkupInr,
        affiliatePercent: cfg.affiliatePercent,
        upiId: cfg.upiId,
        upiNote: cfg.upiNote,
        cryptoAddress: cfg.cryptoAddress,
        cryptoFeePercent: cfg.cryptoFeePercent,
        supportTelegram: cfg.supportTelegram,
        supportWhatsapp: cfg.supportWhatsapp,
        supportEmail: cfg.supportEmail,
        serviceNoticesJson: cfg.serviceNoticesJson,
        hasTelegramBotToken: Boolean(cfg.effectiveTelegramBotToken),
        telegramBotTokenMasked: cfg.effectiveTelegramBotToken
          ? `${cfg.effectiveTelegramBotToken.slice(0, 6)}••••${cfg.effectiveTelegramBotToken.slice(-4)}`
          : "",
        telegramBotUsername: cfg.effectiveTelegramBotUsername,
        telegramAdminIds: cfg.effectiveTelegramAdminIds.join(", "),
        hasTelegramWebhookSecret: Boolean(cfg.effectiveTelegramWebhookSecret),
      },
      upstreamBalance,
      stats: {
        totalUsers,
        pendingDeposits,
        paidOrders: orderAgg._count.id,
        grossRevenue: round2(decimalToNumber(orderAgg._sum.sellPrice ?? 0)),
        upstreamCost: round2(decimalToNumber(orderAgg._sum.upstreamPrice ?? 0)),
      },
      deposits: sortedDeposits.map((d) => ({
        ...d,
        amount: decimalToNumber(d.amount),
        feeAmount: decimalToNumber(d.feeAmount),
      })),
      users: users.map((u) => ({
        ...u,
        balance: decimalToNumber(u.balance),
      })),
      giftCodes: giftCodes.map((g) => ({
        ...g,
        amount: decimalToNumber(g.amount),
      })),
    },
    { headers: { "Cache-Control": "private, no-store" } }
  );
}
