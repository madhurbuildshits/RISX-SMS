import { NextRequest, NextResponse } from "next/server";
import { getSessionUser } from "@/lib/auth";
import { decimalToNumber, round2 } from "@/lib/money";
import { prisma } from "@/lib/prisma";
import { serializeOrderForUser, syncOrderWithUpstream } from "@/lib/orders";

const ALLOWED_ORDER_STATUSES = new Set([
  "all",
  "active",
  "pending",
  "waiting_next",
  "completed",
  "cancelled",
  "expired",
  "failed",
]);

function isValidIsoDateOnly(val: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(val)) return false;
  const d = new Date(`${val}T00:00:00.000Z`);
  return !Number.isNaN(d.getTime());
}

export async function GET(request: NextRequest) {
  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json(
      { error: "Unauthorized" },
      { status: 401, headers: { "Cache-Control": "private, no-store" } }
    );
  }

  const sp = request.nextUrl.searchParams;
  const sync = sp.get("sync") === "1";

  if (sync) {
    const activeOrders = await prisma.order.findMany({
      where: { userId: user.id, status: { in: ["pending", "active", "waiting_next"] } },
      select: { id: true },
      take: 30,
    });
    await Promise.all(activeOrders.map((o) => syncOrderWithUpstream(o.id)));
  }

  const rawStatus = sp.get("status") || "all";
  const statusFilter = ALLOWED_ORDER_STATUSES.has(rawStatus) ? rawStatus : "all";
  const search = (sp.get("search") || "").trim().slice(0, 100).toLowerCase();
  const from = sp.get("from");
  const to = sp.get("to");
  const sort = sp.get("sort") || "newest";
  const page = Math.max(1, Math.min(1000, Number(sp.get("page") || 1) || 1));
  const limit = Math.min(250, Math.max(10, Number(sp.get("limit") || 250) || 250));

  const where: Record<string, unknown> = { userId: user.id };
  if (statusFilter !== "all") {
    if (statusFilter === "active") {
      where.status = { in: ["pending", "active", "waiting_next"] };
    } else {
      where.status = statusFilter;
    }
  }
  if ((from && isValidIsoDateOnly(from)) || (to && isValidIsoDateOnly(to))) {
    const createdAt: Record<string, Date> = {};
    if (from && isValidIsoDateOnly(from)) createdAt.gte = new Date(`${from}T00:00:00.000Z`);
    if (to && isValidIsoDateOnly(to)) createdAt.lte = new Date(`${to}T23:59:59.999Z`);
    where.createdAt = createdAt;
  }

  const orderBy =
    sort === "oldest"
      ? { createdAt: "asc" as const }
      : sort === "price_desc"
      ? { sellPrice: "desc" as const }
      : sort === "price_asc"
      ? { sellPrice: "asc" as const }
      : sort === "service_asc"
      ? { serviceName: "asc" as const }
      : { createdAt: "desc" as const };

  const [groupedStats, smsReceivedCount, ordersRaw, refreshedUser] = await Promise.all([
    prisma.order.groupBy({
      by: ["status", "refunded"],
      where: { userId: user.id },
      _count: { _all: true },
      _sum: { sellPrice: true },
    }),
    prisma.order.count({
      where: { userId: user.id, otpCode: { not: null } },
    }),
    prisma.order.findMany({
      where,
      orderBy,
      skip: (page - 1) * limit,
      take: limit,
    }),
    sync
      ? prisma.user.findUnique({
          where: { id: user.id },
          select: { balance: true },
        })
      : Promise.resolve({ balance: user.balance }),
  ]);

  let orders = ordersRaw.map(serializeOrderForUser);
  if (search) {
    orders = orders.filter(
      (o) =>
        o.serviceName.toLowerCase().includes(search) ||
        o.serviceCode.toLowerCase().includes(search) ||
        o.countryName.toLowerCase().includes(search) ||
        (o.phoneNumber || "").toLowerCase().includes(search) ||
        (o.otpCode || "").toLowerCase().includes(search) ||
        String(o.id).includes(search)
    );
  }

  let totalOrders = 0;
  let completedCount = 0;
  let activeCount = 0;
  let cancelledCount = 0;
  let totalSpent = 0;

  for (const row of groupedStats) {
    const cnt = row._count._all;
    totalOrders += cnt;
    if (row.status === "completed") completedCount += cnt;
    if (row.status === "pending" || row.status === "active" || row.status === "waiting_next") {
      activeCount += cnt;
    }
    if (row.status === "cancelled" || row.status === "expired" || row.status === "failed") {
      cancelledCount += cnt;
    }
    if (!row.refunded) {
      totalSpent += decimalToNumber(row._sum.sellPrice ?? 0);
    }
  }

  const successRate =
    totalOrders > 0 ? Math.round((smsReceivedCount / totalOrders) * 1000) / 10 : 0;

  return NextResponse.json(
    {
      orders,
      balance: decimalToNumber(refreshedUser?.balance ?? user.balance),
      stats: {
        totalOrders,
        completedCount,
        activeCount,
        cancelledCount,
        smsReceivedCount,
        totalSpent: round2(totalSpent),
        successRate,
      },
    },
    { headers: { "Cache-Control": "private, no-store" } }
  );
}
