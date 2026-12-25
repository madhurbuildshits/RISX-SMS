import { NextResponse } from "next/server";
import { Prisma } from "@prisma/client";
import { requireAdminSession, revokeAllUserSessions } from "@/lib/auth";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import {
  addPaise,
  decimalToNumber,
  isValidMoneyInput,
  toDecimal,
} from "@/lib/money";
import { toPaise } from "@/lib/money";
import { prisma } from "@/lib/prisma";
import { logSecurityEvent } from "@/lib/audit";

export async function POST(
  request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const adminCheck = await requireAdminSession();
  if (!adminCheck.ok) return adminCheck.response;
  const admin = adminCheck.ctx.user;

  const { id } = await params;
  if (!id || id.length > 64) {
    return NextResponse.json({ error: "Invalid user ID" }, { status: 400 });
  }

  const bodyRes = await readJsonBodyWithLimit<{
    role?: unknown;
    amount?: unknown;
    note?: unknown;
  }>(request, 8192);
  if (!bodyRes.ok) return bodyRes.response;
  const body = bodyRes.data;

  if (typeof body.role === "string" && ["USER", "ADMIN"].includes(body.role)) {
    if (id === admin.id && body.role !== "ADMIN") {
      return NextResponse.json(
        { error: "Cannot demote your own admin account" },
        { status: 400 }
      );
    }
    const existing = await prisma.user.findUnique({ where: { id }, select: { id: true, role: true } });
    if (!existing) {
      return NextResponse.json({ error: "User not found" }, { status: 404 });
    }
    await prisma.user.update({ where: { id }, data: { role: body.role } });
    if (body.role !== existing.role) {
      await revokeAllUserSessions(id);
    }
    await logSecurityEvent({
      action: "ADMIN_ROLE_CHANGED",
      status: "SUCCESS",
      actorUserId: admin.id,
      targetUserId: id,
      request,
      metadata: { fromRole: existing.role, toRole: body.role },
    });
    return NextResponse.json({ ok: true });
  }

  const parsedDelta = isValidMoneyInput(body.amount, {
    minPaise: -10_000_000,
    maxPaise: 10_000_000,
  });
  if (!parsedDelta.ok || parsedDelta.paise === 0) {
    return NextResponse.json({ error: "Non-zero amount is required" }, { status: 400 });
  }
  const deltaPaise = parsedDelta.paise;
  const delta = parsedDelta.amount;
  const note = String(body.note || "Admin balance adjustment").trim().slice(0, 160);

  const res = await prisma.$transaction(async (tx) => {
    const locked = await tx.$queryRaw<Array<{ id: string; balance: Prisma.Decimal }>>`
      SELECT id, balance FROM "User" WHERE id = ${id} FOR UPDATE
    `;
    const target = locked[0];
    if (!target) return { ok: false as const, error: "User not found", status: 404 };

    const beforePaise = toPaise(target.balance);
    const afterPaise = addPaise(beforePaise, deltaPaise);
    if (afterPaise < 0) {
      return {
        ok: false as const,
        error: `Insufficient user balance (₹${decimalToNumber(target.balance).toFixed(2)}) for deduction`,
        status: 400,
      };
    }

    await tx.user.update({ where: { id }, data: { balance: toDecimal(afterPaise) } });
    await tx.transaction.create({
      data: {
        userId: id,
        type: "ADMIN_CREDIT",
        amount: toDecimal(Math.abs(deltaPaise)),
        balanceBefore: toDecimal(beforePaise),
        balanceAfter: toDecimal(afterPaise),
        description: `${delta >= 0 ? "+" : "-"}₹${Math.abs(delta).toFixed(2)} • ${note}`,
      },
    });
    return { ok: true as const, balance: decimalToNumber(toDecimal(afterPaise)) };
  });

  if (!res.ok) return NextResponse.json({ error: res.error }, { status: res.status });

  await logSecurityEvent({
    action: "ADMIN_BALANCE_ADJUSTMENT",
    status: "SUCCESS",
    actorUserId: admin.id,
    targetUserId: id,
    request,
    metadata: { delta, newBalance: res.balance, note },
  });

  return NextResponse.json(res);
}
