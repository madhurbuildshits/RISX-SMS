import { NextResponse } from "next/server";
import { requireAdminSession } from "@/lib/auth";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import { decimalToNumber, isValidMoneyInput, toDecimal } from "@/lib/money";
import { prisma } from "@/lib/prisma";
import { logSecurityEvent } from "@/lib/audit";

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const adminCheck = await requireAdminSession();
  if (!adminCheck.ok) return adminCheck.response;
  const admin = adminCheck.ctx.user;

  const bodyRes = await readJsonBodyWithLimit<{
    toggleId?: unknown;
    code?: unknown;
    amount?: unknown;
    maxUses?: unknown;
  }>(request, 8192);
  if (!bodyRes.ok) return bodyRes.response;
  const body = bodyRes.data;

  if (body.toggleId) {
    const existing = await prisma.giftCode.findUnique({ where: { id: String(body.toggleId) } });
    if (!existing) return NextResponse.json({ error: "Not found" }, { status: 404 });
    const updated = await prisma.giftCode.update({
      where: { id: existing.id },
      data: { active: !existing.active },
    });
    await logSecurityEvent({
      action: "ADMIN_GIFT_CODE_TOGGLED",
      status: "SUCCESS",
      actorUserId: admin.id,
      request,
      metadata: { giftCodeId: existing.id, active: updated.active },
    });
    return NextResponse.json({
      giftCode: { ...updated, amount: decimalToNumber(updated.amount) },
    });
  }

  const code = String(body.code || "").trim().toUpperCase();
  const parsedAmount = isValidMoneyInput(body.amount, { minPaise: 100, maxPaise: 1_000_000 });
  const maxUses = Number(body.maxUses ?? 100);

  if (!/^[A-Z0-9_-]{3,40}$/.test(code)) {
    return NextResponse.json(
      { error: "Gift code must be 3–40 alphanumeric characters" },
      { status: 400 }
    );
  }
  if (!parsedAmount.ok) {
    return NextResponse.json({ error: parsedAmount.error }, { status: 400 });
  }
  if (!Number.isInteger(maxUses) || maxUses < 1 || maxUses > 100_000) {
    return NextResponse.json(
      { error: "maxUses must be an integer between 1 and 100,000" },
      { status: 400 }
    );
  }

  try {
    const giftCode = await prisma.giftCode.create({
      data: { code, amount: toDecimal(parsedAmount.paise), maxUses, active: true },
    });

    await logSecurityEvent({
      action: "ADMIN_GIFT_CODE_CREATED",
      status: "SUCCESS",
      actorUserId: admin.id,
      request,
      metadata: { giftCodeId: giftCode.id, code: giftCode.code, amount: parsedAmount.amount, maxUses },
    });

    return NextResponse.json(
      { giftCode: { ...giftCode, amount: decimalToNumber(giftCode.amount) } },
      { status: 201 }
    );
  } catch {
    return NextResponse.json({ error: "Gift code already exists" }, { status: 409 });
  }
}
