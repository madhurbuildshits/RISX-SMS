import { NextResponse } from "next/server";
import { requireAdminSession } from "@/lib/auth";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import { processDepositDecision } from "@/lib/deposit";
import { notifyReferrerCommission, notifyUserDepositResult } from "@/lib/telegram";
import { logSecurityEvent } from "@/lib/audit";

export async function POST(
  request: Request,
  { params }: { params: Promise<{ id: string }> }
) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const adminCheck = await requireAdminSession();
  if (!adminCheck.ok) return adminCheck.response;
  const user = adminCheck.ctx.user;

  const { id } = await params;
  if (!id || id.length > 64) {
    return NextResponse.json({ error: "Invalid deposit ID" }, { status: 400 });
  }

  const bodyRes = await readJsonBodyWithLimit<{
    action?: unknown;
    adminNote?: unknown;
    expectedAmount?: unknown;
  }>(request, 8192);
  if (!bodyRes.ok) return bodyRes.response;
  const body = bodyRes.data;

  const action = String(body.action || "").toUpperCase();
  const adminNote = body.adminNote ? String(body.adminNote).trim().slice(0, 240) : null;
  const expectedAmount =
    typeof body.expectedAmount === "number" && Number.isFinite(body.expectedAmount)
      ? body.expectedAmount
      : undefined;

  if (action !== "APPROVE" && action !== "REJECT") {
    return NextResponse.json({ error: "Action must be APPROVE or REJECT" }, { status: 400 });
  }

  const result = await processDepositDecision({
    depositId: id,
    action: action as "APPROVE" | "REJECT",
    adminUserId: user.id,
    adminLabel: user.email,
    adminNote,
    expectedAmount,
  });

  if (!result.ok) {
    return NextResponse.json({ error: result.error }, { status: result.status });
  }

  await logSecurityEvent({
    action: action === "APPROVE" ? "DEPOSIT_APPROVED" : "DEPOSIT_REJECTED",
    status: "SUCCESS",
    actorUserId: user.id,
    targetUserId: result.dep.userId,
    request,
    metadata: {
      depositId: result.dep.id,
      method: result.dep.method,
      amount: result.dep.amount,
    },
  });

  await notifyUserDepositResult({
    telegramId: result.target?.telegramId,
    approved: action === "APPROVE",
    amount: result.dep.amount,
    method: result.dep.method,
    referenceCode: result.dep.referenceCode,
    newBalance: result.newBalance,
    note: adminNote,
  }).catch(() => {});

  if (result.commissionResult) {
    await notifyReferrerCommission({
      telegramId: result.commissionResult.referrerTelegramId,
      refereeName: result.commissionResult.refereeName,
      depositAmount: result.dep.amount,
      commissionAmount: result.commissionResult.commissionAmount,
      ratePercent: result.commissionResult.ratePercent,
      newBalance: result.commissionResult.newReferrerBalance,
    }).catch(() => {});
  }

  return NextResponse.json({ ok: true });
}
