import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { hashPassword, requireAdminSession } from "@/lib/auth";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import { validatePasswordStrength } from "@/lib/password";
import { prisma } from "@/lib/prisma";
import { buildResetUrl, createPasswordResetToken } from "@/lib/password-reset";
import { sendTelegramPasswordReset } from "@/lib/telegram";
import { logSecurityEvent } from "@/lib/audit";

function generateTempPassword(): string {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghijkmnopqrstuvwxyz";
  const digits = "23456789";
  const symbols = "@#$%&*!";
  const all = upper + lower + digits + symbols;
  const pick = (pool: string) => pool[crypto.randomInt(0, pool.length)];
  const chars = [pick(upper), pick(lower), pick(digits), pick(symbols)];
  for (let i = 0; i < 10; i++) {
    chars.push(pick(all));
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

export async function POST(
  request: NextRequest,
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

  const bodyRes = await readJsonBodyWithLimit<{ mode?: unknown; password?: unknown }>(
    request,
    8192
  );
  if (!bodyRes.ok) return bodyRes.response;
  const body = bodyRes.data;
  const mode = body.mode === "link" ? "link" : "temp_password";

  const target = await prisma.user.findUnique({
    where: { id },
    select: { id: true, name: true, email: true, telegramId: true },
  });
  if (!target) {
    return NextResponse.json({ error: "User not found" }, { status: 404 });
  }

  if (mode === "link") {
    const rawToken = await createPasswordResetToken(target.id);
    const resetUrl = buildResetUrl(undefined, rawToken);
    const sentViaTelegram = await sendTelegramPasswordReset({
      telegramId: target.telegramId,
      name: target.name,
      resetUrl,
    });
    await logSecurityEvent({
      action: "ADMIN_USER_RESET_LINK_CREATED",
      status: "SUCCESS",
      actorUserId: admin.id,
      targetUserId: target.id,
      request,
    });
    return NextResponse.json({
      ok: true,
      mode: "link",
      resetUrl,
      sentViaTelegram,
      userEmail: target.email,
    });
  }

  const customPw = typeof body.password === "string" ? body.password.trim() : "";
  if (customPw) {
    const pwCheck = validatePasswordStrength(customPw, {
      email: target.email,
      name: target.name,
    });
    if (!pwCheck.ok) {
      return NextResponse.json({ error: pwCheck.error }, { status: 400 });
    }
  }

  const temporaryPassword = customPw || generateTempPassword();
  const passwordHash = await hashPassword(temporaryPassword);
  const now = new Date();

  await prisma.$transaction(async (tx) => {
    await tx.user.update({
      where: { id: target.id },
      data: { passwordHash, passwordUpdatedAt: now },
    });
    await tx.passwordResetToken.updateMany({
      where: { userId: target.id, usedAt: null },
      data: { usedAt: now },
    });
    await tx.session.updateMany({
      where: { userId: target.id, revokedAt: null },
      data: { revokedAt: now },
    });
  });

  await logSecurityEvent({
    action: "ADMIN_USER_TEMP_PASSWORD_SET",
    status: "SUCCESS",
    actorUserId: admin.id,
    targetUserId: target.id,
    request,
  });

  return NextResponse.json({
    ok: true,
    mode: "temp_password",
    temporaryPassword,
    userEmail: target.email,
  });
}
