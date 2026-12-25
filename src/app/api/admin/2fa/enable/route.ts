import { NextResponse } from "next/server";
import { getSessionContext, rotateSessionCookie } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import {
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";
import { decryptSecretValue } from "@/lib/secrets";
import {
  generateBackupCodes,
  hashBackupCode,
  verifyTotpCode,
} from "@/lib/totp";
import { logSecurityEvent } from "@/lib/audit";

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const ctx = await getSessionContext();
  if (!ctx || ctx.user.role !== "ADMIN") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }
  if (ctx.user.twoFactorEnabled) {
    return NextResponse.json(
      { error: "Two-factor authentication is already enabled" },
      { status: 409 }
    );
  }

  const ip = getClientIp(request);
  const rl = await consumeRateLimit(`2fa:enable:${ip}:${ctx.user.id}`, 8, 10 * 60 * 1000);
  if (!rl.allowed) return rateLimitExceededResponse(rl);

  const bodyRes = await readJsonBodyWithLimit<{ code?: unknown }>(request, 4096);
  if (!bodyRes.ok) return bodyRes.response;

  const code = String(bodyRes.data.code || "").trim();
  const userRow = await prisma.user.findUnique({
    where: { id: ctx.user.id },
    select: { twoFactorSecretEnc: true },
  });

  const secret = decryptSecretValue(userRow?.twoFactorSecretEnc);
  if (!secret) {
    return NextResponse.json(
      { error: "Please initiate 2FA setup first" },
      { status: 400 }
    );
  }

  const check = verifyTotpCode(secret, code);
  if (!check.valid) {
    return NextResponse.json(
      { error: "Invalid 6-digit authenticator code" },
      { status: 400 }
    );
  }

  const backupCodes = generateBackupCodes(8);
  const hashedCodes = backupCodes.map((c) => hashBackupCode(ctx.user.id, c));

  await prisma.user.update({
    where: { id: ctx.user.id },
    data: {
      twoFactorEnabled: true,
      twoFactorBackupCodes: JSON.stringify(hashedCodes),
      twoFactorLastStep: check.step,
    },
  });

  await rotateSessionCookie(ctx.sessionId, { mfaVerified: true });

  await logSecurityEvent({
    action: "ADMIN_2FA_ENABLED",
    status: "SUCCESS",
    actorUserId: ctx.user.id,
    request,
  });

  return NextResponse.json({ ok: true, backupCodes });
}
