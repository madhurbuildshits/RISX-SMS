import { NextResponse } from "next/server";
import { getSessionContext, rotateSessionCookie } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { decimalToNumber } from "@/lib/money";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import {
  clearRateLimit,
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";
import { decryptSecretValue } from "@/lib/secrets";
import { hashBackupCode, verifyTotpCode } from "@/lib/totp";
import { logSecurityEvent } from "@/lib/audit";

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const ctx = await getSessionContext();
  if (!ctx) {
    return NextResponse.json({ error: "Authentication session expired. Please log in again." }, { status: 401 });
  }

  const clientIp = getClientIp(request);
  const rlKey = `2fa:verify:${clientIp}:${ctx.user.id}`;
  const rl = await consumeRateLimit(rlKey, 6, 10 * 60 * 1000);
  if (!rl.allowed) {
    return rateLimitExceededResponse(rl);
  }

  const bodyRes = await readJsonBodyWithLimit<{ code?: unknown }>(request, 4096);
  if (!bodyRes.ok) return bodyRes.response;

  const code = String(bodyRes.data.code || "").trim();
  if (!code) {
    return NextResponse.json({ error: "Verification code is required" }, { status: 400 });
  }

  const user = await prisma.user.findUnique({
    where: { id: ctx.user.id },
    select: {
      id: true,
      name: true,
      email: true,
      role: true,
      balance: true,
      currency: true,
      twoFactorEnabled: true,
      twoFactorSecretEnc: true,
      twoFactorBackupCodes: true,
      twoFactorLastStep: true,
    },
  });

  if (!user || !user.twoFactorEnabled) {
    return NextResponse.json({ error: "Two-factor authentication is not enabled" }, { status: 400 });
  }

  const secret = decryptSecretValue(user.twoFactorSecretEnc);
  const totpRes = secret ? verifyTotpCode(secret, code) : { valid: false as const };
  let verified = false;

  if (totpRes.valid) {
    if (user.twoFactorLastStep !== null && totpRes.step <= user.twoFactorLastStep) {
      return NextResponse.json(
        { error: "This code was already used. Wait for the next 30-second code." },
        { status: 401 }
      );
    }
    await prisma.user.update({
      where: { id: user.id },
      data: { twoFactorLastStep: totpRes.step },
    });
    verified = true;
  } else if (user.twoFactorBackupCodes) {
    const storedHashes = JSON.parse(user.twoFactorBackupCodes) as string[];
    const candidateHash = hashBackupCode(user.id, code);
    const idx = storedHashes.indexOf(candidateHash);
    if (idx !== -1) {
      storedHashes.splice(idx, 1);
      await prisma.user.update({
        where: { id: user.id },
        data: { twoFactorBackupCodes: JSON.stringify(storedHashes) },
      });
      verified = true;
    }
  }

  if (!verified) {
    await logSecurityEvent({
      action: "ADMIN_2FA_FAILED",
      status: "FAILURE",
      actorUserId: user.id,
      request,
    });
    return NextResponse.json({ error: "Invalid verification code" }, { status: 401 });
  }

  await clearRateLimit(rlKey);
  await rotateSessionCookie(ctx.sessionId, { mfaVerified: true });

  await logSecurityEvent({
    action: "ADMIN_2FA_VERIFIED",
    status: "SUCCESS",
    actorUserId: user.id,
    request,
  });

  return NextResponse.json({
    ok: true,
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      balance: decimalToNumber(user.balance),
      currency: user.currency,
    },
  });
}
