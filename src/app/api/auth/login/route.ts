import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import {
  getMfaPendingTtlMs,
  setSessionCookie,
  verifyDummyPassword,
  verifyPassword,
} from "@/lib/auth";
import { decimalToNumber } from "@/lib/money";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import {
  clearRateLimit,
  consumeRateLimit,
  getClientIp,
  peekRateLimit,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";
import { decryptSecretValue } from "@/lib/secrets";
import { hashBackupCode, verifyTotpCode } from "@/lib/totp";
import { logSecurityEvent } from "@/lib/audit";

const LOGIN_WINDOW_MS = 10 * 60 * 1000;
const LOGIN_MAX_PER_ACCOUNT = 8;
const LOGIN_MAX_PER_IP = 30;

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const bodyRes = await readJsonBodyWithLimit<{
    email?: unknown;
    password?: unknown;
    totpCode?: unknown;
  }>(request, 16_384);
  if (!bodyRes.ok) return bodyRes.response;

  try {
    const body = bodyRes.data;
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    const totpCode = typeof body.totpCode === "string" ? body.totpCode.trim() : "";

    if (!email || !password || email.length > 254 || password.length > 128) {
      return NextResponse.json({ error: "Email and password are required" }, { status: 400 });
    }

    const clientIp = getClientIp(request);
    const ipLimit = await consumeRateLimit(`login:ip:${clientIp}`, LOGIN_MAX_PER_IP, LOGIN_WINDOW_MS);
    if (!ipLimit.allowed) {
      return rateLimitExceededResponse(ipLimit);
    }

    const acctKey = `login:acct:${clientIp}:${email}`;
    const acctLimit = await peekRateLimit(acctKey, LOGIN_MAX_PER_ACCOUNT);
    if (!acctLimit.allowed) {
      return rateLimitExceededResponse(
        acctLimit,
        `Too many failed attempts. Try again in ${acctLimit.retryAfterSeconds}s`
      );
    }

    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) {
      await verifyDummyPassword(password);
      await consumeRateLimit(acctKey, LOGIN_MAX_PER_ACCOUNT, LOGIN_WINDOW_MS);
      await logSecurityEvent({
        action: "LOGIN_FAILED",
        status: "FAILURE",
        request,
        metadata: { email, reason: "invalid_credentials" },
      });
      return NextResponse.json({ error: "Invalid email or password" }, { status: 401 });
    }

    const valid = await verifyPassword(password, user.passwordHash);
    if (!valid) {
      await consumeRateLimit(acctKey, LOGIN_MAX_PER_ACCOUNT, LOGIN_WINDOW_MS);
      await logSecurityEvent({
        action: "LOGIN_FAILED",
        status: "FAILURE",
        actorUserId: user.id,
        request,
        metadata: { reason: "invalid_credentials" },
      });
      return NextResponse.json({ error: "Invalid email or password" }, { status: 401 });
    }

    await clearRateLimit(acctKey);
    const ua = request.headers.get("user-agent");

    if (user.role === "ADMIN" && user.twoFactorEnabled) {
      if (!totpCode) {
        await setSessionCookie(user.id, {
          mfaVerified: false,
          ttlMs: getMfaPendingTtlMs(),
          ipAddress: clientIp,
          userAgent: ua,
        });
        await logSecurityEvent({
          action: "ADMIN_LOGIN_2FA_CHALLENGE",
          status: "SUCCESS",
          actorUserId: user.id,
          request,
        });
        return NextResponse.json({
          requiresTwoFactor: true,
          message: "Enter the 6-digit authenticator code to complete sign in",
        });
      }

      const secret = decryptSecretValue(user.twoFactorSecretEnc);
      const totpRes = secret ? verifyTotpCode(secret, totpCode) : { valid: false as const };
      let verified = totpRes.valid && (user.twoFactorLastStep === null || totpRes.step > user.twoFactorLastStep);

      if (verified && totpRes.valid) {
        await prisma.user.update({
          where: { id: user.id },
          data: { twoFactorLastStep: totpRes.step },
        });
      } else if (!totpRes.valid && user.twoFactorBackupCodes) {
        const storedHashes = JSON.parse(user.twoFactorBackupCodes) as string[];
        const candidateHash = hashBackupCode(user.id, totpCode);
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
        await consumeRateLimit(acctKey, LOGIN_MAX_PER_ACCOUNT, LOGIN_WINDOW_MS);
        await logSecurityEvent({
          action: "ADMIN_2FA_FAILED",
          status: "FAILURE",
          actorUserId: user.id,
          request,
        });
        return NextResponse.json({ error: "Invalid two-factor authentication code" }, { status: 401 });
      }
    }

    await setSessionCookie(user.id, {
      mfaVerified: user.role === "ADMIN" ? user.twoFactorEnabled : false,
      ipAddress: clientIp,
      userAgent: ua,
    });

    await logSecurityEvent({
      action: "LOGIN_SUCCESS",
      status: "SUCCESS",
      actorUserId: user.id,
      request,
      metadata: { role: user.role },
    });

    return NextResponse.json({
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        balance: decimalToNumber(user.balance),
        currency: user.currency,
        requiresTwoFactorSetup: user.role === "ADMIN" && !user.twoFactorEnabled,
      },
    });
  } catch (err) {
    console.error("Login error:", err instanceof Error ? err.message : "unknown");
    return NextResponse.json({ error: "Login failed" }, { status: 500 });
  }
}
