import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import {
  generateApiKey,
  generateReferralCode,
  hashPassword,
  setSessionCookie,
} from "@/lib/auth";
import { verifyAndConsumeSignupOtp } from "@/lib/signup-otp";
import { validatePasswordStrength } from "@/lib/password";
import { decimalToNumber } from "@/lib/money";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import {
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";
import { logSecurityEvent } from "@/lib/audit";

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const ip = getClientIp(request);
  const rl = await consumeRateLimit(`register:ip:${ip}`, 10, 15 * 60 * 1000);
  if (!rl.allowed) {
    return rateLimitExceededResponse(rl);
  }

  const bodyRes = await readJsonBodyWithLimit<{
    name?: unknown;
    email?: unknown;
    password?: unknown;
    otp?: unknown;
    telegramUsername?: unknown;
    referralCode?: unknown;
  }>(request, 16_384);
  if (!bodyRes.ok) return bodyRes.response;

  try {
    const body = bodyRes.data;
    const name = String(body.name || "").trim();
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    const otp = String(body.otp || "").trim();
    const rawTg = body.telegramUsername ? String(body.telegramUsername).trim() : "";
    const telegramUsername = rawTg ? (rawTg.startsWith("@") ? rawTg : `@${rawTg}`) : null;
    const refCode = body.referralCode
      ? String(body.referralCode).trim().toUpperCase()
      : null;

    if (!name || name.length < 2 || name.length > 80) {
      return NextResponse.json(
        { error: "Full name must be between 2 and 80 characters" },
        { status: 400 }
      );
    }
    if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return NextResponse.json({ error: "Please enter a valid email address" }, { status: 400 });
    }
    if (telegramUsername && !/^@[a-zA-Z0-9_]{3,32}$/.test(telegramUsername)) {
      return NextResponse.json({ error: "Invalid Telegram username format" }, { status: 400 });
    }
    if (refCode && !/^[A-Z0-9]{4,16}$/.test(refCode)) {
      return NextResponse.json({ error: "Invalid referral code format" }, { status: 400 });
    }

    const pwCheck = validatePasswordStrength(password, { email, name });
    if (!pwCheck.ok) {
      return NextResponse.json({ error: pwCheck.error }, { status: 400 });
    }

    const otpRl = await consumeRateLimit(`register:otp:${ip}:${email}`, 8, 10 * 60 * 1000);
    if (!otpRl.allowed) {
      return rateLimitExceededResponse(otpRl);
    }

    const existing = await prisma.user.findUnique({
      where: { email },
      select: { id: true },
    });
    if (existing) {
      return NextResponse.json(
        { error: "Verification code expired or registration could not be completed" },
        { status: 400 }
      );
    }

    const otpCheck = await verifyAndConsumeSignupOtp(email, otp);
    if (!otpCheck.ok) {
      return NextResponse.json({ error: otpCheck.error }, { status: 400 });
    }

    let referredById: string | null = null;
    if (refCode) {
      const referrer = await prisma.user.findUnique({
        where: { referralCode: refCode },
        select: { id: true },
      });
      if (referrer) referredById = referrer.id;
    }

    const passwordHash = await hashPassword(password);
    const user = await prisma.user.create({
      data: {
        name,
        email,
        passwordHash,
        passwordUpdatedAt: new Date(),
        telegramUsername,
        referredById,
        apiKey: generateApiKey(),
        referralCode: generateReferralCode(),
      },
      select: {
        id: true,
        name: true,
        email: true,
        role: true,
        balance: true,
        currency: true,
      },
    });

    await setSessionCookie(user.id, {
      mfaVerified: false,
      ipAddress: ip,
      userAgent: request.headers.get("user-agent"),
    });

    await logSecurityEvent({
      action: "USER_REGISTERED",
      status: "SUCCESS",
      actorUserId: user.id,
      request,
    });

    return NextResponse.json(
      {
        user: {
          ...user,
          balance: decimalToNumber(user.balance),
        },
      },
      { status: 201 }
    );
  } catch (err) {
    console.error("Register error:", err instanceof Error ? err.message : "unknown");
    return NextResponse.json({ error: "Registration failed" }, { status: 500 });
  }
}
