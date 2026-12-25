import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { sendSignupOtpEmail } from "@/lib/email";
import { createSignupOtp, invalidateSignupOtp } from "@/lib/signup-otp";
import { getSystemConfig } from "@/lib/config";
import { validatePasswordStrength } from "@/lib/password";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import {
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const ip = getClientIp(request);
  const ipRl = await consumeRateLimit(`reg-otp:ip:${ip}`, 10, 15 * 60 * 1000);
  if (!ipRl.allowed) {
    return rateLimitExceededResponse(ipRl);
  }

  const bodyRes = await readJsonBodyWithLimit<{
    name?: unknown;
    email?: unknown;
    password?: unknown;
  }>(request, 16_384);
  if (!bodyRes.ok) return bodyRes.response;

  try {
    const body = bodyRes.data;
    const name = String(body.name || "").trim();
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    if (!name || name.length < 2 || name.length > 80) {
      return NextResponse.json(
        { error: "Full name must be between 2 and 80 characters" },
        { status: 400 }
      );
    }
    if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return NextResponse.json(
        { error: "Please enter a valid email address" },
        { status: 400 }
      );
    }

    const pwCheck = validatePasswordStrength(password, { email, name });
    if (!pwCheck.ok) {
      return NextResponse.json({ error: pwCheck.error }, { status: 400 });
    }

    const emailRl = await consumeRateLimit(`reg-otp:email:${email}`, 5, 15 * 60 * 1000);
    if (!emailRl.allowed) {
      return rateLimitExceededResponse(emailRl);
    }

    // Prevent user enumeration: do not disclose whether the email is already registered
    const existing = await prisma.user.findUnique({
      where: { email },
      select: { id: true },
    });
    if (existing) {
      return NextResponse.json({
        ok: true,
        message: "If this email is eligible, a verification code has been sent.",
        cooldownSeconds: 45,
      });
    }

    const created = await createSignupOtp(email);
    if (!created.ok) {
      return NextResponse.json(
        { error: created.error, retryAfterSeconds: created.retryAfterSeconds },
        { status: 429 }
      );
    }

    const cfg = await getSystemConfig().catch(() => null);
    const emailRes = await sendSignupOtpEmail({
      to: email,
      name,
      otp: created.otp,
      siteName: cfg?.siteName,
    });

    if (!emailRes.sent) {
      await invalidateSignupOtp(created.id);
      console.error("Signup OTP email failed:", emailRes.error);
      return NextResponse.json(
        {
          error:
            "Email service could not send the verification code. Please check SMTP configuration or contact support.",
        },
        { status: 503 }
      );
    }

    return NextResponse.json({
      ok: true,
      message: "If this email is eligible, a verification code has been sent.",
      cooldownSeconds: 45,
    });
  } catch (err) {
    console.error("Send signup OTP error:", err instanceof Error ? err.message : "unknown");
    return NextResponse.json(
      { error: "Unable to send verification code" },
      { status: 500 }
    );
  }
}
