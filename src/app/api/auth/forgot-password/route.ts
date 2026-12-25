import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { getSystemConfig } from "@/lib/config";
import { buildResetUrl, createPasswordResetToken } from "@/lib/password-reset";
import { sendPasswordResetEmail } from "@/lib/email";
import { sendTelegramPasswordReset } from "@/lib/telegram";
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
  const ipRl = await consumeRateLimit(`forgot-pw:ip:${ip}`, 8, 15 * 60 * 1000);
  if (!ipRl.allowed) {
    return rateLimitExceededResponse(ipRl);
  }

  const bodyRes = await readJsonBodyWithLimit<{ email?: unknown }>(request, 8192);
  if (!bodyRes.ok) return bodyRes.response;

  try {
    const rawIdentifier = String(bodyRes.data.email || "").trim();
    if (!rawIdentifier || rawIdentifier.length > 254) {
      return NextResponse.json({ error: "Please enter your email address" }, { status: 400 });
    }

    const email = rawIdentifier.toLowerCase();
    const idRl = await consumeRateLimit(`forgot-pw:id:${email}`, 4, 15 * 60 * 1000);
    if (!idRl.allowed) {
      return rateLimitExceededResponse(idRl);
    }

    const tgHandle = rawIdentifier.startsWith("@")
      ? rawIdentifier
      : `@${rawIdentifier}`;

    const user = await prisma.user.findFirst({
      where:
        rawIdentifier.includes("@") && rawIdentifier.includes(".")
          ? { email }
          : {
              OR: [
                { email },
                { telegramUsername: tgHandle },
                { telegramId: rawIdentifier },
              ],
            },
      select: {
        id: true,
        name: true,
        email: true,
        telegramId: true,
      },
    });

    if (user) {
      const cooldownCutoff = new Date(Date.now() - 45 * 1000);
      const recentToken = await prisma.passwordResetToken.findFirst({
        where: {
          userId: user.id,
          usedAt: null,
          createdAt: { gt: cooldownCutoff },
        },
        select: { id: true },
      });

      if (!recentToken) {
        const [rawToken, cfg] = await Promise.all([
          createPasswordResetToken(user.id),
          getSystemConfig(),
        ]);
        const resetUrl = buildResetUrl(undefined, rawToken);

        await Promise.allSettled([
          !user.email.endsWith("@telegram.local")
            ? sendPasswordResetEmail({
                to: user.email,
                name: user.name,
                resetUrl,
                siteName: cfg.siteName,
              })
            : Promise.resolve(),
          sendTelegramPasswordReset({
            telegramId: user.telegramId,
            name: user.name,
            resetUrl,
          }),
        ]);

        await logSecurityEvent({
          action: "PASSWORD_RESET_REQUESTED",
          status: "SUCCESS",
          actorUserId: user.id,
          request,
        });
      }
    }

    return NextResponse.json({
      ok: true,
      message:
        "If an account matches those details, a 30-minute reset link has been sent to its email and/or linked Telegram bot.",
    });
  } catch (err) {
    console.error("Forgot password error:", err instanceof Error ? err.message : "unknown");
    return NextResponse.json({ error: "Unable to process reset request" }, { status: 500 });
  }
}
