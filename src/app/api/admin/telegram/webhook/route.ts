import crypto from "crypto";
import { NextResponse } from "next/server";
import { requireAdminSession } from "@/lib/auth";
import { clearSystemConfigCache, getSystemConfig } from "@/lib/config";
import { getAllowedAppOrigins, readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import { prisma } from "@/lib/prisma";
import { encryptSecretValue } from "@/lib/secrets";
import { logSecurityEvent } from "@/lib/audit";
import {
  getTelegramMe,
  setTelegramMyCommands,
  setTelegramWebhook,
} from "@/lib/telegram";

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const adminCheck = await requireAdminSession();
  if (!adminCheck.ok) return adminCheck.response;
  const admin = adminCheck.ctx.user;

  const parsed = await readJsonBodyWithLimit<{
    telegramBotToken?: string;
    baseUrl?: string;
  }>(request, 16_384);
  if (!parsed.ok) return parsed.response;
  const body = parsed.data;

  const cfg = await getSystemConfig();
  const token =
    typeof body.telegramBotToken === "string" && body.telegramBotToken.trim()
      ? body.telegramBotToken.trim()
      : cfg.effectiveTelegramBotToken;

  if (!token) {
    return NextResponse.json(
      { error: "Telegram Bot Token is required before registering webhook" },
      { status: 400 }
    );
  }

  const secret =
    cfg.effectiveTelegramWebhookSecret && cfg.effectiveTelegramWebhookSecret.length >= 16
      ? cfg.effectiveTelegramWebhookSecret
      : crypto.randomBytes(24).toString("hex");

  const reqUrl = new URL(request.url);
  let customBaseUrl = reqUrl.origin;
  if (typeof body.baseUrl === "string" && body.baseUrl.trim()) {
    try {
      const targetOrigin = new URL(body.baseUrl.trim()).origin.toLowerCase();
      const allowedOrigins = getAllowedAppOrigins(request);
      if (!allowedOrigins.has(targetOrigin)) {
        return NextResponse.json(
          { error: "baseUrl must match an allowed application origin" },
          { status: 400 }
        );
      }
      customBaseUrl = targetOrigin;
    } catch {
      return NextResponse.json({ error: "Invalid baseUrl" }, { status: 400 });
    }
  }

  if (!customBaseUrl.startsWith("https://")) {
    return NextResponse.json(
      {
        error:
          "Telegram requires an HTTPS webhook URL. Deploy to Vercel (or use an HTTPS tunnel) and try again.",
      },
      { status: 400 }
    );
  }

  const meRes = await getTelegramMe(token);
  if (!meRes.ok) {
    return NextResponse.json(
      { error: `Invalid Bot Token: ${meRes.description}` },
      { status: 400 }
    );
  }

  const webhookUrl = `${customBaseUrl}/api/telegram/webhook`;
  const hookRes = await setTelegramWebhook(webhookUrl, secret, token);
  if (!hookRes.ok) {
    return NextResponse.json(
      { error: `Failed to set webhook: ${hookRes.description}` },
      { status: 400 }
    );
  }

  await setTelegramMyCommands(token).catch(() => {});

  const botUsername = meRes.result.username || cfg.effectiveTelegramBotUsername || "";
  await prisma.systemConfig.upsert({
    where: { id: 1 },
    update: {
      telegramBotToken: encryptSecretValue(token),
      telegramWebhookSecret: encryptSecretValue(secret),
      ...(botUsername ? { telegramBotUsername: botUsername } : {}),
    },
    create: {
      id: 1,
      telegramBotToken: encryptSecretValue(token),
      telegramWebhookSecret: encryptSecretValue(secret),
      telegramBotUsername: botUsername,
    },
  });

  clearSystemConfigCache();

  await logSecurityEvent({
    action: "TELEGRAM_WEBHOOK_REGISTERED",
    status: "SUCCESS",
    actorUserId: admin.id,
    request,
    metadata: { botUsername, webhookUrl },
  });

  return NextResponse.json({
    ok: true,
    botUsername,
    webhookUrl,
  });
}
