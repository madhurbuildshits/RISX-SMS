import { NextResponse } from "next/server";
import { getSystemConfig } from "@/lib/config";
import { TelegramUpdate } from "@/lib/telegram";
import { handleTelegramUpdate } from "@/lib/telegram-bot";
import { timingSafeEqualStrings } from "@/lib/secrets";
import { readJsonBodyWithLimit } from "@/lib/csrf";
import { logSecurityEvent } from "@/lib/audit";

function verifySecretToken(headerToken: string | null, expectedSecret: string): boolean {
  if (!expectedSecret || expectedSecret.length < 16) return false;
  if (!headerToken) return false;
  return timingSafeEqualStrings(headerToken, expectedSecret);
}

export async function GET() {
  const cfg = await getSystemConfig();
  return NextResponse.json(
    {
      ok: true,
      configured: Boolean(cfg.effectiveTelegramBotToken),
      webhookProtected: Boolean(
        cfg.effectiveTelegramWebhookSecret && cfg.effectiveTelegramWebhookSecret.length >= 16
      ),
      botUsername: cfg.effectiveTelegramBotUsername || null,
    },
    { headers: { "Cache-Control": "private, no-store" } }
  );
}

export async function POST(request: Request) {
  const cfg = await getSystemConfig();
  const headerSecret = request.headers.get("x-telegram-bot-api-secret-token");

  if (!cfg.effectiveTelegramWebhookSecret || cfg.effectiveTelegramWebhookSecret.length < 16) {
    await logSecurityEvent({
      action: "TELEGRAM_WEBHOOK_UNCONFIGURED",
      status: "BLOCKED",
      request,
    });
    return NextResponse.json(
      { error: "Telegram webhook secret is not configured" },
      { status: 503 }
    );
  }

  if (!verifySecretToken(headerSecret, cfg.effectiveTelegramWebhookSecret)) {
    await logSecurityEvent({
      action: "TELEGRAM_WEBHOOK_UNAUTHORIZED",
      status: "BLOCKED",
      request,
    });
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const parsed = await readJsonBodyWithLimit<TelegramUpdate>(request, 128_000);
  if (!parsed.ok) return parsed.response;

  try {
    await handleTelegramUpdate(parsed.data);
  } catch (err) {
    console.error(
      "Telegram webhook error:",
      err instanceof Error ? err.message : "unknown"
    );
  }

  return NextResponse.json({ ok: true });
}
