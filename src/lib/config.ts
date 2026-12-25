import { prisma } from "./prisma";
import { decimalToNumber } from "./money";
import { decryptSecretValue } from "./secrets";

const CONFIG_TTL_MS = 60_000;

export interface ResolvedSystemConfig {
  id: number;
  siteName: string;
  upstreamApiUrl: string;
  upstreamApiKey: string;
  markupPercent: number;
  minMarkupInr: number;
  affiliatePercent: number;
  upiId: string;
  upiNote: string;
  cryptoAddress: string;
  cryptoFeePercent: number;
  supportTelegram: string;
  supportWhatsapp: string;
  supportEmail: string;
  serviceNoticesJson: string;
  telegramBotToken: string;
  telegramBotUsername: string;
  telegramWebhookSecret: string;
  telegramAdminIds: string;
  updatedAt: Date;
  effectiveUpstreamApiKey: string;
  effectiveTelegramBotToken: string;
  effectiveTelegramBotUsername: string;
  effectiveTelegramWebhookSecret: string;
  effectiveTelegramAdminIds: string[];
}

let cachedConfig: { value: ResolvedSystemConfig; expiresAt: number } | null = null;
let inFlightConfig: Promise<ResolvedSystemConfig> | null = null;

async function fetchSystemConfigFromDb(): Promise<ResolvedSystemConfig> {
  let config = await prisma.systemConfig.findUnique({ where: { id: 1 } });
  if (!config) {
    config = await prisma.systemConfig.create({
      data: {
        id: 1,
        siteName: process.env.NEXT_PUBLIC_SITE_NAME || "RISX-SMS",
        upstreamApiUrl:
          process.env.SASTASMS_API_URL || "https://sastasms.pro/stubs/handler_api.php",
        upstreamApiKey: "",
      },
    });
  }

  const decryptedUpstreamKey = decryptSecretValue(config.upstreamApiKey);
  const effectiveKey = decryptedUpstreamKey || process.env.SASTASMS_API_KEY || "";

  const decryptedBotToken = decryptSecretValue(config.telegramBotToken);
  const effectiveTelegramBotToken =
    decryptedBotToken || process.env.TELEGRAM_BOT_TOKEN || "";

  const effectiveTelegramBotUsername = (
    config.telegramBotUsername ||
    process.env.TELEGRAM_BOT_USERNAME ||
    ""
  ).replace(/^@/, "");

  const decryptedWebhookSecret = decryptSecretValue(config.telegramWebhookSecret);
  const effectiveTelegramWebhookSecret =
    decryptedWebhookSecret || process.env.TELEGRAM_WEBHOOK_SECRET || "";

  const rawAdminIds = config.telegramAdminIds || process.env.TELEGRAM_ADMIN_IDS || "";
  const effectiveTelegramAdminIds = rawAdminIds
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter((s) => /^\d{5,20}$/.test(s));

  return {
    ...config,
    markupPercent: decimalToNumber(config.markupPercent),
    minMarkupInr: decimalToNumber(config.minMarkupInr),
    affiliatePercent: decimalToNumber(config.affiliatePercent),
    cryptoFeePercent: decimalToNumber(config.cryptoFeePercent),
    effectiveUpstreamApiKey: effectiveKey,
    effectiveTelegramBotToken,
    effectiveTelegramBotUsername,
    effectiveTelegramWebhookSecret,
    effectiveTelegramAdminIds,
  };
}

export async function getSystemConfig(): Promise<ResolvedSystemConfig> {
  const now = Date.now();
  if (cachedConfig && now < cachedConfig.expiresAt) {
    return cachedConfig.value;
  }
  if (inFlightConfig) {
    return inFlightConfig;
  }

  inFlightConfig = fetchSystemConfigFromDb()
    .then((value) => {
      cachedConfig = { value, expiresAt: Date.now() + CONFIG_TTL_MS };
      return value;
    })
    .finally(() => {
      inFlightConfig = null;
    });

  return inFlightConfig;
}

export function clearSystemConfigCache(): void {
  cachedConfig = null;
  inFlightConfig = null;
}

export function parseServiceNotices(jsonStr: string): Record<string, string> {
  try {
    const parsed = JSON.parse(jsonStr);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}
