import { NextRequest, NextResponse } from "next/server";
import { getSessionContext, getSessionUser, rotateSessionCookie } from "@/lib/auth";
import { getSystemConfig, parseServiceNotices } from "@/lib/config";

export async function GET(request: NextRequest) {
  const ctx = await getSessionContext();
  const user = await getSessionUser();
  if (!user || !ctx) {
    const optional = request.nextUrl.searchParams.get("optional") === "1";
    return NextResponse.json(
      { user: null },
      { status: optional ? 200 : 401, headers: { "Cache-Control": "private, no-store" } }
    );
  }

  if (ctx.needsRotation) {
    await rotateSessionCookie(ctx.sessionId, { mfaVerified: ctx.mfaVerified }).catch(() => {});
  }

  const { telegramId, ...safeUser } = user;
  const cfg = await getSystemConfig();
  return NextResponse.json(
    {
      user: {
        ...safeUser,
        telegramConnected: Boolean(telegramId),
      },
      config: {
        siteName: cfg.siteName,
        upstreamConfigured: Boolean(cfg.effectiveUpstreamApiKey),
        upiId: cfg.upiId,
        upiNote: cfg.upiNote,
        cryptoAddress: cfg.cryptoAddress,
        cryptoFeePercent: cfg.cryptoFeePercent,
        affiliatePercent: cfg.affiliatePercent,
        supportTelegram: cfg.supportTelegram,
        telegramBotUsername: cfg.effectiveTelegramBotUsername,
        serviceNotices: parseServiceNotices(cfg.serviceNoticesJson),
      },
    },
    { headers: { "Cache-Control": "private, no-store" } }
  );
}
