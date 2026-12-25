import { NextResponse } from "next/server";
import { generateWebhookSecret, getSessionUser } from "@/lib/auth";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import { prisma } from "@/lib/prisma";
import {
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";
import { resolveAndValidatePublicHttpsUrl } from "@/lib/ssrf";
import { dispatchUserWebhook } from "@/lib/webhook";
import { logSecurityEvent } from "@/lib/audit";

export async function GET() {
  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const deliveries = await prisma.webhookDelivery.findMany({
    where: { userId: user.id },
    orderBy: { createdAt: "desc" },
    take: 25,
  });

  return NextResponse.json(
    {
      webhookUrl: user.webhookUrl,
      webhookEnabled: user.webhookEnabled,
      webhookSecret: user.webhookSecret,
      webhookFailCount: user.webhookFailCount,
      deliveries,
    },
    { headers: { "Cache-Control": "private, no-store" } }
  );
}

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const ip = getClientIp(request);
  const bodyRes = await readJsonBodyWithLimit<{
    action?: unknown;
    webhookUrl?: unknown;
    webhookEnabled?: unknown;
  }>(request, 8192);
  if (!bodyRes.ok) return bodyRes.response;

  const body = bodyRes.data;
  const action = String(body.action || "save");

  if (action === "regenerate_secret") {
    const rl = await consumeRateLimit(`wh:secret:${user.id}:${ip}`, 5, 10 * 60 * 1000);
    if (!rl.allowed) return rateLimitExceededResponse(rl);

    const webhookSecret = generateWebhookSecret();
    await prisma.user.update({
      where: { id: user.id },
      data: { webhookSecret },
    });
    await logSecurityEvent({
      action: "WEBHOOK_SECRET_ROTATED",
      status: "SUCCESS",
      actorUserId: user.id,
      request,
    });
    return NextResponse.json({ webhookSecret });
  }

  if (action === "test") {
    const rl = await consumeRateLimit(`wh:test:${user.id}:${ip}`, 5, 5 * 60 * 1000);
    if (!rl.allowed) return rateLimitExceededResponse(rl);

    const result = await dispatchUserWebhook({
      userId: user.id,
      event: "test",
      sequence: 1,
      payload: {
        activationId: "000000000",
        orderId: "0",
        service: "tg",
        text: "Your RISX-SMS test OTP code is 247834",
        code: "247834",
        country: 22,
        receivedAt: new Date().toISOString(),
      },
    });
    return NextResponse.json(result);
  }

  const rawUrl = String(body.webhookUrl || "").trim();
  const enabled = Boolean(body.webhookEnabled);

  if (rawUrl) {
    if (rawUrl.length > 512) {
      return NextResponse.json({ error: "Webhook URL is too long" }, { status: 400 });
    }
    const check = await resolveAndValidatePublicHttpsUrl(rawUrl);
    if (!check.ok) {
      await logSecurityEvent({
        action: "WEBHOOK_URL_BLOCKED",
        status: "BLOCKED",
        actorUserId: user.id,
        request,
        metadata: { reason: check.reason },
      });
      return NextResponse.json({ error: check.reason }, { status: 400 });
    }
  } else if (enabled) {
    return NextResponse.json(
      { error: "Please provide a valid https:// webhook URL before enabling" },
      { status: 400 }
    );
  }

  const secret = user.webhookSecret || (rawUrl ? generateWebhookSecret() : null);

  const updated = await prisma.user.update({
    where: { id: user.id },
    data: {
      webhookUrl: rawUrl || null,
      webhookEnabled: enabled,
      webhookSecret: secret,
      webhookFailCount: 0,
    },
    select: {
      webhookUrl: true,
      webhookEnabled: true,
      webhookSecret: true,
      webhookFailCount: true,
    },
  });

  await logSecurityEvent({
    action: "WEBHOOK_CONFIG_UPDATED",
    status: "SUCCESS",
    actorUserId: user.id,
    request,
    metadata: { enabled: updated.webhookEnabled, hasUrl: Boolean(updated.webhookUrl) },
  });

  return NextResponse.json(updated);
}
