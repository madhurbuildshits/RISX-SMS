import crypto from "crypto";
import { prisma } from "./prisma";
import {
  isValidPublicHttpsUrlSync,
  postJsonToPinnedHttpsUrl,
  resolveAndValidatePublicHttpsUrl,
} from "./ssrf";

export function isValidPublicWebhookUrl(rawUrl: string): { valid: boolean; reason?: string } {
  return isValidPublicHttpsUrlSync(rawUrl);
}

export interface WebhookSmsPayload {
  activationId: string;
  orderId: string;
  service: string;
  text: string;
  code: string;
  country: number;
  receivedAt: string;
}

export async function dispatchUserWebhook(params: {
  userId: string;
  event: "sms" | "test";
  sequence?: number;
  payload: WebhookSmsPayload;
}) {
  const user = await prisma.user.findUnique({
    where: { id: params.userId },
    select: {
      id: true,
      webhookUrl: true,
      webhookEnabled: true,
      webhookSecret: true,
      webhookFailCount: true,
    },
  });

  if (!user || !user.webhookUrl) {
    return { skipped: true, reason: "No webhook URL configured" };
  }
  if (params.event === "sms" && !user.webhookEnabled) {
    return { skipped: true, reason: "Webhook disabled" };
  }
  if (!user.webhookSecret) {
    return { skipped: true, reason: "Webhook signing secret not configured" };
  }

  const resolved = await resolveAndValidatePublicHttpsUrl(user.webhookUrl);
  if (!resolved.ok) {
    return { skipped: true, reason: resolved.reason };
  }

  const rawBody = JSON.stringify(params.payload);
  const sigHex = crypto
    .createHmac("sha256", user.webhookSecret)
    .update(rawBody)
    .digest("hex");
  const deliveryId = crypto.randomUUID();
  const timestamp = String(Math.floor(Date.now() / 1000));

  const start = Date.now();
  let statusCode: number | null = null;
  let success = false;
  let errorMessage: string | null = null;

  try {
    const res = await postJsonToPinnedHttpsUrl({
      url: resolved.url,
      pinnedIp: resolved.pinnedIp,
      pinnedFamily: resolved.pinnedFamily,
      timeoutMs: 8000,
      headers: {
        "Content-Type": "application/json",
        "User-Agent": "RISX-SMS-Webhook/1.0",
        "X-Signature": sigHex,
        "X-Webhook-Signature": `sha256=${sigHex}`,
        "X-Webhook-Delivery": deliveryId,
        "X-Webhook-Sequence": String(params.sequence ?? 1),
        "X-Webhook-Event": params.event,
        "X-Webhook-Timestamp": timestamp,
      },
      body: rawBody,
    });
    statusCode = res.statusCode;
    success = res.statusCode >= 200 && res.statusCode < 300;
    if (!success) {
      errorMessage = `HTTP ${res.statusCode} (redirects not followed)`;
    }
  } catch (err) {
    errorMessage = err instanceof Error ? err.message.slice(0, 200) : "Delivery failed";
  }

  const durationMs = Date.now() - start;

  await prisma.webhookDelivery.create({
    data: {
      userId: user.id,
      event: params.event,
      payloadJson: rawBody.slice(0, 4000),
      statusCode,
      success,
      errorMessage: errorMessage ? errorMessage.slice(0, 250) : null,
      durationMs,
    },
  });

  if (success) {
    if (user.webhookFailCount > 0) {
      await prisma.user.update({
        where: { id: user.id },
        data: { webhookFailCount: 0 },
      });
    }
  } else if (params.event === "sms") {
    const updated = await prisma.user.update({
      where: { id: user.id },
      data: { webhookFailCount: { increment: 1 } },
      select: { webhookFailCount: true },
    });
    if (updated.webhookFailCount >= 50) {
      await prisma.user.update({
        where: { id: user.id },
        data: { webhookEnabled: false },
      });
    }
  }

  return { success, statusCode, errorMessage, durationMs, deliveryId };
}
