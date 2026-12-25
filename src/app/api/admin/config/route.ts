import { NextResponse } from "next/server";
import { Prisma } from "@prisma/client";
import { requireAdminSession } from "@/lib/auth";
import { clearSystemConfigCache } from "@/lib/config";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import { prisma } from "@/lib/prisma";
import { clearUpstreamCache, fetchUpstreamBalance } from "@/lib/sastasms";
import { isValidPublicHttpsUrlSync } from "@/lib/ssrf";
import { encryptSecretValue } from "@/lib/secrets";
import { logSecurityEvent } from "@/lib/audit";

export async function PATCH(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const adminCheck = await requireAdminSession();
  if (!adminCheck.ok) return adminCheck.response;
  const user = adminCheck.ctx.user;

  const bodyRes = await readJsonBodyWithLimit<Record<string, unknown>>(request, 32_768);
  if (!bodyRes.ok) return bodyRes.response;
  const body = bodyRes.data;

  const data: Prisma.SystemConfigUpdateInput = {};
  const changedFields: string[] = [];

  if (typeof body.siteName === "string" && body.siteName.trim()) {
    data.siteName = body.siteName.trim().slice(0, 64);
    changedFields.push("siteName");
  }
  if (typeof body.upstreamApiUrl === "string" && body.upstreamApiUrl.trim()) {
    const candidate = body.upstreamApiUrl.trim();
    const check = isValidPublicHttpsUrlSync(candidate);
    if (!check.valid) {
      return NextResponse.json(
        { error: `Invalid upstreamApiUrl: ${check.reason}` },
        { status: 400 }
      );
    }
    data.upstreamApiUrl = candidate;
    changedFields.push("upstreamApiUrl");
  }
  if (typeof body.upstreamApiKey === "string" && body.upstreamApiKey.trim() !== "") {
    data.upstreamApiKey = encryptSecretValue(body.upstreamApiKey.trim());
    changedFields.push("upstreamApiKey");
  }
  if (body.clearUpstreamApiKey === true) {
    data.upstreamApiKey = "";
    changedFields.push("upstreamApiKey");
  }
  if (typeof body.markupPercent === "number" && Number.isFinite(body.markupPercent) && body.markupPercent >= 0 && body.markupPercent <= 500) {
    data.markupPercent = new Prisma.Decimal(body.markupPercent.toFixed(2));
    changedFields.push("markupPercent");
  }
  if (typeof body.minMarkupInr === "number" && Number.isFinite(body.minMarkupInr) && body.minMarkupInr >= 0 && body.minMarkupInr <= 10000) {
    data.minMarkupInr = new Prisma.Decimal(body.minMarkupInr.toFixed(2));
    changedFields.push("minMarkupInr");
  }
  if (typeof body.affiliatePercent === "number" && Number.isFinite(body.affiliatePercent) && body.affiliatePercent >= 0 && body.affiliatePercent <= 50) {
    data.affiliatePercent = new Prisma.Decimal(body.affiliatePercent.toFixed(2));
    changedFields.push("affiliatePercent");
  }
  if (typeof body.upiId === "string") {
    data.upiId = body.upiId.trim().slice(0, 120);
    changedFields.push("upiId");
  }
  if (typeof body.upiNote === "string") {
    data.upiNote = body.upiNote.trim().slice(0, 240);
    changedFields.push("upiNote");
  }
  if (typeof body.cryptoAddress === "string") {
    data.cryptoAddress = body.cryptoAddress.trim().slice(0, 120);
    changedFields.push("cryptoAddress");
  }
  if (typeof body.cryptoFeePercent === "number" && Number.isFinite(body.cryptoFeePercent) && body.cryptoFeePercent >= 0 && body.cryptoFeePercent <= 50) {
    data.cryptoFeePercent = new Prisma.Decimal(body.cryptoFeePercent.toFixed(2));
    changedFields.push("cryptoFeePercent");
  }
  if (typeof body.supportTelegram === "string") {
    data.supportTelegram = body.supportTelegram.trim().slice(0, 64);
    changedFields.push("supportTelegram");
  }
  if (typeof body.supportWhatsapp === "string") {
    data.supportWhatsapp = body.supportWhatsapp.trim().slice(0, 32);
    changedFields.push("supportWhatsapp");
  }
  if (typeof body.supportEmail === "string") {
    data.supportEmail = body.supportEmail.trim().slice(0, 120);
    changedFields.push("supportEmail");
  }
  if (typeof body.telegramBotToken === "string" && body.telegramBotToken.trim() !== "") {
    data.telegramBotToken = encryptSecretValue(body.telegramBotToken.trim());
    changedFields.push("telegramBotToken");
  }
  if (body.clearTelegramBotToken === true) {
    data.telegramBotToken = "";
    changedFields.push("telegramBotToken");
  }
  if (typeof body.telegramBotUsername === "string") {
    data.telegramBotUsername = body.telegramBotUsername.trim().replace(/^@/, "").slice(0, 64);
    changedFields.push("telegramBotUsername");
  }
  if (typeof body.telegramAdminIds === "string") {
    const cleanedIds = body.telegramAdminIds
      .split(/[,\s]+/)
      .map((s) => s.trim())
      .filter((s) => /^\d{5,20}$/.test(s))
      .join(", ");
    data.telegramAdminIds = cleanedIds;
    changedFields.push("telegramAdminIds");
  }
  if (typeof body.telegramWebhookSecret === "string" && body.telegramWebhookSecret.trim() !== "") {
    const rawSec = body.telegramWebhookSecret.trim();
    if (rawSec.length < 16) {
      return NextResponse.json(
        { error: "telegramWebhookSecret must be at least 16 characters" },
        { status: 400 }
      );
    }
    data.telegramWebhookSecret = encryptSecretValue(rawSec);
    changedFields.push("telegramWebhookSecret");
  }
  if (typeof body.serviceNoticesJson === "string") {
    try {
      const parsed = JSON.parse(body.serviceNoticesJson);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return NextResponse.json(
          { error: "serviceNoticesJson must be a JSON object" },
          { status: 400 }
        );
      }
      data.serviceNoticesJson = body.serviceNoticesJson;
      changedFields.push("serviceNoticesJson");
    } catch {
      return NextResponse.json({ error: "serviceNoticesJson must be valid JSON" }, { status: 400 });
    }
  }

  await prisma.systemConfig.upsert({
    where: { id: 1 },
    update: data,
    create: { id: 1 },
  });

  clearSystemConfigCache();
  clearUpstreamCache();

  await logSecurityEvent({
    action: "ADMIN_CONFIG_UPDATED",
    status: "SUCCESS",
    actorUserId: user.id,
    request,
    metadata: { changedFields },
  });

  let upstreamTest: { ok: boolean; balance?: number; error?: string } | null = null;
  if (body.testConnection) {
    const res = await fetchUpstreamBalance();
    upstreamTest = res.ok
      ? { ok: true, balance: res.data.balance }
      : { ok: false, error: res.message };
  }

  return NextResponse.json({ ok: true, upstreamTest });
}
