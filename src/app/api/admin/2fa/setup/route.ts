import { NextResponse } from "next/server";
import { getSessionContext } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { encryptSecretValue } from "@/lib/secrets";
import { buildTotpUri, generateTotpSecret } from "@/lib/totp";
import { generateQrDataUrl } from "@/lib/payment-qr";
import { logSecurityEvent } from "@/lib/audit";

export async function GET(request: Request) {
  const ctx = await getSessionContext();
  if (!ctx || ctx.user.role !== "ADMIN") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }

  if (ctx.user.twoFactorEnabled) {
    return NextResponse.json(
      { error: "Two-factor authentication is already enabled on this admin account" },
      { status: 409 }
    );
  }

  const secret = generateTotpSecret();
  await prisma.user.update({
    where: { id: ctx.user.id },
    data: { twoFactorSecretEnc: encryptSecretValue(secret) },
  });

  const otpauthUrl = buildTotpUri({ secret, email: ctx.user.email });
  const qrDataUrl = await generateQrDataUrl(otpauthUrl);

  await logSecurityEvent({
    action: "ADMIN_2FA_SETUP_INITIATED",
    status: "SUCCESS",
    actorUserId: ctx.user.id,
    request,
  });

  return NextResponse.json(
    { secret, otpauthUrl, qrDataUrl },
    { headers: { "Cache-Control": "private, no-store" } }
  );
}
