import "dotenv/config";
import { PrismaClient } from "@prisma/client";
import bcrypt from "bcryptjs";
import crypto from "crypto";
import { validatePasswordStrength } from "../src/lib/password";
import { encryptSecretValue } from "../src/lib/secrets";

const resolvedUrl = [
  process.env.DATABASE_URL,
  process.env.POSTGRES_URL_NON_POOLING,
  process.env.POSTGRES_PRISMA_URL,
  process.env.POSTGRES_URL,
].find(
  (v) => typeof v === "string" && (v.startsWith("postgresql://") || v.startsWith("postgres://"))
);

const prisma = new PrismaClient(
  resolvedUrl ? { datasources: { db: { url: resolvedUrl } } } : undefined
);

async function main() {
  const adminEmail = (process.env.SEED_ADMIN_EMAIL || "").trim().toLowerCase();
  const adminPassword = process.env.SEED_ADMIN_PASSWORD || "";

  if (adminEmail && adminPassword) {
    const strength = validatePasswordStrength(adminPassword, { email: adminEmail });
    if (!strength.ok) {
      throw new Error(`SEED_ADMIN_PASSWORD rejected: ${strength.error}`);
    }
    const existingAdmin = await prisma.user.findUnique({ where: { email: adminEmail } });
    if (!existingAdmin) {
      await prisma.user.create({
        data: {
          name: process.env.SEED_ADMIN_NAME || "RISX Admin",
          email: adminEmail,
          passwordHash: await bcrypt.hash(adminPassword, 12),
          passwordUpdatedAt: new Date(),
          role: "ADMIN",
          balance: 0,
          currency: "INR",
          apiKey: `risx_${crypto.randomBytes(24).toString("hex")}`,
          referralCode: crypto.randomBytes(4).toString("hex").toUpperCase(),
        },
      });
      console.log(`Seeded admin account (${adminEmail}). Configure 2FA on first /admin login.`);
    }
  } else {
    console.log("Skipping admin creation (set SEED_ADMIN_EMAIL and SEED_ADMIN_PASSWORD to seed an admin).");
  }

  const rawApiKey = (process.env.SASTASMS_API_KEY || "").trim();
  const encryptedApiKey = rawApiKey ? encryptSecretValue(rawApiKey) : "";

  await prisma.systemConfig.upsert({
    where: { id: 1 },
    update: {},
    create: {
      id: 1,
      siteName: process.env.NEXT_PUBLIC_SITE_NAME || "RISX-SMS",
      upstreamApiUrl: process.env.SASTASMS_API_URL || "https://sastasms.pro/stubs/handler_api.php",
      upstreamApiKey: encryptedApiKey,
      markupPercent: 20,
      minMarkupInr: 1,
      affiliatePercent: 20,
      upiId: process.env.DEFAULT_UPI_ID || "risxsms@upi",
      upiNote: "Pay via any UPI app and submit your 12-digit UTR number.",
      cryptoAddress: process.env.DEFAULT_CRYPTO_ADDRESS || "",
      cryptoFeePercent: 3,
      supportTelegram: "@RISXSMS_Support",
      supportWhatsapp: "",
      supportEmail: "support@risxsms.pro",
      serviceNoticesJson: JSON.stringify({
        tg: "Tip: Use Telegram X from the Play Store or official Desktop client for highest OTP delivery rate.",
      }),
    },
  });

  console.log("Seed completed successfully.");
}

main()
  .catch((e) => {
    console.error("Seed error:", e instanceof Error ? e.message : "unknown");
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
