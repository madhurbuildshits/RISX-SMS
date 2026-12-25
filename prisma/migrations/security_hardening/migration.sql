-- Safe, non-destructive PostgreSQL migration for RISX-SMS security hardening.
-- Preserves all existing users, balances, orders, transactions, and deposit requests.

BEGIN;

-- 1. User security & 2FA columns + exact decimal balance
ALTER TABLE "User"
  ADD COLUMN IF NOT EXISTS "passwordUpdatedAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "twoFactorEnabled" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS "twoFactorSecretEnc" TEXT,
  ADD COLUMN IF NOT EXISTS "twoFactorBackupCodes" TEXT,
  ADD COLUMN IF NOT EXISTS "twoFactorLastStep" INTEGER;

ALTER TABLE "User"
  ALTER COLUMN "balance" TYPE DECIMAL(14, 2) USING ROUND("balance"::numeric, 2);

-- 2. Server-side Session table for expiration, rotation, and revocation
CREATE TABLE IF NOT EXISTS "Session" (
  "id" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "tokenHash" TEXT NOT NULL,
  "mfaVerified" BOOLEAN NOT NULL DEFAULT false,
  "ipAddress" TEXT,
  "userAgent" TEXT,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "lastRotatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "revokedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "Session_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "Session_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS "Session_tokenHash_key" ON "Session"("tokenHash");
CREATE INDEX IF NOT EXISTS "Session_userId_revokedAt_expiresAt_idx" ON "Session"("userId", "revokedAt", "expiresAt");
CREATE INDEX IF NOT EXISTS "Session_expiresAt_idx" ON "Session"("expiresAt");

-- 3. Order, Transaction, GiftCode, Commission, SystemConfig exact decimal columns
ALTER TABLE "Order"
  ALTER COLUMN "upstreamPrice" TYPE DECIMAL(14, 2) USING ROUND("upstreamPrice"::numeric, 2),
  ALTER COLUMN "sellPrice" TYPE DECIMAL(14, 2) USING ROUND("sellPrice"::numeric, 2);

ALTER TABLE "Transaction"
  ADD COLUMN IF NOT EXISTS "idempotencyKey" TEXT,
  ALTER COLUMN "amount" TYPE DECIMAL(14, 2) USING ROUND("amount"::numeric, 2),
  ALTER COLUMN "balanceBefore" TYPE DECIMAL(14, 2) USING ROUND("balanceBefore"::numeric, 2),
  ALTER COLUMN "balanceAfter" TYPE DECIMAL(14, 2) USING ROUND("balanceAfter"::numeric, 2);
CREATE UNIQUE INDEX IF NOT EXISTS "Transaction_idempotencyKey_key" ON "Transaction"("idempotencyKey");

ALTER TABLE "GiftCode"
  ALTER COLUMN "amount" TYPE DECIMAL(14, 2) USING ROUND("amount"::numeric, 2);

ALTER TABLE "Commission"
  ALTER COLUMN "orderAmount" TYPE DECIMAL(14, 2) USING ROUND("orderAmount"::numeric, 2),
  ALTER COLUMN "ratePercent" TYPE DECIMAL(5, 2) USING ROUND("ratePercent"::numeric, 2),
  ALTER COLUMN "commissionAmount" TYPE DECIMAL(14, 2) USING ROUND("commissionAmount"::numeric, 2);

ALTER TABLE "SystemConfig"
  ALTER COLUMN "markupPercent" TYPE DECIMAL(7, 2) USING ROUND("markupPercent"::numeric, 2),
  ALTER COLUMN "minMarkupInr" TYPE DECIMAL(14, 2) USING ROUND("minMarkupInr"::numeric, 2),
  ALTER COLUMN "affiliatePercent" TYPE DECIMAL(5, 2) USING ROUND("affiliatePercent"::numeric, 2),
  ALTER COLUMN "cryptoFeePercent" TYPE DECIMAL(5, 2) USING ROUND("cryptoFeePercent"::numeric, 2);

-- 4. DepositRequest normalized reference uniqueness + audit columns
ALTER TABLE "DepositRequest"
  ADD COLUMN IF NOT EXISTS "normalizedReference" TEXT,
  ADD COLUMN IF NOT EXISTS "activeReferenceKey" TEXT,
  ADD COLUMN IF NOT EXISTS "reviewedByUserId" TEXT,
  ADD COLUMN IF NOT EXISTS "verificationMeta" TEXT,
  ALTER COLUMN "amount" TYPE DECIMAL(14, 2) USING ROUND("amount"::numeric, 2),
  ALTER COLUMN "feeAmount" TYPE DECIMAL(14, 2) USING ROUND("feeAmount"::numeric, 2);

-- Backfill normalizedReference for all rows
UPDATE "DepositRequest"
SET "normalizedReference" = UPPER(REGEXP_REPLACE(TRIM("referenceCode"), '[\s\-_]+', '', 'g'))
WHERE "normalizedReference" IS NULL;

-- Backfill activeReferenceKey only for the earliest PENDING/APPROVED row per normalizedReference
WITH ranked AS (
  SELECT
    "id",
    "normalizedReference",
    ROW_NUMBER() OVER (
      PARTITION BY "normalizedReference"
      ORDER BY CASE WHEN "status" = 'APPROVED' THEN 0 ELSE 1 END, "createdAt" ASC
    ) AS rn
  FROM "DepositRequest"
  WHERE "status" IN ('PENDING', 'APPROVED')
    AND "normalizedReference" IS NOT NULL
    AND "normalizedReference" <> ''
)
UPDATE "DepositRequest" d
SET "activeReferenceKey" = r."normalizedReference"
FROM ranked r
WHERE d."id" = r."id"
  AND r.rn = 1
  AND d."activeReferenceKey" IS NULL
  AND NOT EXISTS (
    SELECT 1 FROM "DepositRequest" d2
    WHERE d2."activeReferenceKey" = r."normalizedReference"
  );

CREATE INDEX IF NOT EXISTS "DepositRequest_normalizedReference_idx" ON "DepositRequest"("normalizedReference");
CREATE UNIQUE INDEX IF NOT EXISTS "DepositRequest_activeReferenceKey_key" ON "DepositRequest"("activeReferenceKey");

-- 5. Telegram replay protection table
CREATE TABLE IF NOT EXISTS "TelegramProcessedUpdate" (
  "updateId" BIGINT NOT NULL,
  "processedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "TelegramProcessedUpdate_pkey" PRIMARY KEY ("updateId")
);

-- 6. Distributed rate limit fallback table
CREATE TABLE IF NOT EXISTS "RateLimitBucket" (
  "key" TEXT NOT NULL,
  "count" INTEGER NOT NULL DEFAULT 0,
  "resetAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "RateLimitBucket_pkey" PRIMARY KEY ("key")
);
CREATE INDEX IF NOT EXISTS "RateLimitBucket_resetAt_idx" ON "RateLimitBucket"("resetAt");

-- 7. Security Audit Log table
CREATE TABLE IF NOT EXISTS "SecurityAuditLog" (
  "id" TEXT NOT NULL,
  "action" TEXT NOT NULL,
  "actorUserId" TEXT,
  "targetUserId" TEXT,
  "ipAddress" TEXT,
  "userAgent" TEXT,
  "status" TEXT NOT NULL,
  "metadataJson" TEXT NOT NULL DEFAULT '{}',
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "SecurityAuditLog_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "SecurityAuditLog_actorUserId_fkey" FOREIGN KEY ("actorUserId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE
);
CREATE INDEX IF NOT EXISTS "SecurityAuditLog_action_createdAt_idx" ON "SecurityAuditLog"("action", "createdAt");
CREATE INDEX IF NOT EXISTS "SecurityAuditLog_actorUserId_createdAt_idx" ON "SecurityAuditLog"("actorUserId", "createdAt");

COMMIT;
