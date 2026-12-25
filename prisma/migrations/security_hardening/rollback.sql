-- Rollback script for RISX-SMS security hardening migration.
-- Preserves all user balances, orders, transactions, and deposit records.

BEGIN;

DROP TABLE IF EXISTS "SecurityAuditLog";
DROP TABLE IF EXISTS "RateLimitBucket";
DROP TABLE IF EXISTS "TelegramProcessedUpdate";
DROP TABLE IF EXISTS "Session";

DROP INDEX IF EXISTS "DepositRequest_activeReferenceKey_key";
DROP INDEX IF EXISTS "DepositRequest_normalizedReference_idx";
ALTER TABLE "DepositRequest"
  DROP COLUMN IF EXISTS "verificationMeta",
  DROP COLUMN IF EXISTS "reviewedByUserId",
  DROP COLUMN IF EXISTS "activeReferenceKey",
  DROP COLUMN IF EXISTS "normalizedReference";

DROP INDEX IF EXISTS "Transaction_idempotencyKey_key";
ALTER TABLE "Transaction"
  DROP COLUMN IF EXISTS "idempotencyKey";

ALTER TABLE "User"
  DROP COLUMN IF EXISTS "twoFactorLastStep",
  DROP COLUMN IF EXISTS "twoFactorBackupCodes",
  DROP COLUMN IF EXISTS "twoFactorSecretEnc",
  DROP COLUMN IF EXISTS "twoFactorEnabled",
  DROP COLUMN IF EXISTS "passwordUpdatedAt";

-- Note: Reverting DECIMAL(14,2) to DOUBLE PRECISION is optional and not required for data preservation:
-- ALTER TABLE "User" ALTER COLUMN "balance" TYPE DOUBLE PRECISION USING "balance"::double precision;

COMMIT;
