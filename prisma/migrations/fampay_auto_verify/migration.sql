-- Idempotent migration for VerifiedUpiPayment (FamApp email auto-verification).
-- Preserves all existing tables, users, balances, and deposits.

BEGIN;

CREATE TABLE IF NOT EXISTS "VerifiedUpiPayment" (
  "id" TEXT NOT NULL,
  "provider" TEXT NOT NULL DEFAULT 'FAMPAY_EMAIL',
  "mailbox" TEXT NOT NULL,
  "imapUid" INTEGER,
  "emailMessageId" TEXT NOT NULL,
  "utr" TEXT,
  "transactionId" TEXT,
  "utrKey" TEXT,
  "transactionIdKey" TEXT,
  "amount" DECIMAL(14, 2) NOT NULL,
  "senderEmail" TEXT NOT NULL,
  "authVerified" BOOLEAN NOT NULL DEFAULT false,
  "receivedAt" TIMESTAMP(3) NOT NULL,
  "claimedDepositId" TEXT,
  "claimedAt" TIMESTAMP(3),
  "rawSummary" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "VerifiedUpiPayment_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX IF NOT EXISTS "VerifiedUpiPayment_emailMessageId_key" ON "VerifiedUpiPayment"("emailMessageId");
CREATE UNIQUE INDEX IF NOT EXISTS "VerifiedUpiPayment_utrKey_key" ON "VerifiedUpiPayment"("utrKey");
CREATE UNIQUE INDEX IF NOT EXISTS "VerifiedUpiPayment_transactionIdKey_key" ON "VerifiedUpiPayment"("transactionIdKey");
CREATE UNIQUE INDEX IF NOT EXISTS "VerifiedUpiPayment_claimedDepositId_key" ON "VerifiedUpiPayment"("claimedDepositId");
CREATE INDEX IF NOT EXISTS "VerifiedUpiPayment_mailbox_imapUid_idx" ON "VerifiedUpiPayment"("mailbox", "imapUid");
CREATE INDEX IF NOT EXISTS "VerifiedUpiPayment_claimedDepositId_receivedAt_idx" ON "VerifiedUpiPayment"("claimedDepositId", "receivedAt");

COMMIT;
