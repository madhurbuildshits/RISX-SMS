-- Rollback for FamApp email auto-verification table.
BEGIN;

DROP TABLE IF EXISTS "VerifiedUpiPayment";

COMMIT;
