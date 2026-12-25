import { Prisma } from "@prisma/client";
import { prisma } from "@/lib/prisma";
import {
  addPaise,
  decimalToNumber,
  percentOfPaise,
  toDecimal,
  toPaise,
} from "@/lib/money";
import { awardDepositReferralCommission } from "@/lib/affiliate";
import { getSystemConfig } from "@/lib/config";

export function normalizePaymentReference(raw: string): string {
  return raw
    .trim()
    .replace(/[\s\-_]+/g, "")
    .toUpperCase();
}

export function validatePaymentReference(
  rawReference: string,
  method: "UPI" | "CRYPTO"
):
  | {
      ok: true;
      normalized: string;
      displayRef: string;
      eligibleForAutoVerify: boolean;
    }
  | { ok: false; error: string } {
  const displayRef = rawReference.trim().slice(0, 80);
  const normalized = normalizePaymentReference(displayRef);

  if (method === "UPI") {
    const cleanAlphaNum = normalized.replace(/[^A-Z0-9]/g, "");
    if (cleanAlphaNum.length < 2) {
      return {
        ok: false,
        error: "Please enter your UTR, FamPay TxID, or sender note (at least 2 characters)",
      };
    }
    const eligibleForAutoVerify =
      /^[A-Z0-9]{10,40}$/.test(normalized) &&
      !/^(0+|1+|TEST.*|FAKE.*|DEMO.*|ABCD.*|NOUTR.*|FAMPAY.*|MANUAL.*)$/i.test(
        normalized
      );
    return {
      ok: true,
      normalized: cleanAlphaNum.slice(0, 64),
      displayRef,
      eligibleForAutoVerify,
    };
  }

  // CRYPTO (USDT TRC20 TxID is 64 hex chars)
  if (!/^[A-F0-9]{64}$/.test(normalized)) {
    return {
      ok: false,
      error: "Please enter a valid 64-character TRC20 Transaction Hash (TxID)",
    };
  }
  return { ok: true, normalized, displayRef, eligibleForAutoVerify: true };
}

/**
 * Checks whether a normalized UTR / transaction reference code has already been used
 * by a pending or approved deposit request.
 */
export async function findDuplicateDepositReference(referenceCode: string) {
  const normalized = normalizePaymentReference(referenceCode);
  if (!normalized) return null;

  return prisma.depositRequest.findFirst({
    where: {
      OR: [
        { activeReferenceKey: normalized },
        {
          normalizedReference: normalized,
          status: { in: ["PENDING", "APPROVED"] },
        },
        {
          referenceCode: {
            equals: referenceCode.trim(),
            mode: "insensitive",
          },
          status: { in: ["PENDING", "APPROVED"] },
        },
      ],
    },
    select: {
      id: true,
      status: true,
    },
  });
}

export interface OnChainVerificationResult {
  checked: boolean;
  verified: boolean;
  status: string;
  details?: Record<string, unknown>;
}

/**
 * Optional server-side TRC20 verification via TronGrid when TRONGRID_API_KEY
 * or VERIFY_CRYPTO_ONCHAIN=true is configured. Never auto-credits wallets;
 * attaches verification evidence for admin review.
 */
export async function verifyCryptoDepositOnChain(
  txHash: string,
  expectedAddress: string
): Promise<OnChainVerificationResult> {
  const enabled =
    process.env.VERIFY_CRYPTO_ONCHAIN === "true" || Boolean(process.env.TRONGRID_API_KEY);
  if (!enabled) {
    return { checked: false, verified: false, status: "ONCHAIN_CHECK_NOT_CONFIGURED" };
  }

  if (!/^[a-fA-F0-9]{64}$/.test(txHash)) {
    return { checked: true, verified: false, status: "INVALID_TX_HASH_FORMAT" };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const headers: Record<string, string> = { Accept: "application/json" };
    if (process.env.TRONGRID_API_KEY) {
      headers["TRON-PRO-API-KEY"] = process.env.TRONGRID_API_KEY;
    }

    const res = await fetch(
      `https://api.trongrid.io/v1/transactions/${encodeURIComponent(txHash.toLowerCase())}`,
      { headers, signal: controller.signal, cache: "no-store" }
    );
    clearTimeout(timer);

    if (!res.ok) {
      return {
        checked: true,
        verified: false,
        status: `TRONGRID_HTTP_${res.status}`,
      };
    }

    const json = (await res.json()) as {
      success?: boolean;
      data?: Array<{
        txID?: string;
        ret?: Array<{ contractRet?: string }>;
      }>;
    };

    const tx = json.data?.[0];
    if (!tx) {
      return { checked: true, verified: false, status: "TX_NOT_FOUND_ONCHAIN" };
    }
    const contractRet = tx.ret?.[0]?.contractRet || "UNKNOWN";
    const verified = contractRet === "SUCCESS";
    return {
      checked: true,
      verified,
      status: verified ? "ONCHAIN_CONFIRMED" : `ONCHAIN_${contractRet}`,
      details: {
        txId: tx.txID || txHash,
        contractRet,
        expectedAddressPrefix: expectedAddress ? expectedAddress.slice(0, 8) : undefined,
      },
    };
  } catch {
    return { checked: true, verified: false, status: "ONCHAIN_LOOKUP_TIMEOUT" };
  }
}

export async function createDepositRequestSafe(params: {
  userId: string;
  method: "UPI" | "CRYPTO";
  amountPaise: number;
  feePaise: number;
  displayRef: string;
  normalizedRef: string;
  eligibleForAutoVerify?: boolean;
  verificationMeta?: Record<string, unknown>;
}) {
  const useUniqueRefKey =
    params.method === "CRYPTO" ||
    (params.eligibleForAutoVerify ?? params.normalizedRef.length >= 10);

  try {
    const created = await prisma.$transaction(async (tx) => {
      const pendingCount = await tx.depositRequest.count({
        where: { userId: params.userId, status: "PENDING" },
      });
      if (pendingCount >= 10) {
        return {
          ok: false as const,
          status: 429,
          existingStatus: "TOO_MANY_PENDING" as const,
        };
      }

      if (useUniqueRefKey) {
        const existing = await tx.depositRequest.findFirst({
          where: {
            OR: [
              { activeReferenceKey: params.normalizedRef },
              {
                normalizedReference: params.normalizedRef,
                status: { in: ["PENDING", "APPROVED"] },
              },
            ],
          },
          select: { id: true, status: true },
        });

        if (existing) {
          return {
            ok: false as const,
            status: 409,
            existingStatus: existing.status,
          };
        }

        if (params.method === "UPI") {
          const claimedUpi = await tx.verifiedUpiPayment.findFirst({
            where: {
              claimedDepositId: { not: null },
              OR: [
                { utrKey: params.normalizedRef },
                { transactionIdKey: params.normalizedRef },
              ],
            },
            select: { id: true },
          });
          if (claimedUpi) {
            return {
              ok: false as const,
              status: 409,
              existingStatus: "APPROVED",
            };
          }
        }
      }

      const metaObj = useUniqueRefKey
        ? params.verificationMeta
        : {
            ...(params.verificationMeta || {}),
            manualReviewOnly: true,
            reason: "NON_STANDARD_OR_NO_UTR",
          };

      const dep = await tx.depositRequest.create({
        data: {
          userId: params.userId,
          method: params.method,
          amount: toDecimal(params.amountPaise),
          feeAmount: toDecimal(params.feePaise),
          referenceCode: params.displayRef,
          normalizedReference: params.normalizedRef,
          activeReferenceKey: useUniqueRefKey ? params.normalizedRef : null,
          status: "PENDING",
          verificationMeta: metaObj ? JSON.stringify(metaObj) : null,
        },
      });

      return { ok: true as const, deposit: dep };
    });

    if (!created.ok) {
      if (created.existingStatus === "TOO_MANY_PENDING") {
        return {
          ok: false as const,
          status: 429,
          error: "You already have 10 pending deposit requests awaiting review",
        };
      }
      return {
        ok: false as const,
        status: 409,
        error:
          created.existingStatus === "APPROVED"
            ? "This UTR / Transaction ID has already been credited"
            : "A deposit request with this UTR / Transaction ID is already pending review",
      };
    }

    return {
      ok: true as const,
      deposit: {
        ...created.deposit,
        amount: decimalToNumber(created.deposit.amount),
        feeAmount: decimalToNumber(created.deposit.feeAmount),
      },
    };
  } catch (err) {
    if (
      err instanceof Prisma.PrismaClientKnownRequestError &&
      err.code === "P2002"
    ) {
      return {
        ok: false as const,
        status: 409,
        error: "A deposit request with this UTR / Transaction ID already exists",
      };
    }
    throw err;
  }
}

export async function processDepositDecision(params: {
  depositId: string;
  action: "APPROVE" | "REJECT";
  adminUserId?: string;
  adminLabel: string;
  adminNote?: string | null;
  expectedAmount?: number;
  verifiedUpiPaymentId?: string;
}) {
  const cfg = await getSystemConfig();

  return prisma.$transaction(async (tx) => {
    if (params.verifiedUpiPaymentId) {
      if (params.action !== "APPROVE") {
        return { ok: false as const, error: "Verified payment requires APPROVE", status: 400 };
      }
      const claimedPayment = await tx.verifiedUpiPayment.updateMany({
        where: {
          id: params.verifiedUpiPaymentId,
          authVerified: true,
          claimedDepositId: null,
        },
        data: {
          claimedDepositId: params.depositId,
          claimedAt: new Date(),
        },
      });
      if (claimedPayment.count === 0) {
        return {
          ok: false as const,
          error: "Verified UPI payment has already been claimed",
          status: 409,
        };
      }
    }

    const dep = await tx.depositRequest.findUnique({ where: { id: params.depositId } });
    if (!dep) {
      return { ok: false as const, error: "Deposit request not found", status: 404 };
    }
    if (dep.status !== "PENDING") {
      return { ok: false as const, error: `Already ${dep.status}`, status: 409 };
    }

    const depAmountPaise = toPaise(dep.amount);
    if (depAmountPaise <= 0) {
      return { ok: false as const, error: "Invalid deposit amount", status: 400 };
    }

    if (
      params.expectedAmount !== undefined &&
      toPaise(params.expectedAmount) !== depAmountPaise
    ) {
      return {
        ok: false as const,
        error: "Deposit amount mismatch during verification",
        status: 409,
      };
    }

    const normalized =
      dep.normalizedReference || normalizePaymentReference(dep.referenceCode);

    const claimed = await tx.depositRequest.updateMany({
      where: { id: params.depositId, status: "PENDING" },
      data: {
        status: params.action === "APPROVE" ? "APPROVED" : "REJECTED",
        normalizedReference: normalized,
        activeReferenceKey: params.action === "APPROVE" ? normalized : null,
        adminNote:
          params.adminNote ||
          `${params.action === "APPROVE" ? "Approved" : "Rejected"} by ${params.adminLabel}`,
        reviewedByUserId: params.adminUserId || null,
        reviewedAt: new Date(),
      },
    });
    if (claimed.count === 0) {
      return { ok: false as const, error: "Deposit request already processed", status: 409 };
    }

    const lockedRows = await tx.$queryRaw<
      Array<{ id: string; balance: Prisma.Decimal; telegramId: string | null; name: string }>
    >`SELECT id, balance, "telegramId", name FROM "User" WHERE id = ${dep.userId} FOR UPDATE`;
    const target = lockedRows[0];
    if (!target) {
      return { ok: false as const, error: "Target user not found", status: 404 };
    }

    let newBalance: number | undefined;
    let commissionResult = null;

    if (params.action === "APPROVE") {
      const beforePaise = toPaise(target.balance);
      const afterPaise = addPaise(beforePaise, depAmountPaise);
      newBalance = decimalToNumber(toDecimal(afterPaise));

      await tx.user.update({
        where: { id: dep.userId },
        data: { balance: toDecimal(afterPaise) },
      });

      await tx.transaction.create({
        data: {
          userId: dep.userId,
          type: "DEPOSIT",
          amount: toDecimal(depAmountPaise),
          balanceBefore: toDecimal(beforePaise),
          balanceAfter: toDecimal(afterPaise),
          description: `${dep.method} deposit approved (${dep.referenceCode})`,
          referenceId: dep.id,
          idempotencyKey: `deposit:${dep.id}`,
        },
      });

      commissionResult = await awardDepositReferralCommission(tx, {
        userId: dep.userId,
        depositId: dep.id,
        depositAmount: decimalToNumber(dep.amount),
        method: dep.method,
        ratePercent: cfg.affiliatePercent,
      });

      if (!params.verifiedUpiPaymentId && dep.method === "UPI") {
        await tx.verifiedUpiPayment.updateMany({
          where: {
            claimedDepositId: null,
            authVerified: true,
            OR: [{ utrKey: normalized }, { transactionIdKey: normalized }],
          },
          data: {
            claimedDepositId: dep.id,
            claimedAt: new Date(),
          },
        });
      }
    }

    return {
      ok: true as const,
      dep: {
        ...dep,
        amount: decimalToNumber(dep.amount),
        feeAmount: decimalToNumber(dep.feeAmount),
      },
      target: {
        name: target.name,
        telegramId: target.telegramId,
      },
      newBalance,
      commissionResult,
    };
  });
}

export function computeDepositFeePaise(
  amountPaise: number,
  method: "UPI" | "CRYPTO",
  cryptoFeePercent: number
): number {
  if (method !== "CRYPTO") return 0;
  return percentOfPaise(amountPaise, cryptoFeePercent);
}
