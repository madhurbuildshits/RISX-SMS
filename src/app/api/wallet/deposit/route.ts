import { NextResponse } from "next/server";
import { getSessionUser } from "@/lib/auth";
import { getSystemConfig } from "@/lib/config";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import {
  computeDepositFeePaise,
  createDepositRequestSafe,
  validatePaymentReference,
  verifyCryptoDepositOnChain,
} from "@/lib/deposit";
import { isValidMoneyInput } from "@/lib/money";
import {
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";
import { notifyAdminsNewDeposit } from "@/lib/telegram";
import { logSecurityEvent } from "@/lib/audit";
import { prisma } from "@/lib/prisma";
import { decimalToNumber } from "@/lib/money";
import {
  getFamPayEmailConfig,
  syncAndAutoApproveFamPayDeposits,
} from "@/lib/fampay-email";

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const ip = getClientIp(request);
  const rl = await consumeRateLimit(`deposit:${user.id}:${ip}`, 10, 15 * 60 * 1000);
  if (!rl.allowed) return rateLimitExceededResponse(rl);

  const bodyRes = await readJsonBodyWithLimit<{
    method?: unknown;
    amount?: unknown;
    referenceCode?: unknown;
  }>(request, 8192);
  if (!bodyRes.ok) return bodyRes.response;

  try {
    const body = bodyRes.data;
    const method = String(body.method || "UPI").toUpperCase();
    if (method !== "UPI" && method !== "CRYPTO") {
      return NextResponse.json({ error: "Unsupported payment method" }, { status: 400 });
    }

    const parsedAmount = isValidMoneyInput(body.amount, {
      minPaise: 2000,
      maxPaise: 5_000_000,
    });
    if (!parsedAmount.ok) {
      return NextResponse.json(
        { error: "Amount must be between ₹20 and ₹50,000" },
        { status: 400 }
      );
    }

    const refCheck = validatePaymentReference(
      String(body.referenceCode || ""),
      method
    );
    if (!refCheck.ok) {
      return NextResponse.json({ error: refCheck.error }, { status: 400 });
    }

    const cfg = await getSystemConfig();
    const feePaise = computeDepositFeePaise(
      parsedAmount.paise,
      method,
      cfg.cryptoFeePercent
    );

    let verificationMeta: Record<string, unknown> | undefined;
    if (method === "CRYPTO") {
      const onchain = await verifyCryptoDepositOnChain(
        refCheck.normalized,
        cfg.cryptoAddress
      );
      if (onchain.checked) {
        verificationMeta = {
          onchainVerified: onchain.verified,
          onchainStatus: onchain.status,
          ...onchain.details,
        };
      }
    }

    const created = await createDepositRequestSafe({
      userId: user.id,
      method,
      amountPaise: parsedAmount.paise,
      feePaise,
      displayRef: refCheck.displayRef,
      normalizedRef: refCheck.normalized,
      eligibleForAutoVerify: refCheck.eligibleForAutoVerify,
      verificationMeta,
    });

    if (!created.ok) {
      return NextResponse.json({ error: created.error }, { status: created.status });
    }

    await logSecurityEvent({
      action: "DEPOSIT_REQUEST_SUBMITTED",
      status: "SUCCESS",
      actorUserId: user.id,
      request,
      metadata: {
        depositId: created.deposit.id,
        method,
        amount: created.deposit.amount,
      },
    });

    if (
      method === "UPI" &&
      refCheck.eligibleForAutoVerify &&
      getFamPayEmailConfig().enabled
    ) {
      await syncAndAutoApproveFamPayDeposits({ maxFetch: 15 }).catch(() => ({
        fetched: 0,
        approved: 0,
      }));
      const refreshed = await prisma.depositRequest.findUnique({
        where: { id: created.deposit.id },
      });
      if (refreshed && refreshed.status === "APPROVED") {
        return NextResponse.json(
          {
            deposit: {
              ...refreshed,
              amount: decimalToNumber(refreshed.amount),
              feeAmount: decimalToNumber(refreshed.feeAmount),
            },
            autoApproved: true,
          },
          { status: 201 }
        );
      }
      if (refreshed && !refreshed.verificationMeta) {
        await prisma.depositRequest
          .update({
            where: { id: created.deposit.id },
            data: {
              verificationMeta: JSON.stringify({
                famPayChecked: true,
                famPayMatched: false,
              }),
            },
          })
          .catch(() => {});
      }
    }

    await notifyAdminsNewDeposit({
      depositId: created.deposit.id,
      method: created.deposit.method,
      amount: created.deposit.amount,
      feeAmount: created.deposit.feeAmount,
      referenceCode: created.deposit.referenceCode,
      userName: user.name,
      userEmail: user.email,
      userTelegramUsername: user.telegramUsername,
    }).catch(() => {});

    return NextResponse.json(
      { deposit: created.deposit, autoApproved: false },
      { status: 201 }
    );
  } catch (err) {
    console.error("Deposit submit error:", err instanceof Error ? err.message : "unknown");
    return NextResponse.json({ error: "Failed to submit deposit request" }, { status: 500 });
  }
}
