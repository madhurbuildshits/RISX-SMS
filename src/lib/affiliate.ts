import { Prisma } from "@prisma/client";
import {
  addPaise,
  decimalToNumber,
  percentOfPaise,
  toDecimal,
  toPaise,
} from "./money";

export interface DepositCommissionResult {
  referrerId: string;
  referrerTelegramId: string | null;
  refereeName: string;
  ratePercent: number;
  commissionAmount: number;
  newReferrerBalance: number;
}

/**
 * Credits a referral commission (default 20%) to the user's referrer when a deposit is approved.
 * Must run inside the same Prisma transaction as the deposit approval so payouts are atomic and idempotent.
 */
export async function awardDepositReferralCommission(
  tx: Prisma.TransactionClient,
  params: {
    userId: string;
    depositId: string;
    depositAmount: number;
    method: string;
    ratePercent: number;
  }
): Promise<DepositCommissionResult | null> {
  const depositPaise = toPaise(params.depositAmount);
  if (params.ratePercent <= 0 || depositPaise <= 0) return null;

  const existing = await tx.commission.findUnique({
    where: { depositId: params.depositId },
    select: { id: true },
  });
  if (existing) return null;

  const referee = await tx.user.findUnique({
    where: { id: params.userId },
    select: { id: true, name: true, referredById: true },
  });
  if (!referee?.referredById || referee.referredById === referee.id) return null;

  const commissionPaise = percentOfPaise(depositPaise, params.ratePercent);
  if (commissionPaise <= 0) return null;

  const lockedReferrers = await tx.$queryRaw<
    Array<{ id: string; balance: Prisma.Decimal; telegramId: string | null }>
  >`SELECT id, balance, "telegramId" FROM "User" WHERE id = ${referee.referredById} FOR UPDATE`;
  const referrer = lockedReferrers[0];
  if (!referrer) return null;

  const beforePaise = toPaise(referrer.balance);
  const afterPaise = addPaise(beforePaise, commissionPaise);

  await tx.user.update({
    where: { id: referrer.id },
    data: { balance: toDecimal(afterPaise) },
  });

  await tx.commission.create({
    data: {
      referrerId: referrer.id,
      refereeId: referee.id,
      depositId: params.depositId,
      serviceCode: `${params.method} DEPOSIT`,
      orderAmount: toDecimal(depositPaise),
      ratePercent: new Prisma.Decimal(params.ratePercent.toFixed(2)),
      commissionAmount: toDecimal(commissionPaise),
    },
  });

  await tx.transaction.create({
    data: {
      userId: referrer.id,
      type: "COMMISSION",
      amount: toDecimal(commissionPaise),
      balanceBefore: toDecimal(beforePaise),
      balanceAfter: toDecimal(afterPaise),
      description: `Referral ${params.ratePercent}% bonus on ${params.method} deposit`,
      referenceId: params.depositId,
      idempotencyKey: `commission:${params.depositId}`,
    },
  });

  return {
    referrerId: referrer.id,
    referrerTelegramId: referrer.telegramId,
    refereeName: referee.name,
    ratePercent: params.ratePercent,
    commissionAmount: decimalToNumber(toDecimal(commissionPaise)),
    newReferrerBalance: decimalToNumber(toDecimal(afterPaise)),
  };
}
