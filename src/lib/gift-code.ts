import { Prisma } from "@prisma/client";
import { prisma } from "./prisma";
import { addPaise, decimalToNumber, toDecimal, toPaise } from "./money";

export async function redeemGiftCodeForUser(
  userId: string,
  rawCode: string
): Promise<
  | { ok: true; amount: number; balance: number }
  | { ok: false; error: string; status: number }
> {
  const code = rawCode.trim().toUpperCase();
  if (!code || !/^[A-Z0-9_-]{3,40}$/.test(code)) {
    return { ok: false, error: "Please enter a valid gift code", status: 400 };
  }

  try {
    return await prisma.$transaction(async (tx) => {
      const gift = await tx.giftCode.findUnique({ where: { code } });
      if (!gift || !gift.active) {
        return { ok: false as const, error: "Invalid or inactive gift code", status: 404 };
      }
      if (gift.expiresAt && gift.expiresAt.getTime() < Date.now()) {
        return { ok: false as const, error: "This gift code has expired", status: 400 };
      }
      if (gift.usedCount >= gift.maxUses) {
        return { ok: false as const, error: "Gift code usage limit reached", status: 400 };
      }

      const already = await tx.giftRedemption.findUnique({
        where: { giftCodeId_userId: { giftCodeId: gift.id, userId } },
      });
      if (already) {
        return {
          ok: false as const,
          error: "You have already redeemed this gift code",
          status: 409,
        };
      }

      const updatedGift = await tx.giftCode.updateMany({
        where: { id: gift.id, active: true, usedCount: { lt: gift.maxUses } },
        data: { usedCount: { increment: 1 } },
      });
      if (updatedGift.count === 0) {
        return { ok: false as const, error: "Gift code usage limit reached", status: 400 };
      }

      await tx.giftRedemption.create({
        data: { giftCodeId: gift.id, userId },
      });

      const lockedUsers = await tx.$queryRaw<Array<{ id: string; balance: Prisma.Decimal }>>`
        SELECT id, balance FROM "User" WHERE id = ${userId} FOR UPDATE
      `;
      const currentUser = lockedUsers[0];
      if (!currentUser) {
        return { ok: false as const, error: "User not found", status: 404 };
      }

      const giftPaise = toPaise(gift.amount);
      const beforePaise = toPaise(currentUser.balance);
      const afterPaise = addPaise(beforePaise, giftPaise);

      await tx.user.update({
        where: { id: userId },
        data: { balance: toDecimal(afterPaise) },
      });

      await tx.transaction.create({
        data: {
          userId,
          type: "BONUS",
          amount: toDecimal(giftPaise),
          balanceBefore: toDecimal(beforePaise),
          balanceAfter: toDecimal(afterPaise),
          description: `Gift code redeemed: ${gift.code}`,
          referenceId: gift.id,
          idempotencyKey: `gift:${gift.id}:${userId}`,
        },
      });

      return {
        ok: true as const,
        amount: decimalToNumber(gift.amount),
        balance: decimalToNumber(toDecimal(afterPaise)),
      };
    });
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      return {
        ok: false,
        error: "You have already redeemed this gift code",
        status: 409,
      };
    }
    throw err;
  }
}
