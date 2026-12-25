import { Order, Prisma } from "@prisma/client";
import { prisma } from "./prisma";
import { getSystemConfig } from "./config";
import {
  addPaise,
  decimalToNumber,
  formatPaiseInr,
  fromPaise,
  subPaise,
  toDecimal,
  toPaise,
} from "./money";
import {
  applyMarkup,
  fetchServiceCountryOffers,
  fetchUpstreamServices,
  isHiddenService,
  shouldApplyMarkup,
  upstreamGetNumber,
  upstreamGetStatusV2,
  upstreamRegetNumber,
  upstreamSetStatus,
} from "./sastasms";
import { dispatchUserWebhook } from "./webhook";

export interface PublicOrderView {
  id: number;
  upstreamActivationId: string | null;
  serviceCode: string;
  serviceName: string;
  countryCode: string;
  countryName: string;
  phoneNumber: string | null;
  providerId: number | null;
  operatorId: string | null;
  sellPrice: number;
  currency: string;
  multiSms: boolean;
  status: string;
  otpCode: string | null;
  smsText: string | null;
  allSmsJson: string;
  cancelLockSeconds: number;
  refunded: boolean;
  expiresAt: Date | null;
  completedAt: Date | null;
  createdAt: Date;
}

export function serializeOrderForUser(order: Order): PublicOrderView {
  return {
    id: order.id,
    upstreamActivationId: order.upstreamActivationId,
    serviceCode: order.serviceCode,
    serviceName: order.serviceName,
    countryCode: order.countryCode,
    countryName: order.countryName,
    phoneNumber: order.phoneNumber,
    providerId: order.providerId,
    operatorId: order.operatorId,
    sellPrice: decimalToNumber(order.sellPrice),
    currency: order.currency,
    multiSms: order.multiSms,
    status: order.status,
    otpCode: order.otpCode,
    smsText: order.smsText,
    allSmsJson: order.allSmsJson,
    cancelLockSeconds: order.cancelLockSeconds,
    refunded: order.refunded,
    expiresAt: order.expiresAt,
    completedAt: order.completedAt,
    createdAt: order.createdAt,
  };
}

async function refundOrderWithBalance(
  orderId: number,
  reasonStatus: "cancelled" | "expired" | "failed"
): Promise<{ order: PublicOrderView | null; balance: number | undefined }> {
  return prisma.$transaction(async (tx) => {
    const claimed = await tx.order.updateMany({
      where: {
        id: orderId,
        refunded: false,
        status: { in: ["pending", "active", "waiting_next"] },
      },
      data: { refunded: true, status: reasonStatus },
    });

    const existing = await tx.order.findUnique({ where: { id: orderId } });
    if (!existing) return { order: null, balance: undefined };

    if (claimed.count === 0) {
      return { order: serializeOrderForUser(existing), balance: undefined };
    }

    const refundPaise = toPaise(existing.sellPrice);
    const lockedUsers = await tx.$queryRaw<Array<{ id: string; balance: Prisma.Decimal }>>`
      SELECT id, balance FROM "User" WHERE id = ${existing.userId} FOR UPDATE
    `;
    const userRow = lockedUsers[0];
    if (!userRow) {
      return { order: serializeOrderForUser(existing), balance: undefined };
    }

    const beforePaise = toPaise(userRow.balance);
    const afterPaise = addPaise(beforePaise, refundPaise);

    await tx.user.update({
      where: { id: existing.userId },
      data: { balance: toDecimal(afterPaise) },
    });

    await tx.transaction.create({
      data: {
        userId: existing.userId,
        type: "REFUND",
        amount: toDecimal(refundPaise),
        balanceBefore: toDecimal(beforePaise),
        balanceAfter: toDecimal(afterPaise),
        description: `Refund for ${existing.serviceName} (#${existing.id})`,
        referenceId: String(existing.id),
        idempotencyKey: `order-refund:${existing.id}`,
      },
    });

    return {
      order: serializeOrderForUser(existing),
      balance: fromPaise(afterPaise),
    };
  });
}

async function refundOrderAtomically(
  orderId: number,
  reasonStatus: "cancelled" | "expired" | "failed"
) {
  const res = await refundOrderWithBalance(orderId, reasonStatus);
  return res.order;
}

export function validateOrderPurchaseParams(params: {
  service: string;
  country?: string;
  maxPrice?: number;
  operator?: string;
  exceptProviders?: string;
}): string | null {
  if (!/^[a-zA-Z0-9_-]{1,32}$/.test(params.service)) {
    return "Invalid service code";
  }
  if (params.country !== undefined && !/^[a-zA-Z0-9_-]{1,16}$/.test(params.country)) {
    return "Invalid country code";
  }
  if (params.operator !== undefined && !/^[a-zA-Z0-9_-]{1,32}$/.test(params.operator)) {
    return "Invalid operator parameter";
  }
  if (params.exceptProviders !== undefined && !/^[0-9,]{1,64}$/.test(params.exceptProviders)) {
    return "Invalid exceptProviders parameter";
  }
  if (params.maxPrice !== undefined) {
    if (!Number.isFinite(params.maxPrice) || params.maxPrice <= 0 || params.maxPrice > 50000) {
      return "Invalid maxPrice parameter";
    }
  }
  return null;
}

export async function buyNumberForUser(params: {
  userId: string;
  service: string;
  country?: string;
  maxPrice?: number;
  operator?: string;
  exceptProviders?: string;
}) {
  const paramErr = validateOrderPurchaseParams(params);
  if (paramErr) {
    return {
      ok: false as const,
      status: 400,
      code: "BAD_PARAMS",
      message: paramErr,
    };
  }

  const [cfg, servicesCatalog, offersRes] = await Promise.all([
    getSystemConfig(),
    fetchUpstreamServices(),
    params.country ? fetchServiceCountryOffers(params.service) : Promise.resolve(null),
  ]);

  if (!cfg.effectiveUpstreamApiKey) {
    return {
      ok: false as const,
      status: 503,
      code: "UPSTREAM_NOT_CONFIGURED",
      message: "Upstream SMS provider is not configured yet.",
    };
  }

  const svcMeta = servicesCatalog.services.find((s) => s.code === params.service);
  if (isHiddenService(params.service, svcMeta?.name)) {
    return {
      ok: false as const,
      status: 400,
      code: "OPERATION_NOT_AVAILABLE",
      message: "This WhatsApp service variant is disabled. Please use WhatsApp (wa).",
    };
  }

  let estimatedSellPrice = svcMeta?.price ?? 15;
  let countryName = params.country ? `Country #${params.country}` : "Any Country";

  if (params.country && offersRes) {
    const match = offersRes.offers.find((o) => o.country_code === params.country);
    if (match) {
      estimatedSellPrice = match.price;
      countryName = match.country_name;
    }
  }

  const estimatedPaise = Math.max(1, toPaise(estimatedSellPrice));
  // Never allow client maxPrice to reduce the required hold below the catalog price
  if (params.maxPrice !== undefined) {
    const maxPricePaise = toPaise(params.maxPrice);
    if (maxPricePaise < estimatedPaise) {
      return {
        ok: false as const,
        status: 400,
        code: "MAX_PRICE_EXCEEDED",
        message: `Maximum price ₹${formatPaiseInr(maxPricePaise)} is below current price ₹${formatPaiseInr(estimatedPaise)}`,
      };
    }
  }
  const holdPaise = estimatedPaise;

  // Atomic wallet deduction with FOR UPDATE row lock + pending order creation
  const holdResult = await prisma.$transaction(async (tx) => {
    const locked = await tx.$queryRaw<Array<{ id: string; balance: Prisma.Decimal }>>`
      SELECT id, balance FROM "User" WHERE id = ${params.userId} FOR UPDATE
    `;
    const userRow = locked[0];
    if (!userRow) {
      return { ok: false as const, code: "BAD_KEY", message: "User not found" };
    }

    const beforePaise = toPaise(userRow.balance);
    if (beforePaise < holdPaise) {
      return {
        ok: false as const,
        code: "NO_BALANCE",
        message: `Insufficient balance. Required: ₹${formatPaiseInr(holdPaise)}, Available: ₹${formatPaiseInr(beforePaise)}`,
      };
    }

    const afterPaise = subPaise(beforePaise, holdPaise);
    await tx.user.update({
      where: { id: params.userId },
      data: { balance: toDecimal(afterPaise) },
    });

    const order = await tx.order.create({
      data: {
        userId: params.userId,
        serviceCode: params.service,
        serviceName: svcMeta?.name || params.service.toUpperCase(),
        countryCode: params.country || "any",
        countryName,
        sellPrice: toDecimal(holdPaise),
        multiSms: Boolean(svcMeta?.multi_sms),
        status: "pending",
      },
    });

    await tx.transaction.create({
      data: {
        userId: params.userId,
        type: "SPEND",
        amount: toDecimal(holdPaise),
        balanceBefore: toDecimal(beforePaise),
        balanceAfter: toDecimal(afterPaise),
        description: `Purchase ${svcMeta?.name || params.service} (#${order.id})`,
        referenceId: String(order.id),
        idempotencyKey: `order-spend:${order.id}`,
      },
    });

    return { ok: true as const, order, balanceAfterPaise: afterPaise };
  });

  if (!holdResult.ok) {
    return {
      ok: false as const,
      status: holdResult.code === "NO_BALANCE" ? 402 : 400,
      code: holdResult.code,
      message: holdResult.message,
    };
  }

  const maxUpstreamPrice = params.maxPrice
    ? shouldApplyMarkup(params.service, svcMeta?.name)
      ? fromPaise(
          Math.floor(
            (toPaise(params.maxPrice) * 100) / (100 + Math.max(0, cfg.markupPercent))
          )
        )
      : fromPaise(toPaise(params.maxPrice))
    : undefined;

  const upstream = await upstreamGetNumber({
    service: params.service,
    country: params.country,
    maxPrice: maxUpstreamPrice,
    operator: params.operator,
    exceptProviders: params.exceptProviders,
  });

  if (!upstream.ok) {
    await refundOrderAtomically(holdResult.order.id, "failed");
    return {
      ok: false as const,
      status: 400,
      code: upstream.code,
      message: upstream.message,
    };
  }

  const d = upstream.data;
  const actualUpstreamPrice = Number(d.price) || 0;
  const actualSellPrice = applyMarkup(
    actualUpstreamPrice,
    cfg.markupPercent,
    cfg.minMarkupInr,
    params.service,
    d.service || svcMeta?.name
  );
  const actualSellPaise = Math.max(1, toPaise(actualSellPrice));
  const diffPaise = subPaise(holdPaise, actualSellPaise);
  const expiresIn = Math.max(60, Math.min(7200, Number(d.expires_in) || 1200));

  const orderUpdateData = {
    upstreamActivationId: String(d.activation_id),
    upstreamOrderId: d.order_id ? String(d.order_id) : null,
    serviceName: d.service || holdResult.order.serviceName,
    countryCode: d.country_code ? String(d.country_code) : holdResult.order.countryCode,
    countryName: d.country || holdResult.order.countryName,
    phoneNumber: d.number || d.phone_number || null,
    providerId: d.provider_id ?? null,
    operatorId: params.operator ?? null,
    upstreamPrice: toDecimal(toPaise(actualUpstreamPrice)),
    sellPrice: toDecimal(actualSellPaise),
    multiSms: typeof d.multi_sms === "boolean" ? d.multi_sms : holdResult.order.multiSms,
    cancelLockSeconds: Math.max(0, Number(d.cancel_lock) || 60),
    expiresAt: new Date(Date.now() + expiresIn * 1000),
    status: "active",
  };

  if (diffPaise === 0) {
    const updatedOrder = await prisma.order.update({
      where: { id: holdResult.order.id },
      data: orderUpdateData,
    });
    return {
      ok: true as const,
      order: serializeOrderForUser(updatedOrder),
      balance: fromPaise(holdResult.balanceAfterPaise),
    };
  }

  const reconciled = await prisma.$transaction(async (tx) => {
    const locked = await tx.$queryRaw<Array<{ id: string; balance: Prisma.Decimal }>>`
      SELECT id, balance FROM "User" WHERE id = ${params.userId} FOR UPDATE
    `;
    const userRow = locked[0];
    if (!userRow) {
      return { ok: false as const, code: "USER_NOT_FOUND", message: "User not found" };
    }

    const beforePaise = toPaise(userRow.balance);

    if (diffPaise > 0) {
      const afterPaise = addPaise(beforePaise, diffPaise);
      const updatedOrder = await tx.order.update({
        where: { id: holdResult.order.id },
        data: orderUpdateData,
      });
      await tx.user.update({
        where: { id: params.userId },
        data: { balance: toDecimal(afterPaise) },
      });
      await tx.transaction.create({
        data: {
          userId: params.userId,
          type: "REFUND",
          amount: toDecimal(diffPaise),
          balanceBefore: toDecimal(beforePaise),
          balanceAfter: toDecimal(afterPaise),
          description: `Price adjustment refund for order #${holdResult.order.id}`,
          referenceId: String(holdResult.order.id),
          idempotencyKey: `order-adj-refund:${holdResult.order.id}`,
        },
      });
      return { ok: true as const, updatedOrder, finalBalancePaise: afterPaise };
    }

    // diffPaise < 0: extra charge required; never grant an unpaid activation!
    const extraPaise = Math.abs(diffPaise);
    if (beforePaise < extraPaise) {
      return {
        ok: false as const,
        code: "NO_BALANCE",
        message: `Insufficient balance for final price ₹${formatPaiseInr(actualSellPaise)}.`,
      };
    }

    const afterPaise = subPaise(beforePaise, extraPaise);
    const updatedOrder = await tx.order.update({
      where: { id: holdResult.order.id },
      data: orderUpdateData,
    });
    await tx.user.update({
      where: { id: params.userId },
      data: { balance: toDecimal(afterPaise) },
    });
    await tx.transaction.create({
      data: {
        userId: params.userId,
        type: "SPEND",
        amount: toDecimal(extraPaise),
        balanceBefore: toDecimal(beforePaise),
        balanceAfter: toDecimal(afterPaise),
        description: `Price adjustment for order #${holdResult.order.id}`,
        referenceId: String(holdResult.order.id),
        idempotencyKey: `order-adj-spend:${holdResult.order.id}`,
      },
    });
    return { ok: true as const, updatedOrder, finalBalancePaise: afterPaise };
  });

  if (!reconciled.ok) {
    // Best-effort upstream cancel + full refund of initial hold
    await upstreamSetStatus(String(d.activation_id), -1).catch(() => {});
    await refundOrderAtomically(holdResult.order.id, "failed");
    return {
      ok: false as const,
      status: 402,
      code: reconciled.code,
      message: reconciled.message,
    };
  }

  return {
    ok: true as const,
    order: serializeOrderForUser(reconciled.updatedOrder),
    balance: fromPaise(reconciled.finalBalancePaise),
  };
}

export async function syncOrderWithUpstream(orderId: number): Promise<PublicOrderView | null> {
  const order = await prisma.order.findUnique({ where: { id: orderId } });
  if (!order) return null;

  if (["completed", "cancelled", "expired", "failed"].includes(order.status)) {
    return serializeOrderForUser(order);
  }

  if (!order.upstreamActivationId) {
    return serializeOrderForUser(order);
  }

  const res = await upstreamGetStatusV2(order.upstreamActivationId);
  if (!res.ok) {
    if (order.expiresAt && Date.now() > order.expiresAt.getTime() && !order.otpCode) {
      return refundOrderAtomically(order.id, "expired");
    }
    return serializeOrderForUser(order);
  }

  const data = res.data;
  const incomingSms =
    data.all_sms && data.all_sms.length > 0
      ? data.all_sms
      : data.code
      ? [{ code: data.code, text: data.text || data.code, time: new Date().toISOString() }]
      : [];

  if (data.status === "cancelled" || data.status === "expired") {
    if (incomingSms.length === 0) {
      return refundOrderAtomically(order.id, data.status);
    }
  }

  let nextStatus = order.status;
  if (data.status === "completed") nextStatus = "completed";
  else if (data.status === "waiting_next") nextStatus = "waiting_next";
  else if (incomingSms.length > 0 && !order.multiSms) nextStatus = "completed";
  else if (incomingSms.length > 0) nextStatus = "active";

  const latestCode = data.code || incomingSms[incomingSms.length - 1]?.code || order.otpCode;
  const latestText = data.text || incomingSms[incomingSms.length - 1]?.text || order.smsText;
  const nextAllSmsJson = JSON.stringify(incomingSms);

  // Atomically claim the SMS/status transition inside a transaction with FOR UPDATE
  // so concurrent pollers never overwrite terminal states or double-dispatch webhooks.
  const syncTx = await prisma.$transaction(async (tx) => {
    const lockedOrders = await tx.$queryRaw<Array<{ id: number; status: string; allSmsJson: string; completedAt: Date | null }>>`
      SELECT id, status, "allSmsJson", "completedAt" FROM "Order" WHERE id = ${order.id} FOR UPDATE
    `;
    const current = lockedOrders[0];
    if (!current || ["completed", "cancelled", "expired", "failed"].includes(current.status)) {
      const fresh = await tx.order.findUnique({ where: { id: order.id } });
      return { updated: fresh, prevCount: incomingSms.length };
    }

    const previousSms: Array<{ code: string; text: string; time?: string }> = (() => {
      try {
        return JSON.parse(current.allSmsJson || "[]");
      } catch {
        return [];
      }
    })();

    const updated = await tx.order.update({
      where: { id: order.id },
      data: {
        status: nextStatus,
        otpCode: latestCode,
        smsText: latestText,
        allSmsJson: nextAllSmsJson,
        completedAt: nextStatus === "completed" && !current.completedAt ? new Date() : current.completedAt,
      },
    });

    return { updated, prevCount: previousSms.length };
  });

  if (!syncTx.updated) return null;

  if (incomingSms.length > syncTx.prevCount) {
    for (let i = syncTx.prevCount; i < incomingSms.length; i++) {
      const sms = incomingSms[i];
      await dispatchUserWebhook({
        userId: order.userId,
        event: "sms",
        sequence: i + 1,
        payload: {
          activationId: String(order.upstreamActivationId || order.id),
          orderId: String(order.id),
          service: order.serviceCode,
          text: sms.text || sms.code,
          code: sms.code,
          country: Number(order.countryCode) || 0,
          receivedAt: sms.time || new Date().toISOString(),
        },
      });
    }
  }

  return serializeOrderForUser(syncTx.updated);
}

export async function updateOrderStatusForUser(params: {
  order: {
    id: number;
    userId: string;
    upstreamActivationId: string | null;
    status: string;
    otpCode: string | null;
    multiSms: boolean;
  };
  statusAction: number;
}) {
  const { order, statusAction } = params;
  if (![1, 3, 6, 8, -1].includes(statusAction)) {
    return { ok: false as const, code: "BAD_STATUS", message: "Unsupported status code" };
  }
  if (!order.upstreamActivationId) {
    return {
      ok: false as const,
      code: "NO_ACTIVATION",
      message: "Order has no upstream activation ID",
    };
  }

  // Re-fetch authoritative order state to prevent terminal state manipulation
  const latestOrder = await prisma.order.findFirst({
    where: { id: order.id, userId: order.userId },
  });
  if (!latestOrder) {
    return { ok: false as const, code: "NO_ACTIVATION", message: "Order not found" };
  }
  if (["completed", "cancelled", "expired", "failed"].includes(latestOrder.status) || latestOrder.refunded) {
    return {
      ok: false as const,
      code: "ALREADY_FINISHED",
      message: `Order is already ${latestOrder.status}`,
    };
  }
  if ((statusAction === -1 || statusAction === 8) && latestOrder.otpCode) {
    return {
      ok: false as const,
      code: "BAD_STATUS",
      message: "Cannot cancel an order after an OTP code has already been received",
    };
  }

  const upstream = await upstreamSetStatus(latestOrder.upstreamActivationId!, statusAction);
  if (!upstream.ok) {
    return {
      ok: false as const,
      code: upstream.code,
      message: upstream.message,
      waitSeconds: upstream.waitSeconds,
    };
  }

  if (statusAction === -1 || statusAction === 8) {
    const refunded = await refundOrderWithBalance(latestOrder.id, "cancelled");
    return {
      ok: true as const,
      code: "ACCESS_CANCEL",
      order: refunded.order,
      balance: refunded.balance,
    };
  }

  if (statusAction === 1) {
    return {
      ok: true as const,
      code: "ACCESS_READY",
      order: serializeOrderForUser(latestOrder),
      balance: undefined,
    };
  }

  if (statusAction === 3) {
    const updated = await prisma.order.update({
      where: { id: latestOrder.id },
      data: { status: "waiting_next" },
    });
    return {
      ok: true as const,
      code: "ACCESS_RETRY_GET",
      order: serializeOrderForUser(updated),
      balance: undefined,
    };
  }

  if (statusAction === 6) {
    const updated = await prisma.order.update({
      where: { id: latestOrder.id },
      data: { status: "completed", completedAt: new Date() },
    });
    return {
      ok: true as const,
      code: "ACCESS_ACTIVATION",
      order: serializeOrderForUser(updated),
      balance: undefined,
    };
  }

  return { ok: false as const, code: "BAD_STATUS", message: "Unsupported status code" };
}

export async function regetOrderForUser(orderId: number, userId: string) {
  const order = await prisma.order.findFirst({
    where: { id: orderId, userId },
  });
  if (!order || !order.upstreamActivationId) {
    return { ok: false as const, code: "NO_ACTIVATION", message: "Activation not found" };
  }

  const cfg = await getSystemConfig();
  const chargePaise = Math.max(1, toPaise(order.sellPrice));

  // Atomic balance hold + placeholder order creation for safe ledger accounting
  const hold = await prisma.$transaction(async (tx) => {
    const locked = await tx.$queryRaw<Array<{ id: string; balance: Prisma.Decimal }>>`
      SELECT id, balance FROM "User" WHERE id = ${userId} FOR UPDATE
    `;
    const u = locked[0];
    if (!u) return { ok: false as const, code: "BAD_KEY", message: "User not found" };
    const beforePaise = toPaise(u.balance);
    if (beforePaise < chargePaise) {
      return { ok: false as const, code: "NO_BALANCE", message: "Insufficient wallet balance" };
    }

    const afterPaise = subPaise(beforePaise, chargePaise);
    await tx.user.update({
      where: { id: userId },
      data: { balance: toDecimal(afterPaise) },
    });

    const created = await tx.order.create({
      data: {
        userId,
        serviceCode: order.serviceCode,
        serviceName: order.serviceName,
        countryCode: order.countryCode,
        countryName: order.countryName,
        providerId: order.providerId,
        sellPrice: toDecimal(chargePaise),
        multiSms: order.multiSms,
        status: "pending",
      },
    });

    await tx.transaction.create({
      data: {
        userId,
        type: "SPEND",
        amount: toDecimal(chargePaise),
        balanceBefore: toDecimal(beforePaise),
        balanceAfter: toDecimal(afterPaise),
        description: `Re-get ${order.serviceName} (#${created.id})`,
        referenceId: String(created.id),
        idempotencyKey: `order-spend:${created.id}`,
      },
    });

    return { ok: true as const, order: created, balanceAfterPaise: afterPaise };
  });

  if (!hold.ok) {
    return { ok: false as const, code: hold.code, message: hold.message };
  }

  const upstream = await upstreamRegetNumber(order.upstreamActivationId);
  if (!upstream.ok) {
    await refundOrderAtomically(hold.order.id, "failed");
    return { ok: false as const, code: upstream.code, message: upstream.message };
  }

  const actualSellPrice = applyMarkup(
    upstream.data.price,
    cfg.markupPercent,
    cfg.minMarkupInr,
    order.serviceCode,
    order.serviceName
  );
  const actualSellPaise = Math.max(1, toPaise(actualSellPrice));
  const diffPaise = subPaise(chargePaise, actualSellPaise);
  const expiresIn = Math.max(60, Math.min(7200, Number(upstream.data.expires_in) || 1200));

  const regetResult = await prisma.$transaction(async (tx) => {
    const locked = await tx.$queryRaw<Array<{ id: string; balance: Prisma.Decimal }>>`
      SELECT id, balance FROM "User" WHERE id = ${userId} FOR UPDATE
    `;
    const u = locked[0];
    if (!u) return { ok: false as const, code: "BAD_KEY", message: "User not found" };

    const beforePaise = toPaise(u.balance);
    let finalPaise = beforePaise;

    if (diffPaise < 0) {
      const extraPaise = Math.abs(diffPaise);
      if (beforePaise < extraPaise) {
        return { ok: false as const, code: "NO_BALANCE", message: "Insufficient wallet balance" };
      }
      finalPaise = subPaise(beforePaise, extraPaise);
      await tx.user.update({ where: { id: userId }, data: { balance: toDecimal(finalPaise) } });
      await tx.transaction.create({
        data: {
          userId,
          type: "SPEND",
          amount: toDecimal(extraPaise),
          balanceBefore: toDecimal(beforePaise),
          balanceAfter: toDecimal(finalPaise),
          description: `Re-get price adjustment (#${hold.order.id})`,
          referenceId: String(hold.order.id),
          idempotencyKey: `order-adj-spend:${hold.order.id}`,
        },
      });
    } else if (diffPaise > 0) {
      finalPaise = addPaise(beforePaise, diffPaise);
      await tx.user.update({ where: { id: userId }, data: { balance: toDecimal(finalPaise) } });
      await tx.transaction.create({
        data: {
          userId,
          type: "REFUND",
          amount: toDecimal(diffPaise),
          balanceBefore: toDecimal(beforePaise),
          balanceAfter: toDecimal(finalPaise),
          description: `Re-get price adjustment refund (#${hold.order.id})`,
          referenceId: String(hold.order.id),
          idempotencyKey: `order-adj-refund:${hold.order.id}`,
        },
      });
    }

    const updatedOrder = await tx.order.update({
      where: { id: hold.order.id },
      data: {
        upstreamActivationId: String(upstream.data.new_activation_id),
        upstreamOrderId: upstream.data.new_order_id ? String(upstream.data.new_order_id) : null,
        phoneNumber: upstream.data.number,
        upstreamPrice: toDecimal(toPaise(upstream.data.price)),
        sellPrice: toDecimal(actualSellPaise),
        expiresAt: new Date(Date.now() + expiresIn * 1000),
        status: "active",
      },
    });

    return { ok: true as const, order: updatedOrder, balance: fromPaise(finalPaise) };
  });

  if (!regetResult.ok) {
    await upstreamSetStatus(String(upstream.data.new_activation_id), -1).catch(() => {});
    await refundOrderAtomically(hold.order.id, "failed");
    return { ok: false as const, code: regetResult.code, message: regetResult.message };
  }

  return {
    ok: true as const,
    order: serializeOrderForUser(regetResult.order),
    balance: regetResult.balance,
  };
}
