import crypto from "crypto";
import { Prisma } from "@prisma/client";
import { prisma } from "./prisma";
import { getSystemConfig, parseServiceNotices } from "./config";
import { generateApiKey, generateReferralCode, hashPassword } from "./auth";
import { round2 } from "./currency";
import {
  addPaise,
  decimalToNumber,
  isValidMoneyInput,
  toDecimal,
  toPaise,
} from "./money";
import {
  computeDepositFeePaise,
  createDepositRequestSafe,
  processDepositDecision,
  validatePaymentReference,
} from "./deposit";
import { redeemGiftCodeForUser } from "./gift-code";
import {
  getFamPayEmailConfig,
  syncAndAutoApproveFamPayDeposits,
} from "./fampay-email";
import { logSecurityEvent } from "./audit";
import { formatPhoneWithCountryCode } from "./phone";
import { buildUpiPaymentUri, generateQrPngBuffer } from "./payment-qr";
import {
  fetchServiceCountryOffers,
  fetchUpstreamBalance,
  fetchUpstreamServices,
} from "./sastasms";
import {
  buyNumberForUser,
  regetOrderForUser,
  syncOrderWithUpstream,
  updateOrderStatusForUser,
} from "./orders";
import {
  answerCallbackQuery,
  editTelegramMessage,
  escapeHtml,
  InlineKeyboardButton,
  InlineKeyboardMarkup,
  notifyAdminsNewDeposit,
  notifyReferrerCommission,
  notifyUserDepositResult,
  ReplyKeyboardMarkup,
  sendTelegramMessage,
  sendTelegramPhoto,
  TelegramCallbackQuery,
  TelegramMessage,
  TelegramUpdate,
  TelegramUser,
} from "./telegram";

type BotState =
  | { step: "search_service" }
  | { step: "dep_amount"; method: "UPI" | "CRYPTO" }
  | { step: "dep_utr"; method: "UPI" | "CRYPTO"; amount: number }
  | { step: "gift_code" }
  | { step: "adm_credit_user" }
  | { step: "adm_credit_amt"; targetUserId: string }
  | { step: "adm_gift_input" }
  | { step: "adm_broadcast" };

const POPULAR_SERVICE_CODES = ["tg", "wa", "ig", "go", "fb", "tw", "ds", "am"];
const SERVICES_PAGE_SIZE = 8;
const COUNTRIES_PAGE_SIZE = 8;
const ORDERS_PAGE_SIZE = 6;

function parseState(raw: string | null | undefined): BotState | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as BotState;
    return parsed && typeof parsed === "object" && "step" in parsed ? parsed : null;
  } catch {
    return null;
  }
}

async function setUserState(userId: string, state: BotState | null) {
  await prisma.user.update({
    where: { id: userId },
    data: { telegramState: state ? JSON.stringify(state) : null },
  });
}

function getMainReplyKeyboard(isAdmin: boolean): ReplyKeyboardMarkup {
  const rows: Array<Array<{ text: string }>> = [
    [{ text: "🛒 Buy Number" }, { text: "📦 Active Orders" }],
    [{ text: "💰 Wallet & Deposit" }, { text: "🎁 Gift Code" }],
    [{ text: "🤝 Refer & Earn" }, { text: "🆘 Support" }],
  ];
  if (isAdmin) {
    rows.push([{ text: "🛡 Admin Panel" }]);
  }
  return {
    keyboard: rows,
    resize_keyboard: true,
  };
}

function isTelegramAdmin(
  _userRole: string,
  telegramId: string,
  adminIds: string[]
): boolean {
  if (!/^\d{5,20}$/.test(telegramId)) return false;
  return adminIds.includes(telegramId);
}

async function ensureTelegramUser(tgUser: TelegramUser, referralCodeArg?: string) {
  const tgId = String(tgUser.id);
  const fullName =
    [tgUser.first_name, tgUser.last_name].filter(Boolean).join(" ").trim() ||
    tgUser.username ||
    `TG_${tgId}`;
  const tgUsername = tgUser.username ? `@${tgUser.username}` : null;

  const existing = await prisma.user.findUnique({
    where: { telegramId: tgId },
  });

  if (!existing && referralCodeArg?.startsWith("link_")) {
    const key = referralCodeArg.slice(5).trim();
    if (key) {
      const cfg = await getSystemConfig();
      const targetUser = await prisma.user.findUnique({ where: { apiKey: key } });
      if (
        targetUser &&
        !targetUser.telegramId &&
        (targetUser.role !== "ADMIN" || cfg.effectiveTelegramAdminIds.includes(tgId))
      ) {
        return prisma.user.update({
          where: { id: targetUser.id },
          data: { telegramId: tgId, telegramUsername: tgUsername },
        });
      }
    }
  }

  if (existing) {
    if (tgUsername !== existing.telegramUsername) {
      return prisma.user.update({
        where: { id: existing.id },
        data: { telegramUsername: tgUsername },
      });
    }
    return existing;
  }

  let referredById: string | null = null;
  if (referralCodeArg) {
    const code = referralCodeArg.trim().toUpperCase();
    if (code) {
      const refUser = await prisma.user.findUnique({
        where: { referralCode: code },
        select: { id: true, telegramId: true },
      });
      if (refUser && refUser.telegramId !== tgId) {
        referredById = refUser.id;
      }
    }
  }

  const randomPassword = crypto.randomBytes(24).toString("hex");
  const passwordHash = await hashPassword(randomPassword);

  const created = await prisma.user.create({
    data: {
      name: fullName,
      email: `tg_${tgId}@telegram.local`,
      passwordHash,
      role: "USER",
      telegramId: tgId,
      telegramUsername: tgUsername,
      apiKey: generateApiKey(),
      referralCode: generateReferralCode(),
      referredById,
    },
  });

  return created;
}

async function sendOrEdit(
  chatId: number | string,
  messageId: number | undefined,
  text: string,
  replyMarkup?: InlineKeyboardMarkup
) {
  if (messageId) {
    const res = await editTelegramMessage(chatId, messageId, text, { replyMarkup });
    if (res.ok || res.description.toLowerCase().includes("message is not modified")) {
      return res;
    }
  }
  return sendTelegramMessage(chatId, text, { replyMarkup });
}

export function buildOrderCard(order: {
  id: number;
  serviceName: string;
  serviceCode: string;
  countryCode?: string | null;
  countryName: string;
  phoneNumber: string | null;
  sellPrice: number | Prisma.Decimal;
  status: string;
  otpCode: string | null;
  smsText: string | null;
  allSmsJson: string;
  multiSms: boolean;
  refunded: boolean;
  expiresAt: Date | null;
  cancelLockSeconds: number;
  createdAt: Date;
}): { text: string; replyMarkup: InlineKeyboardMarkup } {
  const smsList: Array<{ code: string; text: string }> = (() => {
    try {
      return JSON.parse(order.allSmsJson || "[]");
    } catch {
      return [];
    }
  })();

  const statusBadge: Record<string, string> = {
    pending: "⏳ Pending",
    active: "🟢 Active (Waiting SMS)",
    waiting_next: "🔄 Waiting Next SMS",
    completed: "✅ Completed",
    cancelled: "❌ Cancelled (Refunded)",
    expired: "⌛ Expired (Refunded)",
    failed: "⚠️ Failed (Refunded)",
  };

  const remainingMin = order.expiresAt
    ? Math.max(0, Math.ceil((order.expiresAt.getTime() - Date.now()) / 60000))
    : null;

  const formattedPhone = formatPhoneWithCountryCode(
    order.phoneNumber,
    order.countryCode,
    order.countryName
  );

  const lines = [
    `📦 <b>Order #${order.id}</b> — ${escapeHtml(order.serviceName)}`,
    `🌍 Country: <b>${escapeHtml(order.countryName)}</b>`,
    `📱 Number: <code>${escapeHtml(formattedPhone || "Assigning...")}</code>`,
    `💰 Price: <b>₹${decimalToNumber(order.sellPrice).toFixed(2)}</b>${order.refunded ? " (Refunded)" : ""}`,
    `📊 Status: <b>${statusBadge[order.status] || escapeHtml(order.status)}</b>`,
  ];

  if (
    remainingMin !== null &&
    ["pending", "active", "waiting_next"].includes(order.status)
  ) {
    lines.push(`⏱ Time Left: ~${remainingMin} min`);
  }

  if (smsList.length > 0) {
    lines.push(``);
    lines.push(`📩 <b>Received SMS (${smsList.length}):</b>`);
    smsList.forEach((sms, idx) => {
      lines.push(
        `${smsList.length > 1 ? `#${idx + 1} ` : ""}OTP: <code>${escapeHtml(sms.code)}</code>`
      );
      if (sms.text && sms.text !== sms.code) {
        lines.push(`💬 <i>${escapeHtml(sms.text)}</i>`);
      }
    });
  } else if (order.otpCode) {
    lines.push(``);
    lines.push(`🔑 OTP: <code>${escapeHtml(order.otpCode)}</code>`);
    if (order.smsText && order.smsText !== order.otpCode) {
      lines.push(`💬 <i>${escapeHtml(order.smsText)}</i>`);
    }
  } else if (["pending", "active", "waiting_next"].includes(order.status)) {
    lines.push(``);
    lines.push(`<i>Tap "Check OTP" below after requesting the code in the app.</i>`);
  }

  const buttons: InlineKeyboardButton[][] = [];
  const isLive = ["pending", "active", "waiting_next"].includes(order.status);

  if (isLive) {
    buttons.push([
      { text: "🔄 Check OTP", callback_data: `ord:chk:${order.id}` },
      { text: "❌ Cancel & Refund", callback_data: `ord:can:${order.id}` },
    ]);
    const row2: InlineKeyboardButton[] = [];
    if (order.multiSms || order.otpCode) {
      row2.push({ text: "📩 Next SMS", callback_data: `ord:nxt:${order.id}` });
    }
    if (order.otpCode) {
      row2.push({ text: "✅ Finish", callback_data: `ord:fin:${order.id}` });
    }
    if (row2.length > 0) buttons.push(row2);
  } else {
    buttons.push([
      { text: "🔁 Re-get Same Number", callback_data: `ord:rgt:${order.id}` },
      { text: "🛒 Buy Again", callback_data: `buy:svc:${order.serviceCode}:0` },
    ]);
  }

  buttons.push([
    { text: "📦 All Orders", callback_data: "ord:list:0" },
    { text: "🏠 Menu", callback_data: "menu:home" },
  ]);

  return { text: lines.join("\n"), replyMarkup: { inline_keyboard: buttons } };
}

async function showHomeMenu(
  chatId: number | string,
  user: {
    id: string;
    name: string;
    balance: number | Prisma.Decimal;
    role: string;
    telegramId: string | null;
  },
  isAdmin: boolean,
  messageId?: number,
  sendReplyKeyboard = false
) {
  const cfg = await getSystemConfig();
  const activeOrders = await prisma.order.count({
    where: {
      userId: user.id,
      status: { in: ["pending", "active", "waiting_next"] },
    },
  });

  const text = [
    `👋 Welcome to <b>${escapeHtml(cfg.siteName)}</b>, ${escapeHtml(user.name)}!`,
    ``,
    `👛 Balance: <b>₹${decimalToNumber(user.balance).toFixed(2)}</b>`,
    `📦 Active Orders: <b>${activeOrders}</b>`,
    ``,
    `Buy instant virtual numbers for OTP verification across 2,900+ apps & 180+ countries.`,
  ].join("\n");

  const inline: InlineKeyboardButton[][] = [
    [
      { text: "🛒 Buy Number", callback_data: "buy:home" },
      { text: `📦 Orders (${activeOrders})`, callback_data: "ord:list:0" },
    ],
    [
      { text: "💰 Wallet & Deposit", callback_data: "wal:home" },
      { text: "🎁 Gift Code", callback_data: "wal:gift" },
    ],
    [
      { text: "🤝 Refer & Earn", callback_data: "ref:home" },
      { text: "🆘 Support", callback_data: "sup:home" },
    ],
  ];
  if (isAdmin) {
    inline.push([{ text: "🛡 Admin Panel", callback_data: "adm:home" }]);
  }

  if (sendReplyKeyboard) {
    await sendTelegramMessage(chatId, text, {
      replyMarkup: getMainReplyKeyboard(isAdmin),
    });
    return;
  }

  await sendOrEdit(chatId, messageId, text, { inline_keyboard: inline });
}

async function showBuyHome(chatId: number | string, messageId?: number) {
  const { services } = await fetchUpstreamServices();
  const byCode = new Map(services.map((s) => [s.code, s]));

  const popular = POPULAR_SERVICE_CODES.map((c) => byCode.get(c)).filter(
    (s): s is NonNullable<typeof s> => Boolean(s)
  );
  const picks = popular.length > 0 ? popular : services.slice(0, 8);

  const buttons: InlineKeyboardButton[][] = [];
  for (let i = 0; i < picks.length; i += 2) {
    const row: InlineKeyboardButton[] = [];
    for (const svc of picks.slice(i, i + 2)) {
      row.push({
        text: `${svc.name.slice(0, 16)} • ₹${svc.price.toFixed(2)}`,
        callback_data: `buy:svc:${svc.code}:0`,
      });
    }
    buttons.push(row);
  }

  buttons.push([
    { text: "🔍 Search Service", callback_data: "buy:search" },
    { text: `📋 All Services (${services.length})`, callback_data: "buy:page:0" },
  ]);
  buttons.push([{ text: "🏠 Main Menu", callback_data: "menu:home" }]);

  await sendOrEdit(
    chatId,
    messageId,
    [
      `🛒 <b>Buy Virtual Number</b>`,
      ``,
      `Pick a popular service below or search from <b>${services.length}</b> available platforms:`,
    ].join("\n"),
    { inline_keyboard: buttons }
  );
}

async function showServicesPage(
  chatId: number | string,
  page: number,
  messageId?: number
) {
  const { services } = await fetchUpstreamServices();
  const totalPages = Math.max(1, Math.ceil(services.length / SERVICES_PAGE_SIZE));
  const safePage = Math.min(Math.max(0, page), totalPages - 1);
  const slice = services.slice(
    safePage * SERVICES_PAGE_SIZE,
    (safePage + 1) * SERVICES_PAGE_SIZE
  );

  const buttons: InlineKeyboardButton[][] = slice.map((svc) => [
    {
      text: `${svc.name.slice(0, 26)} — ₹${svc.price.toFixed(2)}${svc.multi_sms ? " (Multi)" : ""}`,
      callback_data: `buy:svc:${svc.code}:0`,
    },
  ]);

  const nav: InlineKeyboardButton[] = [];
  if (safePage > 0) {
    nav.push({ text: "⬅️ Prev", callback_data: `buy:page:${safePage - 1}` });
  }
  nav.push({ text: `${safePage + 1}/${totalPages}`, callback_data: "buy:search" });
  if (safePage < totalPages - 1) {
    nav.push({ text: "Next ➡️", callback_data: `buy:page:${safePage + 1}` });
  }
  buttons.push(nav);
  buttons.push([
    { text: "🔍 Search", callback_data: "buy:search" },
    { text: "🔙 Back", callback_data: "buy:home" },
  ]);

  await sendOrEdit(
    chatId,
    messageId,
    `📋 <b>All Services</b> (Page ${safePage + 1}/${totalPages})\n\nSelect a service:`,
    { inline_keyboard: buttons }
  );
}

async function showCountriesForService(
  chatId: number | string,
  serviceCode: string,
  page: number,
  messageId?: number
) {
  const [{ services }, offersRes, cfg] = await Promise.all([
    fetchUpstreamServices(),
    fetchServiceCountryOffers(serviceCode),
    getSystemConfig(),
  ]);

  const svc = services.find((s) => s.code === serviceCode);
  const notices = parseServiceNotices(cfg.serviceNoticesJson);
  const notice = notices[serviceCode];

  const offers = offersRes.offers.filter((o) => o.qty > 0);
  const totalPages = Math.max(1, Math.ceil(offers.length / COUNTRIES_PAGE_SIZE));
  const safePage = Math.min(Math.max(0, page), totalPages - 1);
  const slice = offers.slice(
    safePage * COUNTRIES_PAGE_SIZE,
    (safePage + 1) * COUNTRIES_PAGE_SIZE
  );

  const buttons: InlineKeyboardButton[][] = [];
  if (safePage === 0) {
    buttons.push([
      {
        text: `🌐 Any Country (Best Available)${svc ? ` • ~₹${svc.price.toFixed(2)}` : ""}`,
        callback_data: `buy:go:${serviceCode}:any`,
      },
    ]);
  }

  for (const o of slice) {
    const flag = o.flag ? `${o.flag} ` : "";
    buttons.push([
      {
        text: `${flag}${o.country_name.slice(0, 18)} • ₹${o.price.toFixed(2)} (${o.qty})`,
        callback_data: `buy:go:${serviceCode}:${o.country_code}`,
      },
    ]);
  }

  if (offers.length > COUNTRIES_PAGE_SIZE) {
    const nav: InlineKeyboardButton[] = [];
    if (safePage > 0) {
      nav.push({ text: "⬅️ Prev", callback_data: `buy:svc:${serviceCode}:${safePage - 1}` });
    }
    nav.push({ text: `${safePage + 1}/${totalPages}`, callback_data: `buy:svc:${serviceCode}:${safePage}` });
    if (safePage < totalPages - 1) {
      nav.push({ text: "Next ➡️", callback_data: `buy:svc:${serviceCode}:${safePage + 1}` });
    }
    buttons.push(nav);
  }

  buttons.push([
    { text: "🔙 Services", callback_data: "buy:home" },
    { text: "🏠 Menu", callback_data: "menu:home" },
  ]);

  const lines = [
    `🌍 <b>Select Country for ${escapeHtml(svc?.name || serviceCode.toUpperCase())}</b>`,
    notice ? `\nℹ️ <i>${escapeHtml(notice)}</i>` : "",
    offers.length === 0
      ? `\n⚠️ No specific country stock returned right now. You can try Any Country.`
      : `\nTap a country to continue:`,
  ].filter(Boolean);

  await sendOrEdit(chatId, messageId, lines.join("\n"), { inline_keyboard: buttons });
}

async function showBuyConfirm(
  chatId: number | string,
  user: { balance: number | Prisma.Decimal },
  serviceCode: string,
  countryCode: string,
  messageId?: number
) {
  const [{ services }, offersRes, cfg] = await Promise.all([
    fetchUpstreamServices(),
    fetchServiceCountryOffers(serviceCode),
    getSystemConfig(),
  ]);

  const svc = services.find((s) => s.code === serviceCode);
  const match =
    countryCode !== "any"
      ? offersRes.offers.find((o) => o.country_code === countryCode)
      : undefined;

  const price = match?.price ?? svc?.price ?? 15;
  const userBalance = decimalToNumber(user.balance);
  const countryLabel =
    countryCode === "any"
      ? "🌐 Any Country"
      : `${match?.flag ? match.flag + " " : ""}${match?.country_name || `Country #${countryCode}`}`;
  const notices = parseServiceNotices(cfg.serviceNoticesJson);
  const notice = notices[serviceCode];

  const hasEnough = userBalance >= price;

  const lines = [
    `🧾 <b>Confirm Number Purchase</b>`,
    ``,
    `📱 Service: <b>${escapeHtml(svc?.name || serviceCode.toUpperCase())}</b>`,
    `🌍 Country: <b>${escapeHtml(countryLabel)}</b>`,
    `🔢 Type: ${svc?.multi_sms ? "Multi-OTP" : "Single OTP"}`,
    `💰 Price: <b>₹${price.toFixed(2)}</b>`,
    `👛 Your Balance: <b>₹${userBalance.toFixed(2)}</b>`,
    ...(notice ? [``, `ℹ️ <i>${escapeHtml(notice)}</i>`] : []),
    ...(!hasEnough
      ? [
          ``,
          `⚠️ <b>Insufficient balance!</b> Need ₹${(price - userBalance).toFixed(2)} more.`,
        ]
      : []),
  ];

  const buttons: InlineKeyboardButton[][] = [];
  if (hasEnough) {
    buttons.push([
      {
        text: `✅ Buy Now (₹${price.toFixed(2)})`,
        callback_data: `buy:exec:${serviceCode}:${countryCode}`,
      },
    ]);
  } else {
    buttons.push([{ text: "💰 Deposit Funds", callback_data: "wal:home" }]);
  }
  buttons.push([
    { text: "🔙 Change Country", callback_data: `buy:svc:${serviceCode}:0` },
    { text: "🏠 Menu", callback_data: "menu:home" },
  ]);

  await sendOrEdit(chatId, messageId, lines.join("\n"), { inline_keyboard: buttons });
}

async function showOrdersList(
  chatId: number | string,
  userId: string,
  page: number,
  messageId?: number
) {
  const activeOrders = await prisma.order.findMany({
    where: { userId, status: { in: ["pending", "active", "waiting_next"] } },
    select: { id: true },
    take: 10,
  });
  if (activeOrders.length > 0) {
    await Promise.allSettled(activeOrders.map((o) => syncOrderWithUpstream(o.id)));
  }

  const total = await prisma.order.count({ where: { userId } });
  const totalPages = Math.max(1, Math.ceil(total / ORDERS_PAGE_SIZE));
  const safePage = Math.min(Math.max(0, page), totalPages - 1);

  const orders = await prisma.order.findMany({
    where: { userId },
    orderBy: { createdAt: "desc" },
    skip: safePage * ORDERS_PAGE_SIZE,
    take: ORDERS_PAGE_SIZE,
  });

  if (orders.length === 0) {
    await sendOrEdit(
      chatId,
      messageId,
      `📦 <b>Your Orders</b>\n\nYou haven't placed any orders yet.`,
      {
        inline_keyboard: [
          [{ text: "🛒 Buy First Number", callback_data: "buy:home" }],
          [{ text: "🏠 Menu", callback_data: "menu:home" }],
        ],
      }
    );
    return;
  }

  const iconMap: Record<string, string> = {
    pending: "⏳",
    active: "🟢",
    waiting_next: "🔄",
    completed: "✅",
    cancelled: "❌",
    expired: "⌛",
    failed: "⚠️",
  };

  const buttons: InlineKeyboardButton[][] = orders.map((o) => {
    const formattedPhone = formatPhoneWithCountryCode(o.phoneNumber, o.countryCode, o.countryName);
    return [
      {
        text: `${iconMap[o.status] || "•"} #${o.id} ${o.serviceName.slice(0, 12)} | ${formattedPhone || "N/A"}${o.otpCode ? ` (${o.otpCode})` : ""}`,
        callback_data: `ord:view:${o.id}`,
      },
    ];
  });

  if (totalPages > 1) {
    const nav: InlineKeyboardButton[] = [];
    if (safePage > 0) nav.push({ text: "⬅️ Prev", callback_data: `ord:list:${safePage - 1}` });
    nav.push({ text: `${safePage + 1}/${totalPages}`, callback_data: `ord:list:${safePage}` });
    if (safePage < totalPages - 1) nav.push({ text: "Next ➡️", callback_data: `ord:list:${safePage + 1}` });
    buttons.push(nav);
  }
  buttons.push([
    { text: "🔄 Refresh", callback_data: `ord:list:${safePage}` },
    { text: "🏠 Menu", callback_data: "menu:home" },
  ]);

  await sendOrEdit(
    chatId,
    messageId,
    `📦 <b>Your Orders</b> (Page ${safePage + 1}/${totalPages})\n\nTap any order to inspect or check OTP:`,
    { inline_keyboard: buttons }
  );
}

async function showWalletMenu(
  chatId: number | string,
  user: { id: string; balance: number | Prisma.Decimal; apiKey: string },
  messageId?: number
) {
  const [orderCount, pendingDeposits] = await Promise.all([
    prisma.order.count({ where: { userId: user.id } }),
    prisma.depositRequest.count({ where: { userId: user.id, status: "PENDING" } }),
  ]);

  const text = [
    `💰 <b>Your Wallet</b>`,
    ``,
    `👛 Balance: <b>₹${decimalToNumber(user.balance).toFixed(2)}</b>`,
    `📦 Total Orders: <b>${orderCount}</b>`,
    `⏳ Pending Deposits: <b>${pendingDeposits}</b>`,
    `🔑 API Key: <code>${escapeHtml(user.apiKey)}</code>`,
    ``,
    `Choose a deposit method or action below:`,
  ].join("\n");

  await sendOrEdit(chatId, messageId, text, {
    inline_keyboard: [
      [
        { text: "📲 Deposit UPI", callback_data: "wal:dep:UPI" },
        { text: "💎 Deposit Crypto", callback_data: "wal:dep:CRYPTO" },
      ],
      [
        { text: "🎁 Redeem Gift Code", callback_data: "wal:gift" },
        { text: "📜 Transactions", callback_data: "wal:tx" },
      ],
      [{ text: "🏠 Menu", callback_data: "menu:home" }],
    ],
  });
}

async function showTransactions(
  chatId: number | string,
  userId: string,
  messageId?: number
) {
  const txs = await prisma.transaction.findMany({
    where: { userId },
    orderBy: { createdAt: "desc" },
    take: 10,
  });

  const lines = [`📜 <b>Recent Transactions</b>`, ``];
  if (txs.length === 0) {
    lines.push(`No transactions yet.`);
  } else {
    for (const tx of txs) {
      const sign = ["DEPOSIT", "REFUND", "COMMISSION", "BONUS"].includes(tx.type)
        ? "+"
        : tx.type === "SPEND"
        ? "-"
        : "";
      lines.push(
        `• <b>${sign}₹${decimalToNumber(tx.amount).toFixed(2)}</b> [${escapeHtml(tx.type)}] — ${escapeHtml(tx.description)}`
      );
    }
  }

  await sendOrEdit(chatId, messageId, lines.join("\n"), {
    inline_keyboard: [
      [{ text: "🔙 Wallet", callback_data: "wal:home" }, { text: "🏠 Menu", callback_data: "menu:home" }],
    ],
  });
}

async function showReferScreen(
  chatId: number | string,
  user: { id: string; referralCode: string },
  messageId?: number
) {
  const [cfg, refCount, commAgg] = await Promise.all([
    getSystemConfig(),
    prisma.user.count({ where: { referredById: user.id } }),
    prisma.commission.aggregate({
      where: { referrerId: user.id },
      _sum: { commissionAmount: true },
    }),
  ]);

  const earned = round2(decimalToNumber(commAgg._sum.commissionAmount ?? 0));
  const botLink = cfg.effectiveTelegramBotUsername
    ? `https://t.me/${cfg.effectiveTelegramBotUsername}?start=${user.referralCode}`
    : null;

  const lines = [
    `🤝 <b>Refer & Earn ${cfg.affiliatePercent}% Lifetime Commission</b>`,
    ``,
    `🎟 Your Code: <code>${escapeHtml(user.referralCode)}</code>`,
    ...(botLink ? [`🔗 Bot Invite Link:\n<code>${escapeHtml(botLink)}</code>`] : []),
    ``,
    `👥 Total Referrals: <b>${refCount}</b>`,
    `💸 Total Earned: <b>₹${earned.toFixed(2)}</b>`,
    ``,
    `Share your invite link — whenever your referrals deposit funds, ${cfg.affiliatePercent}% is credited instantly to your wallet!`,
  ];

  await sendOrEdit(chatId, messageId, lines.join("\n"), {
    inline_keyboard: [[{ text: "🏠 Menu", callback_data: "menu:home" }]],
  });
}

async function showSupportScreen(chatId: number | string, messageId?: number) {
  const cfg = await getSystemConfig();
  const lines = [
    `🆘 <b>Customer Support</b>`,
    ``,
    `✈️ Telegram: ${escapeHtml(cfg.supportTelegram)}`,
    ``,
    `If an OTP isn't received, tap <b>Cancel & Refund</b> on the order for an instant automatic wallet refund.`,
  ];

  await sendOrEdit(chatId, messageId, lines.join("\n"), {
    inline_keyboard: [[{ text: "🏠 Menu", callback_data: "menu:home" }]],
  });
}

async function showAdminHome(chatId: number | string, messageId?: number) {
  const pendingCount = await prisma.depositRequest.count({
    where: { status: "PENDING" },
  });

  await sendOrEdit(
    chatId,
    messageId,
    [
      `🛡 <b>Admin Control Panel</b>`,
      ``,
      `Pending Deposits: <b>${pendingCount}</b>`,
      ``,
      `Quick commands:`,
      `• <code>/myid</code> — Your Telegram ID`,
      `• <code>/admin</code> — Open this panel`,
    ].join("\n"),
    {
      inline_keyboard: [
        [
          { text: `📥 Pending Deposits (${pendingCount})`, callback_data: "adm:deps" },
          { text: "📊 Live Stats", callback_data: "adm:stats" },
        ],
        [
          { text: "💳 Credit / Deduct User", callback_data: "adm:credit" },
          { text: "🎁 New Gift Code", callback_data: "adm:gift" },
        ],
        [
          { text: "📢 Broadcast Message", callback_data: "adm:bcast" },
          { text: "🏠 User Menu", callback_data: "menu:home" },
        ],
      ],
    }
  );
}

async function showAdminStats(chatId: number | string, messageId?: number) {
  const [totalUsers, tgUsers, pendingDeposits, orderAgg, upstreamBal] =
    await Promise.all([
      prisma.user.count(),
      prisma.user.count({ where: { telegramId: { not: null } } }),
      prisma.depositRequest.count({ where: { status: "PENDING" } }),
      prisma.order.aggregate({
        _count: { id: true },
        _sum: { sellPrice: true, upstreamPrice: true },
        where: { refunded: false },
      }),
      fetchUpstreamBalance(),
    ]);

  const gross = round2(decimalToNumber(orderAgg._sum.sellPrice ?? 0));
  const cost = round2(decimalToNumber(orderAgg._sum.upstreamPrice ?? 0));
  const profit = round2(gross - cost);

  const lines = [
    `📊 <b>Platform Statistics</b>`,
    ``,
    `👥 Total Users: <b>${totalUsers}</b> (TG Bot: <b>${tgUsers}</b>)`,
    `📥 Pending Deposits: <b>${pendingDeposits}</b>`,
    `📦 Paid Orders: <b>${orderAgg._count.id}</b>`,
    `💰 Gross Revenue: <b>₹${gross.toFixed(2)}</b>`,
    `💸 Upstream Cost: <b>₹${cost.toFixed(2)}</b>`,
    `📈 Net Profit: <b>₹${profit.toFixed(2)}</b>`,
    `🔌 Upstream Balance: <b>${
      upstreamBal.ok ? `₹${Number(upstreamBal.data.balance).toFixed(2)}` : escapeHtml(upstreamBal.message)
    }</b>`,
  ];

  await sendOrEdit(chatId, messageId, lines.join("\n"), {
    inline_keyboard: [
      [
        { text: "🔄 Refresh", callback_data: "adm:stats" },
        { text: "🔙 Admin Panel", callback_data: "adm:home" },
      ],
    ],
  });
}

async function showAdminPendingDeposits(chatId: number | string, messageId?: number) {
  const deposits = await prisma.depositRequest.findMany({
    where: { status: "PENDING" },
    include: {
      user: { select: { name: true, email: true, telegramId: true, telegramUsername: true } },
    },
    orderBy: { createdAt: "asc" },
    take: 5,
  });

  if (deposits.length === 0) {
    await sendOrEdit(
      chatId,
      messageId,
      `📥 <b>Pending Deposits</b>\n\n✅ No pending deposit requests!`,
      {
        inline_keyboard: [[{ text: "🔙 Admin Panel", callback_data: "adm:home" }]],
      }
    );
    return;
  }

  for (const dep of deposits) {
    const userLabel = dep.user.telegramUsername
      ? `${escapeHtml(dep.user.name)} (${escapeHtml(dep.user.telegramUsername)})`
      : `${escapeHtml(dep.user.name)} (${escapeHtml(dep.user.email)})`;

    const depAmount = decimalToNumber(dep.amount);
    const text = [
      `📥 <b>Pending Deposit</b>`,
      `👤 ${userLabel}`,
      `💳 ${escapeHtml(dep.method)} • <b>₹${depAmount.toFixed(2)}</b>`,
      `🧾 Ref: <code>${escapeHtml(dep.referenceCode)}</code>`,
      `🆔 <code>${escapeHtml(dep.id)}</code>`,
    ].join("\n");

    await sendTelegramMessage(chatId, text, {
      replyMarkup: {
        inline_keyboard: [
          [
            { text: `✅ Approve ₹${depAmount.toFixed(2)}`, callback_data: `adm:dep_ok:${dep.id}` },
            { text: "❌ Reject", callback_data: `adm:dep_no:${dep.id}` },
          ],
        ],
      },
    });
  }
}

async function processAdminDepositDecision(params: {
  depositId: string;
  action: "APPROVE" | "REJECT";
  adminUserId: string;
  adminName: string;
}) {
  const res = await processDepositDecision({
    depositId: params.depositId,
    action: params.action,
    adminUserId: params.adminUserId,
    adminLabel: `Telegram:${params.adminName}`,
  });

  if (res.ok) {
    await logSecurityEvent({
      action: params.action === "APPROVE" ? "DEPOSIT_APPROVED" : "DEPOSIT_REJECTED",
      status: "SUCCESS",
      actorUserId: params.adminUserId,
      targetUserId: res.dep.userId,
      metadata: { depositId: res.dep.id, method: res.dep.method, amount: res.dep.amount, via: "telegram" },
    });

    await notifyUserDepositResult({
      telegramId: res.target?.telegramId,
      approved: params.action === "APPROVE",
      amount: res.dep.amount,
      method: res.dep.method,
      referenceCode: res.dep.referenceCode,
      newBalance: res.newBalance,
    });

    if (res.commissionResult) {
      await notifyReferrerCommission({
        telegramId: res.commissionResult.referrerTelegramId,
        refereeName: res.commissionResult.refereeName,
        depositAmount: res.dep.amount,
        commissionAmount: res.commissionResult.commissionAmount,
        ratePercent: res.commissionResult.ratePercent,
        newBalance: res.commissionResult.newReferrerBalance,
      }).catch(() => {});
    }
  }

  return res;
}

async function handleStatefulInput(
  msg: TelegramMessage,
  user: Awaited<ReturnType<typeof ensureTelegramUser>>,
  state: BotState,
  text: string,
  isAdmin: boolean
) {
  const chatId = msg.chat.id;
  const trimmed = text.trim();

  if (state.step === "search_service") {
    await setUserState(user.id, null);
    const { services } = await fetchUpstreamServices();
    const q = trimmed.toLowerCase();
    const matches = services
      .filter(
        (s) => s.name.toLowerCase().includes(q) || s.code.toLowerCase().includes(q)
      )
      .slice(0, 10);

    if (matches.length === 0) {
      await sendTelegramMessage(
        chatId,
        `🔍 No services matched "<b>${escapeHtml(trimmed)}</b>". Try another keyword or browse all services.`,
        {
          replyMarkup: {
            inline_keyboard: [
              [
                { text: "🔍 Search Again", callback_data: "buy:search" },
                { text: "📋 All Services", callback_data: "buy:page:0" },
              ],
            ],
          },
        }
      );
      return;
    }

    const buttons: InlineKeyboardButton[][] = matches.map((svc) => [
      {
        text: `${svc.name.slice(0, 26)} — ₹${svc.price.toFixed(2)}`,
        callback_data: `buy:svc:${svc.code}:0`,
      },
    ]);
    buttons.push([{ text: "🔙 Back", callback_data: "buy:home" }]);

    await sendTelegramMessage(
      chatId,
      `🔍 Search results for "<b>${escapeHtml(trimmed)}</b>":`,
      { replyMarkup: { inline_keyboard: buttons } }
    );
    return;
  }

  if (state.step === "dep_amount") {
    const parsedAmt = isValidMoneyInput(trimmed.replace(/[₹,\s]/g, ""), {
      minPaise: 2000,
      maxPaise: 5000000,
    });
    if (!parsedAmt.ok) {
      await sendTelegramMessage(
        chatId,
        `⚠️ Please enter a valid amount between <b>₹20</b> and <b>₹50,000</b> (or send /cancel):`
      );
      return;
    }
    const amount = parsedAmt.amount;

    const cfg = await getSystemConfig();
    await setUserState(user.id, {
      step: "dep_utr",
      method: state.method,
      amount,
    });

    const replyMarkup: InlineKeyboardMarkup = {
      inline_keyboard: [[{ text: "❌ Cancel", callback_data: "state:cancel" }]],
    };

    if (state.method === "UPI") {
      const caption = [
        `📲 <b>UPI Payment Instructions</b>`,
        ``,
        `💰 Amount to Pay: <b>₹${amount.toFixed(2)}</b>`,
        `🏦 UPI ID: <code>${escapeHtml(cfg.upiId)}</code>`,
        `📝 Note: ${escapeHtml(cfg.upiNote)}`,
        ``,
        `Scan the QR above (pre-filled with ₹${amount.toFixed(2)}), then reply here with your <b>12-digit UTR / Transaction Reference ID</b>:`,
      ].join("\n");

      let sentPhoto = false;
      if (cfg.upiId) {
        try {
          const upiUri = buildUpiPaymentUri({
            upiId: cfg.upiId,
            payeeName: cfg.siteName || "RISX-SMS",
            amount,
            note: cfg.upiNote || `Wallet deposit INR ${amount.toFixed(2)}`,
          });
          const qrPng = await generateQrPngBuffer(upiUri);
          const photoRes = await sendTelegramPhoto(
            chatId,
            qrPng,
            `upi-qr-${amount.toFixed(0)}.png`,
            caption,
            { replyMarkup }
          );
          sentPhoto = photoRes.ok;
        } catch (err) {
          console.error("Telegram UPI QR send failed:", err);
        }
      }

      if (!sentPhoto) {
        await sendTelegramMessage(chatId, caption, { replyMarkup });
      }
    } else {
      const fee = round2(amount * (cfg.cryptoFeePercent / 100));
      const total = round2(amount + fee);
      const caption = [
        `💎 <b>USDT (TRC20) Payment Instructions</b>`,
        ``,
        `💰 Credit Amount: <b>₹${amount.toFixed(2)}</b>`,
        `📊 Network/Fee (${cfg.cryptoFeePercent}%): ₹${fee.toFixed(2)}`,
        `💵 Total Equivalent: <b>₹${total.toFixed(2)}</b>`,
        `🏦 Address (TRC20): <code>${escapeHtml(cfg.cryptoAddress)}</code>`,
        ``,
        `After transferring, reply here with your <b>Transaction Hash (TxID)</b>:`,
      ].join("\n");

      let sentPhoto = false;
      if (cfg.cryptoAddress) {
        try {
          const qrPng = await generateQrPngBuffer(cfg.cryptoAddress);
          const photoRes = await sendTelegramPhoto(
            chatId,
            qrPng,
            `trc20-qr.png`,
            caption,
            { replyMarkup }
          );
          sentPhoto = photoRes.ok;
        } catch (err) {
          console.error("Telegram Crypto QR send failed:", err);
        }
      }

      if (!sentPhoto) {
        await sendTelegramMessage(chatId, caption, { replyMarkup });
      }
    }
    return;
  }

  if (state.step === "dep_utr") {
    const refCheck = validatePaymentReference(trimmed, state.method);
    if (!refCheck.ok) {
      await sendTelegramMessage(
        chatId,
        `⚠️ ${escapeHtml(refCheck.error)} (or send /cancel):`
      );
      return;
    }

    const cfg = await getSystemConfig();
    const amountPaise = toPaise(state.amount);
    const feePaise = computeDepositFeePaise(amountPaise, state.method, cfg.cryptoFeePercent);

    const created = await createDepositRequestSafe({
      userId: user.id,
      method: state.method,
      amountPaise,
      feePaise,
      displayRef: refCheck.displayRef,
      normalizedRef: refCheck.normalized,
      eligibleForAutoVerify: refCheck.eligibleForAutoVerify,
    });

    if (!created.ok) {
      await sendTelegramMessage(
        chatId,
        `⚠️ ${escapeHtml(created.error)} Please enter a different reference ID or /cancel:`
      );
      return;
    }
    const deposit = created.deposit;

    await setUserState(user.id, null);

    let autoApproved = false;
    if (
      deposit.method === "UPI" &&
      refCheck.eligibleForAutoVerify &&
      getFamPayEmailConfig().enabled
    ) {
      await syncAndAutoApproveFamPayDeposits({ maxFetch: 15 }).catch(() => ({
        fetched: 0,
        approved: 0,
      }));
      const refreshed = await prisma.depositRequest.findUnique({
        where: { id: deposit.id },
        select: { status: true },
      });
      autoApproved = refreshed?.status === "APPROVED";
    }

    if (autoApproved) {
      const freshUser = await prisma.user.findUnique({
        where: { id: user.id },
        select: { balance: true },
      });
      await sendTelegramMessage(
        chatId,
        [
          `⚡ <b>Deposit Verified & Approved Automatically!</b>`,
          ``,
          `💳 Method: <b>${escapeHtml(deposit.method)}</b>`,
          `💰 Credited: <b>₹${deposit.amount.toFixed(2)}</b>`,
          `🧾 Reference: <code>${escapeHtml(deposit.referenceCode)}</code>`,
          ...(freshUser
            ? [`👛 New Balance: <b>₹${decimalToNumber(freshUser.balance).toFixed(2)}</b>`]
            : []),
        ].join("\n"),
        { replyMarkup: getMainReplyKeyboard(isAdmin) }
      );
      return;
    }

    await notifyAdminsNewDeposit({
      depositId: deposit.id,
      method: deposit.method,
      amount: deposit.amount,
      feeAmount: deposit.feeAmount,
      referenceCode: deposit.referenceCode,
      userName: user.name,
      userEmail: user.email,
      userTelegramId: user.telegramId,
      userTelegramUsername: user.telegramUsername,
    }).catch(() => {});

    await sendTelegramMessage(
      chatId,
      [
        `✅ <b>Deposit Request Submitted!</b>`,
        ``,
        `💳 Method: <b>${escapeHtml(deposit.method)}</b>`,
        `💰 Amount: <b>₹${deposit.amount.toFixed(2)}</b>`,
        `🧾 Reference: <code>${escapeHtml(deposit.referenceCode)}</code>`,
        `⏳ Status: <b>Pending Admin Verification</b>`,
        ``,
        `You will receive an instant message here once approved!`,
      ].join("\n"),
      { replyMarkup: getMainReplyKeyboard(isAdmin) }
    );
    return;
  }

  if (state.step === "gift_code") {
    await setUserState(user.id, null);

    const result = await redeemGiftCodeForUser(user.id, trimmed);

    if (!result.ok) {
      await sendTelegramMessage(chatId, `❌ ${escapeHtml(result.error)}`, {
        replyMarkup: {
          inline_keyboard: [
            [
              { text: "🎁 Try Again", callback_data: "wal:gift" },
              { text: "🏠 Menu", callback_data: "menu:home" },
            ],
          ],
        },
      });
      return;
    }

    await sendTelegramMessage(
      chatId,
      `🎉 <b>Gift Code Redeemed!</b>\n\n💰 Credited: <b>+₹${result.amount.toFixed(2)}</b>\n👛 New Balance: <b>₹${result.balance.toFixed(2)}</b>`,
      { replyMarkup: getMainReplyKeyboard(isAdmin) }
    );
    return;
  }

  // Admin-only stateful flows
  if (!isAdmin) {
    await setUserState(user.id, null);
    return;
  }

  if (state.step === "adm_credit_user") {
    const query = trimmed.replace(/^@/, "");
    const target = await prisma.user.findFirst({
      where: {
        OR: [
          { telegramId: query },
          { id: query },
          { email: query.toLowerCase() },
          { telegramUsername: `@${query}` },
        ],
      },
      select: { id: true, name: true, email: true, telegramId: true, balance: true },
    });

    if (!target) {
      await sendTelegramMessage(
        chatId,
        `❌ User not found for "<code>${escapeHtml(trimmed)}</code>". Send a valid Telegram ID, Email, or User ID (or /cancel):`
      );
      return;
    }

    await setUserState(user.id, {
      step: "adm_credit_amt",
      targetUserId: target.id,
    });

    await sendTelegramMessage(
      chatId,
      [
        `👤 Found: <b>${escapeHtml(target.name)}</b>`,
        `🆔 <code>${escapeHtml(target.telegramId || target.email)}</code>`,
        `👛 Current Balance: <b>₹${decimalToNumber(target.balance).toFixed(2)}</b>`,
        ``,
        `Enter amount to credit (e.g. <code>100</code>) or deduct (e.g. <code>-50</code>):`,
      ].join("\n"),
      {
        replyMarkup: {
          inline_keyboard: [[{ text: "❌ Cancel", callback_data: "state:cancel" }]],
        },
      }
    );
    return;
  }

  if (state.step === "adm_credit_amt") {
    const parsedDelta = isValidMoneyInput(trimmed, { minPaise: -10_000_000, maxPaise: 10_000_000 });
    if (!parsedDelta.ok || parsedDelta.paise === 0) {
      await sendTelegramMessage(
        chatId,
        `⚠️ Enter a non-zero numeric amount (e.g. <code>100</code> or <code>-25</code>), or /cancel:`
      );
      return;
    }
    const deltaPaise = parsedDelta.paise;
    const delta = parsedDelta.amount;

    await setUserState(user.id, null);

    const res = await prisma.$transaction(async (tx) => {
      const locked = await tx.$queryRaw<
        Array<{ id: string; name: string; balance: Prisma.Decimal; telegramId: string | null }>
      >`SELECT id, name, balance, "telegramId" FROM "User" WHERE id = ${state.targetUserId} FOR UPDATE`;
      const target = locked[0];
      if (!target) return { ok: false as const, error: "Target user no longer exists." };

      const beforePaise = toPaise(target.balance);
      const afterPaise = addPaise(beforePaise, deltaPaise);
      if (afterPaise < 0) {
        return {
          ok: false as const,
          error: `Insufficient balance (current ₹${decimalToNumber(target.balance).toFixed(2)}) for deduction.`,
        };
      }

      await tx.user.update({
        where: { id: target.id },
        data: { balance: toDecimal(afterPaise) },
      });
      await tx.transaction.create({
        data: {
          userId: target.id,
          type: "ADMIN_CREDIT",
          amount: toDecimal(Math.abs(deltaPaise)),
          balanceBefore: toDecimal(beforePaise),
          balanceAfter: toDecimal(afterPaise),
          description: `${delta >= 0 ? "+" : "-"}₹${Math.abs(delta).toFixed(2)} • Telegram Admin adjustment`,
        },
      });
      return { ok: true as const, target, after: decimalToNumber(toDecimal(afterPaise)) };
    });

    if (!res.ok) {
      await sendTelegramMessage(chatId, `❌ ${escapeHtml(res.error)}`);
      return;
    }

    await logSecurityEvent({
      action: "ADMIN_BALANCE_ADJUSTMENT",
      status: "SUCCESS",
      actorUserId: user.id,
      targetUserId: res.target.id,
      metadata: { delta, newBalance: res.after, via: "telegram" },
    });

    if (res.target.telegramId) {
      await sendTelegramMessage(
        res.target.telegramId,
        `💳 <b>Wallet Updated by Admin</b>\n\nAdjustment: <b>${delta >= 0 ? "+" : "-"}₹${Math.abs(delta).toFixed(2)}</b>\n👛 New Balance: <b>₹${res.after.toFixed(2)}</b>`
      ).catch(() => {});
    }

    await sendTelegramMessage(
      chatId,
      `✅ Updated <b>${escapeHtml(res.target.name)}</b>: <b>${delta >= 0 ? "+" : "-"}₹${Math.abs(delta).toFixed(2)}</b>\n👛 New Balance: <b>₹${res.after.toFixed(2)}</b>`,
      { replyMarkup: { inline_keyboard: [[{ text: "🛡 Admin Panel", callback_data: "adm:home" }]] } }
    );
    return;
  }

  if (state.step === "adm_gift_input") {
    const parts = trimmed.split(/\s+/);
    const code = (parts[0] || "").toUpperCase();
    const parsedGiftAmt = isValidMoneyInput(parts[1], { minPaise: 100, maxPaise: 1000000 });
    const maxUses = parts[2] ? parseInt(parts[2], 10) : 100;

    if (!/^[A-Z0-9_-]{3,40}$/.test(code) || !parsedGiftAmt.ok || !Number.isInteger(maxUses) || maxUses <= 0 || maxUses > 100000) {
      await sendTelegramMessage(
        chatId,
        `⚠️ Format: <code>CODE AMOUNT [MAX_USES]</code>\nExample: <code>DIWALI50 50 100</code>\nOr send /cancel:`
      );
      return;
    }

    await setUserState(user.id, null);

    try {
      const gift = await prisma.giftCode.create({
        data: { code, amount: toDecimal(parsedGiftAmt.paise), maxUses, active: true },
      });
      await sendTelegramMessage(
        chatId,
        `🎁 <b>Gift Code Created!</b>\n\nCode: <code>${escapeHtml(gift.code)}</code>\nValue: <b>₹${decimalToNumber(gift.amount).toFixed(2)}</b>\nMax Uses: <b>${gift.maxUses}</b>`,
        { replyMarkup: { inline_keyboard: [[{ text: "🛡 Admin Panel", callback_data: "adm:home" }]] } }
      );
    } catch {
      await sendTelegramMessage(chatId, `❌ Gift code <code>${escapeHtml(code)}</code> already exists.`);
    }
    return;
  }

  if (state.step === "adm_broadcast") {
    await setUserState(user.id, null);
    const tgUsers = await prisma.user.findMany({
      where: { telegramId: { not: null } },
      select: { telegramId: true },
    });

    let sent = 0;
    let failed = 0;
    const msgText = `📢 <b>Announcement</b>\n\n${escapeHtml(trimmed)}`;

    for (const u of tgUsers) {
      if (!u.telegramId) continue;
      const r = await sendTelegramMessage(u.telegramId, msgText);
      if (r.ok) sent++;
      else failed++;
    }

    await sendTelegramMessage(
      chatId,
      `📢 <b>Broadcast Complete</b>\n\n✅ Sent: <b>${sent}</b>\n⚠️ Failed: <b>${failed}</b>`,
      { replyMarkup: { inline_keyboard: [[{ text: "🛡 Admin Panel", callback_data: "adm:home" }]] } }
    );
  }
}

async function handleMessage(msg: TelegramMessage) {
  if (!msg.from || msg.from.is_bot || msg.chat.type !== "private") return;
  const text = (msg.text || "").trim();
  if (!text) return;

  const cfg = await getSystemConfig();
  const isStart = text.startsWith("/start");
  const startArg = isStart ? text.split(/\s+/)[1] : undefined;

  const user = await ensureTelegramUser(msg.from, startArg);
  const isAdmin = isTelegramAdmin(
    user.role,
    String(msg.from.id),
    cfg.effectiveTelegramAdminIds
  );

  if (text === "/myid") {
    await sendTelegramMessage(
      msg.chat.id,
      `🆔 Your Telegram ID: <code>${msg.from.id}</code>\n👤 Username: ${
        msg.from.username ? `@${escapeHtml(msg.from.username)}` : "None"
      }`
    );
    return;
  }

  if (text === "/cancel") {
    await setUserState(user.id, null);
    await showHomeMenu(msg.chat.id, user, isAdmin, undefined, true);
    return;
  }

  // Command / menu shortcuts clear any pending input state
  if (
    text.startsWith("/") ||
    [
      "🛒 Buy Number",
      "📦 Active Orders",
      "💰 Wallet & Deposit",
      "🎁 Gift Code",
      "🤝 Refer & Earn",
      "🆘 Support",
      "🛡 Admin Panel",
    ].includes(text)
  ) {
    if (user.telegramState) {
      await setUserState(user.id, null);
    }
  } else {
    const activeState = parseState(user.telegramState);
    if (activeState) {
      await handleStatefulInput(msg, user, activeState, text, isAdmin);
      return;
    }
  }

  if (text.startsWith("/link")) {
    const key = text.slice(5).trim();
    if (!key) {
      await sendTelegramMessage(
        msg.chat.id,
        `ℹ️ Send <code>/link YOUR_API_KEY</code> (from Dashboard → Settings) to link your web account.`
      );
      return;
    }

    const target = await prisma.user.findUnique({ where: { apiKey: key } });
    if (!target) {
      await sendTelegramMessage(msg.chat.id, `❌ Invalid API key. Copy it from Dashboard → Settings.`);
      return;
    }
    if (target.id === user.id) {
      await sendTelegramMessage(msg.chat.id, `✅ This Telegram account is already linked to <b>${escapeHtml(target.email)}</b>.`);
      return;
    }
    if (target.telegramId && target.telegramId !== String(msg.from.id)) {
      await sendTelegramMessage(msg.chat.id, `❌ That web account is already linked to another Telegram user.`);
      return;
    }

    const tgIdStr = String(msg.from.id);
    const tgUsername = msg.from.username ? `@${msg.from.username}` : null;
    if (target.role === "ADMIN" && !cfg.effectiveTelegramAdminIds.includes(tgIdStr)) {
      await sendTelegramMessage(
        msg.chat.id,
        `⛔ Administrator accounts can only be linked to an authorized Telegram Admin ID.`
      );
      return;
    }

    if (user.email.endsWith("@telegram.local") && toPaise(user.balance) === 0) {
      const orderCount = await prisma.order.count({ where: { userId: user.id } });
      if (orderCount === 0) {
        await prisma.user.delete({ where: { id: user.id } });
        const linked = await prisma.user.update({
          where: { id: target.id },
          data: { telegramId: tgIdStr, telegramUsername: tgUsername },
        });
        await sendTelegramMessage(
          msg.chat.id,
          `✅ Linked to <b>${escapeHtml(linked.email)}</b>! Balance: <b>₹${decimalToNumber(linked.balance).toFixed(2)}</b>`
        );
        await showHomeMenu(msg.chat.id, linked, isAdmin, undefined, true);
        return;
      }
    }

    await sendTelegramMessage(
      msg.chat.id,
      `⚠️ Your current Telegram profile already has balance or order history and cannot be auto-merged. Contact support if you need manual merging.`
    );
    return;
  }

  if (isStart) {
    await showHomeMenu(msg.chat.id, user, isAdmin, undefined, true);
    await showHomeMenu(msg.chat.id, user, isAdmin);
    return;
  }

  if (text === "/buy" || text === "🛒 Buy Number") {
    await showBuyHome(msg.chat.id);
    return;
  }

  if (text === "/orders" || text === "📦 Active Orders") {
    await showOrdersList(msg.chat.id, user.id, 0);
    return;
  }

  if (text === "/balance" || text === "/deposit" || text === "💰 Wallet & Deposit") {
    await showWalletMenu(msg.chat.id, user);
    return;
  }

  if (text === "/redeem" || text === "🎁 Gift Code") {
    await setUserState(user.id, { step: "gift_code" });
    await sendTelegramMessage(
      msg.chat.id,
      `🎁 <b>Redeem Gift Code</b>\n\nSend your gift code below (e.g. <code>WELCOME50</code>):`,
      {
        replyMarkup: {
          inline_keyboard: [[{ text: "❌ Cancel", callback_data: "state:cancel" }]],
        },
      }
    );
    return;
  }

  if (text === "/refer" || text === "🤝 Refer & Earn") {
    await showReferScreen(msg.chat.id, user);
    return;
  }

  if (text === "/support" || text === "🆘 Support") {
    await showSupportScreen(msg.chat.id);
    return;
  }

  if (text === "/admin" || text === "🛡 Admin Panel") {
    if (!isAdmin) {
      await sendTelegramMessage(msg.chat.id, `⛔ Admin access only.`);
      return;
    }
    await showAdminHome(msg.chat.id);
    return;
  }

  await showHomeMenu(msg.chat.id, user, isAdmin);
}

async function handleCallbackQuery(cb: TelegramCallbackQuery) {
  if (!cb.from || cb.from.is_bot) return;
  if (cb.message && cb.message.chat.type !== "private") return;
  const data = cb.data || "";
  const chatId = cb.message?.chat.id ?? cb.from.id;
  const messageId = cb.message?.message_id;

  const cfg = await getSystemConfig();
  const user = await ensureTelegramUser(cb.from);
  const isAdmin = isTelegramAdmin(
    user.role,
    String(cb.from.id),
    cfg.effectiveTelegramAdminIds
  );

  if (data === "state:cancel") {
    await setUserState(user.id, null);
    await answerCallbackQuery(cb.id, "Cancelled");
    await showHomeMenu(chatId, user, isAdmin, messageId);
    return;
  }

  if (data === "menu:home") {
    await answerCallbackQuery(cb.id);
    await showHomeMenu(chatId, user, isAdmin, messageId);
    return;
  }

  // BUY FLOW
  if (data === "buy:home") {
    await answerCallbackQuery(cb.id);
    await showBuyHome(chatId, messageId);
    return;
  }

  if (data.startsWith("buy:page:")) {
    const page = parseInt(data.slice("buy:page:".length), 10) || 0;
    await answerCallbackQuery(cb.id);
    await showServicesPage(chatId, page, messageId);
    return;
  }

  if (data === "buy:search") {
    await setUserState(user.id, { step: "search_service" });
    await answerCallbackQuery(cb.id);
    await sendTelegramMessage(
      chatId,
      `🔍 <b>Search Service</b>\n\nType the app or service name (e.g. <code>telegram</code>, <code>whatsapp</code>, <code>amazon</code>):`,
      {
        replyMarkup: {
          inline_keyboard: [[{ text: "❌ Cancel", callback_data: "state:cancel" }]],
        },
      }
    );
    return;
  }

  if (data.startsWith("buy:svc:")) {
    const parts = data.split(":");
    const serviceCode = parts[2] || "tg";
    const page = parseInt(parts[3] || "0", 10) || 0;
    await answerCallbackQuery(cb.id);
    await showCountriesForService(chatId, serviceCode, page, messageId);
    return;
  }

  if (data.startsWith("buy:go:")) {
    const parts = data.split(":");
    const serviceCode = parts[2] || "tg";
    const countryCode = parts[3] || "any";
    await answerCallbackQuery(cb.id);
    await showBuyConfirm(chatId, user, serviceCode, countryCode, messageId);
    return;
  }

  if (data.startsWith("buy:exec:")) {
    const parts = data.split(":");
    const serviceCode = parts[2] || "tg";
    const countryCode = parts[3] || "any";

    await answerCallbackQuery(cb.id, "Purchasing number...");
    const result = await buyNumberForUser({
      userId: user.id,
      service: serviceCode,
      country: countryCode === "any" ? undefined : countryCode,
    });

    if (!result.ok) {
      await sendOrEdit(
        chatId,
        messageId,
        `❌ <b>Purchase Failed</b>\n\n${escapeHtml(result.message)}`,
        {
          inline_keyboard: [
            [
              { text: "🔄 Try Another Country", callback_data: `buy:svc:${serviceCode}:0` },
              { text: "💰 Deposit", callback_data: "wal:home" },
            ],
            [{ text: "🏠 Menu", callback_data: "menu:home" }],
          ],
        }
      );
      return;
    }

    const card = buildOrderCard(result.order);
    await sendOrEdit(chatId, messageId, card.text, card.replyMarkup);
    return;
  }

  // ORDER ACTIONS
  if (data.startsWith("ord:list:")) {
    const page = parseInt(data.slice("ord:list:".length), 10) || 0;
    await answerCallbackQuery(cb.id);
    await showOrdersList(chatId, user.id, page, messageId);
    return;
  }

  if (
    data.startsWith("ord:view:") ||
    data.startsWith("ord:chk:") ||
    data.startsWith("ord:nxt:") ||
    data.startsWith("ord:rgt:") ||
    data.startsWith("ord:can:") ||
    data.startsWith("ord:fin:")
  ) {
    const parts = data.split(":");
    const action = parts[1];
    const orderId = parseInt(parts[2] || "0", 10);

    const existing = await prisma.order.findFirst({
      where: { id: orderId, userId: user.id },
    });
    if (!existing) {
      await answerCallbackQuery(cb.id, "Order not found", true);
      return;
    }

    if (action === "view" || action === "chk") {
      const synced = await syncOrderWithUpstream(orderId);
      const order = synced ?? existing;
      if (action === "chk") {
        await answerCallbackQuery(
          cb.id,
          order.otpCode
            ? `OTP Received: ${order.otpCode}`
            : order.status === "cancelled" || order.status === "expired"
            ? `Order ${order.status} & refunded`
            : "Waiting for SMS... try again in a few seconds."
        );
      } else {
        await answerCallbackQuery(cb.id);
      }
      const card = buildOrderCard(order);
      await sendOrEdit(chatId, messageId, card.text, card.replyMarkup);
      return;
    }

    if (action === "can" || action === "nxt" || action === "fin") {
      const statusAction = action === "can" ? -1 : action === "nxt" ? 3 : 6;
      const res = await updateOrderStatusForUser({ order: existing, statusAction });
      if (!res.ok) {
        const waitHint = res.waitSeconds ? ` (wait ${res.waitSeconds}s)` : "";
        await answerCallbackQuery(cb.id, `${res.message}${waitHint}`, true);
        return;
      }
      await answerCallbackQuery(
        cb.id,
        action === "can"
          ? "Order cancelled & refunded!"
          : action === "nxt"
          ? "Requested next SMS"
          : "Order completed!"
      );
      const updated = await prisma.order.findUnique({ where: { id: orderId } });
      if (updated) {
        const card = buildOrderCard(updated);
        await sendOrEdit(chatId, messageId, card.text, card.replyMarkup);
      }
      return;
    }

    if (action === "rgt") {
      const res = await regetOrderForUser(orderId, user.id);
      if (!res.ok) {
        await answerCallbackQuery(cb.id, res.message, true);
        return;
      }
      await answerCallbackQuery(cb.id, `New Order #${res.order.id} created!`);
      const card = buildOrderCard(res.order);
      await sendOrEdit(chatId, messageId, card.text, card.replyMarkup);
      return;
    }
  }

  // WALLET / REFER / SUPPORT
  if (data === "wal:home") {
    await answerCallbackQuery(cb.id);
    await showWalletMenu(chatId, user, messageId);
    return;
  }

  if (data === "wal:dep:UPI" || data === "wal:dep:CRYPTO") {
    const method = data.endsWith("CRYPTO") ? "CRYPTO" : "UPI";
    await setUserState(user.id, { step: "dep_amount", method });
    await answerCallbackQuery(cb.id);
    await sendTelegramMessage(
      chatId,
      `💳 <b>${method} Deposit</b>\n\nEnter the amount in INR you want to deposit (min ₹20, max ₹50,000):`,
      {
        replyMarkup: {
          inline_keyboard: [[{ text: "❌ Cancel", callback_data: "state:cancel" }]],
        },
      }
    );
    return;
  }

  if (data === "wal:gift") {
    await setUserState(user.id, { step: "gift_code" });
    await answerCallbackQuery(cb.id);
    await sendTelegramMessage(
      chatId,
      `🎁 <b>Redeem Gift Code</b>\n\nSend your gift code below (e.g. <code>WELCOME50</code>):`,
      {
        replyMarkup: {
          inline_keyboard: [[{ text: "❌ Cancel", callback_data: "state:cancel" }]],
        },
      }
    );
    return;
  }

  if (data === "wal:tx") {
    await answerCallbackQuery(cb.id);
    await showTransactions(chatId, user.id, messageId);
    return;
  }

  if (data === "ref:home") {
    await answerCallbackQuery(cb.id);
    await showReferScreen(chatId, user, messageId);
    return;
  }

  if (data === "sup:home") {
    await answerCallbackQuery(cb.id);
    await showSupportScreen(chatId, messageId);
    return;
  }

  // ADMIN CALLBACKS
  if (data.startsWith("adm:")) {
    if (!isAdmin) {
      await answerCallbackQuery(cb.id, "⛔ Admin access only", true);
      return;
    }

    if (data === "adm:home") {
      await answerCallbackQuery(cb.id);
      await showAdminHome(chatId, messageId);
      return;
    }

    if (data === "adm:stats") {
      await answerCallbackQuery(cb.id);
      await showAdminStats(chatId, messageId);
      return;
    }

    if (data === "adm:deps") {
      await answerCallbackQuery(cb.id);
      await showAdminPendingDeposits(chatId, messageId);
      return;
    }

    if (data === "adm:credit") {
      await setUserState(user.id, { step: "adm_credit_user" });
      await answerCallbackQuery(cb.id);
      await sendTelegramMessage(
        chatId,
        `💳 <b>Credit / Deduct User</b>\n\nSend the user's <b>Telegram ID</b>, <b>@username</b>, or <b>Email</b>:`,
        {
          replyMarkup: {
            inline_keyboard: [[{ text: "❌ Cancel", callback_data: "state:cancel" }]],
          },
        }
      );
      return;
    }

    if (data === "adm:gift") {
      await setUserState(user.id, { step: "adm_gift_input" });
      await answerCallbackQuery(cb.id);
      await sendTelegramMessage(
        chatId,
        `🎁 <b>Create Gift Code</b>\n\nSend: <code>CODE AMOUNT [MAX_USES]</code>\nExample: <code>BONUS50 50 100</code>`,
        {
          replyMarkup: {
            inline_keyboard: [[{ text: "❌ Cancel", callback_data: "state:cancel" }]],
          },
        }
      );
      return;
    }

    if (data === "adm:bcast") {
      await setUserState(user.id, { step: "adm_broadcast" });
      await answerCallbackQuery(cb.id);
      await sendTelegramMessage(
        chatId,
        `📢 <b>Broadcast to All Telegram Users</b>\n\nSend the announcement message below:`,
        {
          replyMarkup: {
            inline_keyboard: [[{ text: "❌ Cancel", callback_data: "state:cancel" }]],
          },
        }
      );
      return;
    }

    if (data.startsWith("adm:dep_ok:") || data.startsWith("adm:dep_no:")) {
      const approve = data.startsWith("adm:dep_ok:");
      const depositId = data.slice(approve ? "adm:dep_ok:".length : "adm:dep_no:".length);

      const res = await processAdminDepositDecision({
        depositId,
        action: approve ? "APPROVE" : "REJECT",
        adminUserId: user.id,
        adminName: user.name,
      });

      if (!res.ok) {
        await answerCallbackQuery(cb.id, res.error, true);
        return;
      }

      await answerCallbackQuery(
        cb.id,
        approve ? "Deposit approved & credited!" : "Deposit rejected!"
      );

      await sendOrEdit(
        chatId,
        messageId,
        [
          approve ? `✅ <b>Deposit APPROVED</b>` : `❌ <b>Deposit REJECTED</b>`,
          ``,
          `👤 User: ${escapeHtml(res.target?.name || res.dep.userId)}`,
          `💳 Method: ${escapeHtml(res.dep.method)}`,
          `💰 Amount: <b>₹${res.dep.amount.toFixed(2)}</b>`,
          `🧾 Ref: <code>${escapeHtml(res.dep.referenceCode)}</code>`,
          `👮 Reviewed by: ${escapeHtml(user.name)}`,
        ].join("\n"),
        { inline_keyboard: [[{ text: "🛡 Admin Panel", callback_data: "adm:home" }]] }
      );
      return;
    }
  }

  await answerCallbackQuery(cb.id);
}

export async function handleTelegramUpdate(update: TelegramUpdate) {
  if (!Number.isInteger(update?.update_id) || update.update_id <= 0) {
    return;
  }

  try {
    await prisma.telegramProcessedUpdate.create({
      data: { updateId: BigInt(update.update_id) },
    });
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      // Duplicate or replayed Telegram update_id — ignore idempotently
      return;
    }
    throw err;
  }

  if (update.callback_query) {
    await handleCallbackQuery(update.callback_query);
    return;
  }
  if (update.message) {
    await handleMessage(update.message);
  }
}
