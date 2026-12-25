import tls from "tls";
import { Prisma } from "@prisma/client";
import { prisma } from "@/lib/prisma";
import { decimalToNumber, toDecimal, toPaise } from "@/lib/money";
import {
  normalizePaymentReference,
  processDepositDecision,
} from "@/lib/deposit";
import {
  notifyAdminsDepositAutoApproved,
  notifyAdminsDepositMismatch,
  notifyReferrerCommission,
  notifyUserDepositResult,
} from "@/lib/telegram";
import { logSecurityEvent } from "@/lib/audit";

const MONTH_NAMES = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
] as const;

export interface FamPayEmailConfig {
  enabled: boolean;
  host: string;
  port: number;
  user: string;
  pass: string;
  senderEmail: string;
  minEmailDate: Date;
}

export function getFamPayEmailConfig(): FamPayEmailConfig {
  const user = (process.env.FAMPAY_IMAP_USER || "").trim().toLowerCase();
  const pass = (process.env.FAMPAY_IMAP_PASS || "").replace(/\s+/g, "").trim();
  const host = (process.env.FAMPAY_IMAP_HOST || "imap.gmail.com").trim();
  const portRaw = Number(process.env.FAMPAY_IMAP_PORT || 993);
  const port = Number.isInteger(portRaw) && portRaw > 0 && portRaw <= 65535 ? portRaw : 993;
  const senderEmail = (process.env.FAMPAY_SENDER_EMAIL || "no-reply@famapp.in")
    .trim()
    .toLowerCase();
  const flag = (process.env.FAMPAY_AUTO_APPROVE_ENABLED || "").trim().toLowerCase();
  const enabled = Boolean(user && pass && (flag === "true" || flag === "1"));

  let minEmailDate = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const rawCutoff = (process.env.FAMPAY_MIN_EMAIL_TIMESTAMP || "").trim();
  if (rawCutoff) {
    const asNum = Number(rawCutoff);
    const parsed = Number.isFinite(asNum) && /^\d+$/.test(rawCutoff)
      ? new Date(asNum)
      : new Date(rawCutoff);
    if (!Number.isNaN(parsed.getTime())) {
      minEmailDate = parsed;
    }
  }

  return { enabled, host, port, user, pass, senderEmail, minEmailDate };
}

export function formatImapDate(date: Date): string {
  const day = String(date.getUTCDate()).padStart(2, "0");
  const mon = MONTH_NAMES[date.getUTCMonth()];
  const yr = date.getUTCFullYear();
  return `${day}-${mon}-${yr}`;
}

export function parseEmailAddress(rawHeader: string): string {
  const angle = rawHeader.match(/<([^<>\s]+@[^<>\s]+)>/);
  const candidate = (angle ? angle[1] : rawHeader).trim().toLowerCase();
  const emailMatch = candidate.match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/);
  return emailMatch ? emailMatch[0] : "";
}

export interface EmailHeaders {
  from: string;
  to: string;
  subject: string;
  date: string;
  messageId: string;
  contentType: string;
  contentTransferEncoding: string;
  authResults: string[];
  allHeaders: Map<string, string[]>;
}

export function parseEmailHeaders(headerText: string): EmailHeaders {
  const unfolded = headerText.replace(/\r?\n([ \t]+)/g, " ");
  const allHeaders = new Map<string, string[]>();

  for (const line of unfolded.split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const val = line.slice(idx + 1).trim();
    const arr = allHeaders.get(key) || [];
    arr.push(val);
    allHeaders.set(key, arr);
  }

  const getFirst = (k: string) => allHeaders.get(k)?.[0] || "";

  return {
    from: getFirst("from"),
    to: getFirst("to"),
    subject: getFirst("subject"),
    date: getFirst("date"),
    messageId: getFirst("message-id"),
    contentType: getFirst("content-type"),
    contentTransferEncoding: getFirst("content-transfer-encoding").toLowerCase(),
    authResults: [
      ...(allHeaders.get("authentication-results") || []),
      ...(allHeaders.get("arc-authentication-results") || []),
    ],
    allHeaders,
  };
}

export function splitRawEmail(raw: Buffer | string): {
  headerText: string;
  bodyBuffer: Buffer;
} {
  const buf = typeof raw === "string" ? Buffer.from(raw, "utf8") : raw;
  let sepIdx = buf.indexOf("\r\n\r\n");
  let sepLen = 4;
  const lfIdx = buf.indexOf("\n\n");
  if (lfIdx !== -1 && (sepIdx === -1 || lfIdx < sepIdx)) {
    sepIdx = lfIdx;
    sepLen = 2;
  }
  if (sepIdx === -1) {
    return { headerText: buf.toString("utf8"), bodyBuffer: Buffer.alloc(0) };
  }
  return {
    headerText: buf.subarray(0, sepIdx).toString("utf8"),
    bodyBuffer: buf.subarray(sepIdx + sepLen),
  };
}

function isAlignedDomain(candidateDomain: string, expectedDomain: string): boolean {
  const d = candidateDomain.toLowerCase().replace(/^@/, "");
  const e = expectedDomain.toLowerCase().replace(/^@/, "");
  if (!d || !e) return false;
  return d === e || d.endsWith(`.${e}`);
}

export function verifyFamPayHeaders(params: {
  headers: EmailHeaders;
  expectedSender: string;
}): { ok: true; senderEmail: string } | { ok: false; reason: string } {
  const actualSender = parseEmailAddress(params.headers.from);
  const expectedSender = params.expectedSender.trim().toLowerCase();
  if (!actualSender || actualSender !== expectedSender) {
    return { ok: false, reason: `Sender mismatch: ${actualSender || "empty"}` };
  }

  const expectedDomain = expectedSender.split("@")[1] || "";
  if (!expectedDomain) {
    return { ok: false, reason: "Invalid expected sender domain" };
  }

  for (const authLine of params.headers.authResults) {
    const normalized = authLine.toLowerCase().replace(/\s+/g, " ");
    const dkimBlocks = [...normalized.matchAll(/dkim=pass\b([^;]*)/g)];
    let dkimAligned = false;
    for (const block of dkimBlocks) {
      const domainMatch = block[1]?.match(/header\.d=([a-z0-9.-]+)/);
      if (domainMatch && isAlignedDomain(domainMatch[1], expectedDomain)) {
        dkimAligned = true;
        break;
      }
    }

    const spfPass = /\bspf=pass\b/.test(normalized);
    const dmarcPass = /\bdmarc=pass\b/.test(normalized);

    if (dkimAligned && (dmarcPass || spfPass)) {
      return { ok: true, senderEmail: actualSender };
    }
  }

  return { ok: false, reason: "Missing aligned DKIM/SPF/DMARC pass header" };
}

export function decodeQuotedPrintable(input: string): Buffer {
  const cleaned = input.replace(/=\r?\n/g, "");
  const bytes: number[] = [];
  for (let i = 0; i < cleaned.length; i++) {
    if (cleaned[i] === "=" && i + 2 < cleaned.length) {
      const hex = cleaned.slice(i + 1, i + 3);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        bytes.push(parseInt(hex, 16));
        i += 2;
        continue;
      }
    }
    const code = cleaned.charCodeAt(i);
    if (code < 128) {
      bytes.push(code);
    } else {
      const utf = Buffer.from(cleaned[i], "utf8");
      for (const b of utf) bytes.push(b);
    }
  }
  return Buffer.from(bytes);
}

function decodeTransferBody(body: Buffer, encoding: string, charset = "utf-8"): string {
  let decodedBuf = body;
  const enc = encoding.trim().toLowerCase();
  if (enc === "base64") {
    const b64 = body.toString("ascii").replace(/\s+/g, "");
    decodedBuf = Buffer.from(b64, "base64");
  } else if (enc === "quoted-printable") {
    decodedBuf = decodeQuotedPrintable(body.toString("latin1"));
  }
  if (charset.toLowerCase().includes("iso-8859") || charset.toLowerCase().includes("latin1")) {
    return decodedBuf.toString("latin1");
  }
  return decodedBuf.toString("utf8");
}

function stripHtmlToText(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<\/(p|div|tr|li|h[1-6]|br)\s*>/gi, "\n")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&#8377;|&#x20b9;/gi, "₹")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\r/g, "")
    .replace(/[ \t]+/g, " ")
    .replace(/\n{2,}/g, "\n")
    .trim();
}

export function extractTextFromRawEmail(raw: Buffer | string): {
  headers: EmailHeaders;
  plainText: string;
} {
  const { headerText, bodyBuffer } = splitRawEmail(raw);
  const headers = parseEmailHeaders(headerText);
  const texts: string[] = [];

  function walkMime(partHeaders: EmailHeaders, partBody: Buffer, depth: number) {
    if (depth > 8) return;
    const ct = partHeaders.contentType || "text/plain";
    const boundaryMatch = ct.match(/boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i);

    if (/multipart\//i.test(ct) && boundaryMatch) {
      const boundary = boundaryMatch[1] || boundaryMatch[2];
      const bodyStr = partBody.toString("latin1");
      const segments = bodyStr.split(`--${boundary}`);
      for (let i = 1; i < segments.length; i++) {
        const seg = segments[i];
        if (seg.startsWith("--")) break;
        const trimmed = seg.replace(/^\r?\n/, "");
        const split = splitRawEmail(Buffer.from(trimmed, "latin1"));
        const subHeaders = parseEmailHeaders(split.headerText);
        walkMime(subHeaders, split.bodyBuffer, depth + 1);
      }
      return;
    }

    const charsetMatch = ct.match(/charset\s*=\s*(?:"([^"]+)"|([^;\s]+))/i);
    const charset = charsetMatch ? charsetMatch[1] || charsetMatch[2] : "utf-8";
    const decoded = decodeTransferBody(
      partBody,
      partHeaders.contentTransferEncoding,
      charset
    );

    if (/text\/html/i.test(ct)) {
      texts.push(stripHtmlToText(decoded));
    } else if (/text\/plain/i.test(ct) || !ct.includes("/")) {
      texts.push(decoded.replace(/\r/g, "").replace(/[ \t]+/g, " ").trim());
    }
  }

  walkMime(headers, bodyBuffer, 0);
  const combined = texts.filter(Boolean).join("\n").trim();
  return { headers, plainText: combined };
}

export interface ParsedFamPayReceipt {
  amountPaise: number;
  utr: string | null;
  transactionId: string | null;
}

export function parseFamPayReceiptText(text: string): ParsedFamPayReceipt | null {
  const normalized = text.replace(/\u00a0/g, " ").replace(/\s+/g, " ").trim();
  if (!/you have successfully received/i.test(normalized)) {
    return null;
  }
  if (
    /\b(?:you have successfully sent|you paid|payment failed|transaction failed|declined|refund initiated)\b/i.test(
      normalized
    )
  ) {
    return null;
  }

  const amountMatch = normalized.match(
    /you\s+have\s+successfully\s+received\s*(?:₹|INR|Rs\.?)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)/i
  );
  if (!amountMatch) {
    return null;
  }

  const numericAmount = amountMatch[1].replace(/,/g, "");
  const amountPaise = toPaise(numericAmount);
  if (!Number.isFinite(amountPaise) || amountPaise <= 0) {
    return null;
  }

  const txMatch = normalized.match(
    /Transaction\s*ID\s*[:\-]\s*([A-Z0-9]{8,40})/i
  );
  const utrMatch = normalized.match(
    /\bUTR\s*(?:Number|No\.?|Ref\.?|ID)?\s*[:\-]\s*([A-Z0-9]{8,40})/i
  );

  const transactionId = txMatch ? normalizePaymentReference(txMatch[1]) : null;
  const utr = utrMatch ? normalizePaymentReference(utrMatch[1]) : null;

  if (!utr && !transactionId) {
    return null;
  }

  return {
    amountPaise,
    utr,
    transactionId,
  };
}

interface ImapFetchItem {
  uid: number;
  raw: Buffer;
}

class ImapTlsClient {
  private socket: tls.TLSSocket | null = null;
  private buffer = Buffer.alloc(0);
  private tagCounter = 0;
  private waiters: Array<{ resolve: () => void; reject: (err: Error) => void }> = [];
  private closedError: Error | null = null;

  async connect(host: string, port: number, timeoutMs = 8000): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.destroy();
        reject(new Error("IMAP connection timed out"));
      }, timeoutMs);

      const sock = tls.connect(
        { host, port, servername: host, rejectUnauthorized: true },
        () => {
          clearTimeout(timer);
          resolve();
        }
      );

      this.socket = sock;
      sock.setTimeout(timeoutMs, () => {
        this.failWaiters(new Error("IMAP socket timeout"));
        this.destroy();
      });

      sock.on("data", (chunk: Buffer) => {
        this.buffer = Buffer.concat([this.buffer, chunk]);
        const current = this.waiters.splice(0, this.waiters.length);
        for (const w of current) w.resolve();
      });

      sock.on("error", (err) => {
        clearTimeout(timer);
        this.failWaiters(err);
        reject(err);
      });

      sock.on("close", () => {
        this.failWaiters(new Error("IMAP connection closed"));
      });
    });

    // Read initial server greeting (* OK ...)
    await this.readLine(timeoutMs);
  }

  private failWaiters(err: Error) {
    this.closedError = err;
    const current = this.waiters.splice(0, this.waiters.length);
    for (const w of current) w.reject(err);
  }

  private waitForData(timeoutMs: number): Promise<void> {
    if (this.closedError) return Promise.reject(this.closedError);
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error("IMAP read timeout"));
      }, timeoutMs);
      this.waiters.push({
        resolve: () => {
          clearTimeout(timer);
          resolve();
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
    });
  }

  private async readLine(timeoutMs: number): Promise<string> {
    while (true) {
      const idx = this.buffer.indexOf("\r\n");
      if (idx !== -1) {
        const line = this.buffer.subarray(0, idx).toString("latin1");
        this.buffer = this.buffer.subarray(idx + 2);
        return line;
      }
      await this.waitForData(timeoutMs);
    }
  }

  private async readExactBytes(length: number, timeoutMs: number): Promise<Buffer> {
    while (this.buffer.length < length) {
      await this.waitForData(timeoutMs);
    }
    const out = this.buffer.subarray(0, length);
    this.buffer = this.buffer.subarray(length);
    return out;
  }

  private nextTag(): string {
    this.tagCounter += 1;
    return `A${String(this.tagCounter).padStart(4, "0")}`;
  }

  async command(
    cmd: string,
    timeoutMs = 8000
  ): Promise<{ lines: string[]; fetches: ImapFetchItem[] }> {
    if (!this.socket || this.socket.destroyed) {
      throw new Error("IMAP socket not connected");
    }
    const tag = this.nextTag();
    this.socket.write(`${tag} ${cmd}\r\n`, "utf8");

    const lines: string[] = [];
    const fetches: ImapFetchItem[] = [];

    while (true) {
      let line = await this.readLine(timeoutMs);
      const literalMatch = line.match(/\{(\d+)\}$/);
      if (literalMatch) {
        const litLen = Number(literalMatch[1]);
        if (litLen > 1024 * 1024) {
          throw new Error("IMAP email literal exceeds 1MB cap");
        }
        const litBytes = await this.readExactBytes(litLen, timeoutMs);
        const tail = await this.readLine(timeoutMs);
        const combinedLine = `${line}\r\n${tail}`;
        const uidMatch = combinedLine.match(/\bUID\s+(\d+)/i);
        if (uidMatch) {
          fetches.push({ uid: Number(uidMatch[1]), raw: litBytes });
        }
        line = combinedLine;
      }

      if (line.startsWith(`${tag} `)) {
        const status = line.slice(tag.length + 1).trim();
        if (!status.toUpperCase().startsWith("OK")) {
          throw new Error(`IMAP command failed: ${status.slice(0, 120)}`);
        }
        return { lines, fetches };
      }
      lines.push(line);
    }
  }

  destroy() {
    try {
      this.socket?.destroy();
    } catch {
      // ignore
    }
    this.socket = null;
  }
}

function escapeImapQuoted(value: string): string {
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

let inFlightSync: Promise<{ fetched: number; approved: number }> | null = null;

export async function syncAndAutoApproveFamPayDeposits(options: {
  maxFetch?: number;
  forceSync?: boolean;
} = {}): Promise<{ fetched: number; approved: number; skipped?: string }> {
  const cfg = getFamPayEmailConfig();
  if (!cfg.enabled) {
    return { fetched: 0, approved: 0, skipped: "DISABLED" };
  }

  if (inFlightSync && !options.forceSync) {
    return inFlightSync;
  }

  const run = async () => {
    let fetched = 0;
    const client = new ImapTlsClient();

    try {
      await client.connect(cfg.host, cfg.port, 8000);
      await client.command(
        `LOGIN ${escapeImapQuoted(cfg.user)} ${escapeImapQuoted(cfg.pass)}`,
        6000
      );
      await client.command(`EXAMINE "INBOX"`, 5000);

      const searchSince = new Date(
        Math.max(cfg.minEmailDate.getTime(), Date.now() - 48 * 60 * 60 * 1000) -
          24 * 60 * 60 * 1000
      );
      const searchRes = await client.command(
        `UID SEARCH FROM ${escapeImapQuoted(cfg.senderEmail)} SINCE ${formatImapDate(searchSince)}`,
        6000
      );

      const allUids: number[] = [];
      for (const line of searchRes.lines) {
        if (line.toUpperCase().startsWith("* SEARCH")) {
          const tokens = line.slice(8).trim().split(/\s+/);
          for (const t of tokens) {
            const n = Number(t);
            if (Number.isInteger(n) && n > 0) allUids.push(n);
          }
        }
      }

      const recentUids = allUids.slice(-(options.maxFetch ?? 25));
      if (recentUids.length > 0) {
        const existingRows = await prisma.verifiedUpiPayment.findMany({
          where: {
            mailbox: cfg.user,
            imapUid: { in: recentUids },
          },
          select: { imapUid: true },
        });
        const knownUids = new Set(existingRows.map((r) => r.imapUid).filter(Boolean));
        const missingUids = recentUids.filter((u) => !knownUids.has(u));

        if (missingUids.length > 0) {
          const fetchRes = await client.command(
            `UID FETCH ${missingUids.join(",")} (UID BODY.PEEK[])`,
            9000
          );

          for (const item of fetchRes.fetches) {
            const { headers, plainText } = extractTextFromRawEmail(item.raw);
            const authCheck = verifyFamPayHeaders({
              headers,
              expectedSender: cfg.senderEmail,
            });
            const parsedDate = headers.date ? new Date(headers.date) : new Date();
            const receivedAt = Number.isNaN(parsedDate.getTime())
              ? new Date()
              : parsedDate;

            if (receivedAt.getTime() < cfg.minEmailDate.getTime()) {
              continue;
            }

            const receipt = parseFamPayReceiptText(plainText);
            if (!receipt) {
              continue;
            }

            const messageId =
              (headers.messageId || `imap:${cfg.user}:${item.uid}`).slice(0, 255);

            try {
              await prisma.verifiedUpiPayment.create({
                data: {
                  provider: "FAMPAY_EMAIL",
                  mailbox: cfg.user,
                  imapUid: item.uid,
                  emailMessageId: messageId,
                  utr: receipt.utr,
                  transactionId: receipt.transactionId,
                  utrKey: authCheck.ok ? receipt.utr : null,
                  transactionIdKey: authCheck.ok ? receipt.transactionId : null,
                  amount: toDecimal(receipt.amountPaise),
                  senderEmail: authCheck.ok
                    ? authCheck.senderEmail
                    : parseEmailAddress(headers.from) || "unverified",
                  authVerified: authCheck.ok,
                  receivedAt,
                  rawSummary: authCheck.ok
                    ? `Verified (${headers.subject.slice(0, 80)})`
                    : `Rejected (${authCheck.reason.slice(0, 120)})`,
                },
              });
              if (authCheck.ok) fetched += 1;
            } catch (err) {
              if (
                !(
                  err instanceof Prisma.PrismaClientKnownRequestError &&
                  err.code === "P2002"
                )
              ) {
                throw err;
              }
            }
          }
        }
      }

      await client.command("LOGOUT", 2000).catch(() => {});
    } catch (err) {
      await logSecurityEvent({
        action: "FAMPAY_IMAP_SYNC_ERROR",
        status: "FAILURE",
        metadata: {
          message: err instanceof Error ? err.message.slice(0, 180) : "Unknown IMAP error",
        },
      });
    } finally {
      client.destroy();
    }

    const approved = await matchPendingDepositsWithVerifiedPayments();
    return { fetched, approved };
  };

  inFlightSync = run().finally(() => {
    inFlightSync = null;
  });
  return inFlightSync;
}

export async function matchPendingDepositsWithVerifiedPayments(
  targetDepositId?: string
): Promise<number> {
  const pendingDeposits = await prisma.depositRequest.findMany({
    where: {
      ...(targetDepositId ? { id: targetDepositId } : {}),
      method: "UPI",
      status: "PENDING",
    },
    include: {
      user: { select: { name: true, email: true, telegramId: true, telegramUsername: true } },
    },
    orderBy: { createdAt: "asc" },
    take: targetDepositId ? 1 : 50,
  });

  if (pendingDeposits.length === 0) return 0;

  let approvedCount = 0;

  for (const dep of pendingDeposits) {
    const ref =
      dep.normalizedReference || normalizePaymentReference(dep.referenceCode);
    if (!ref || ref.length < 10) continue;

    const payment = await prisma.verifiedUpiPayment.findFirst({
      where: {
        authVerified: true,
        claimedDepositId: null,
        OR: [{ utrKey: ref }, { transactionIdKey: ref }],
      },
    });

    if (!payment) continue;

    const depPaise = toPaise(dep.amount);
    const paidPaise = toPaise(payment.amount);

    if (depPaise !== paidPaise) {
      const existingMeta = dep.verificationMeta || "";
      if (!existingMeta.includes("famPayAmountMismatch")) {
        await prisma.depositRequest.update({
          where: { id: dep.id },
          data: {
            verificationMeta: JSON.stringify({
              famPayAmountMismatch: true,
              expectedAmount: decimalToNumber(dep.amount),
              receivedAmount: decimalToNumber(payment.amount),
              paymentId: payment.id,
            }),
          },
        });
        await logSecurityEvent({
          action: "FAMPAY_AMOUNT_MISMATCH",
          status: "BLOCKED",
          targetUserId: dep.userId,
          metadata: {
            depositId: dep.id,
            expectedAmount: decimalToNumber(dep.amount),
            receivedAmount: decimalToNumber(payment.amount),
          },
        });
        await notifyAdminsDepositMismatch({
          depositId: dep.id,
          userName: dep.user.name,
          userEmail: dep.user.email,
          referenceCode: dep.referenceCode,
          claimedAmount: decimalToNumber(dep.amount),
          receivedAmount: decimalToNumber(payment.amount),
        }).catch(() => {});
      }
      continue;
    }

    const decision = await processDepositDecision({
      depositId: dep.id,
      action: "APPROVE",
      adminLabel: "FamApp Auto-Verify",
      adminNote: `Auto-approved via verified FamApp email (${payment.utr || payment.transactionId || payment.id})`,
      expectedAmount: decimalToNumber(payment.amount),
      verifiedUpiPaymentId: payment.id,
    });

    if (!decision.ok) continue;

    approvedCount += 1;

    await logSecurityEvent({
      action: "DEPOSIT_AUTO_APPROVED_FAMPAY",
      status: "SUCCESS",
      targetUserId: dep.userId,
      metadata: {
        depositId: dep.id,
        paymentId: payment.id,
        amount: decision.dep.amount,
      },
    });

    await notifyUserDepositResult({
      telegramId: decision.target?.telegramId,
      approved: true,
      amount: decision.dep.amount,
      method: decision.dep.method,
      referenceCode: decision.dep.referenceCode,
      newBalance: decision.newBalance,
      note: "Auto-verified via FamApp",
    }).catch(() => {});

    await notifyAdminsDepositAutoApproved({
      depositId: dep.id,
      amount: decision.dep.amount,
      referenceCode: dep.referenceCode,
      userName: dep.user.name,
      userEmail: dep.user.email,
      userTelegramUsername: dep.user.telegramUsername,
      utr: payment.utr,
      transactionId: payment.transactionId,
    }).catch(() => {});

    if (decision.commissionResult) {
      await notifyReferrerCommission({
        telegramId: decision.commissionResult.referrerTelegramId,
        refereeName: decision.commissionResult.refereeName,
        depositAmount: decision.dep.amount,
        commissionAmount: decision.commissionResult.commissionAmount,
        ratePercent: decision.commissionResult.ratePercent,
        newBalance: decision.commissionResult.newReferrerBalance,
      }).catch(() => {});
    }
  }

  return approvedCount;
}
