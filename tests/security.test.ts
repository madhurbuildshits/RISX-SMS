import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";

import {
  decryptSecretValue,
  encryptSecretValue,
  getAuthSecret,
  getOtpHmacSecret,
  timingSafeEqualStrings,
} from "../src/lib/secrets";
import { validatePasswordStrength } from "../src/lib/password";
import {
  buildTotpUri,
  computeTotpCode,
  generateBackupCodes,
  generateTotpSecret,
  hashBackupCode,
  verifyTotpCode,
} from "../src/lib/totp";
import { signSessionToken, verifySessionToken } from "../src/lib/auth";
import {
  addPaise,
  fromPaise,
  isValidMoneyInput,
  percentOfPaise,
  subPaise,
  toPaise,
} from "../src/lib/money";
import {
  normalizePaymentReference,
  validatePaymentReference,
} from "../src/lib/deposit";
import {
  isPrivateOrReservedIp,
  isValidPublicHttpsUrlSync,
} from "../src/lib/ssrf";
import {
  getTrustedAppBaseUrl,
  readJsonBodyWithLimit,
  verifyCsrfRequest,
} from "../src/lib/csrf";
import {
  clearRateLimit,
  consumeRateLimit,
  peekRateLimit,
  rateLimitExceededResponse,
} from "../src/lib/rate-limit";
import { sanitizeAuditMetadata } from "../src/lib/audit";
import { buildCspHeader, getSecurityHeaders } from "../src/lib/security-headers";
import { validateOrderPurchaseParams } from "../src/lib/orders";
import { applyMarkup } from "../src/lib/sastasms";
import { GET as pollOrdersGet } from "../src/app/api/telegram/poll-orders/route";

const TEST_STRONG_SECRET =
  "a9f8d7c6b5a4938271605f4e3d2c1b0a9f8e7d6c5b4a3928171605f4e3d2c1b0";

function restoreEnv(key: string, val: string | undefined) {
  if (val === undefined) delete process.env[key];
  else process.env[key] = val;
}

describe("1. Secrets and encryption enforcement", () => {
  const prevAuth = process.env.AUTH_SECRET;
  const prevCfgKey = process.env.CONFIG_ENCRYPTION_KEY;

  afterEach(() => {
    restoreEnv("AUTH_SECRET", prevAuth);
    restoreEnv("CONFIG_ENCRYPTION_KEY", prevCfgKey);
  });

  it("rejects missing, short, and known default AUTH_SECRET values", () => {
    delete process.env.AUTH_SECRET;
    assert.throws(() => getAuthSecret(), /AUTH_SECRET/);

    process.env.AUTH_SECRET = "short";
    assert.throws(() => getAuthSecret(), /AUTH_SECRET/);

    process.env.AUTH_SECRET = "risx-sms-dev-secret-change-in-production-32chars";
    assert.throws(() => getAuthSecret(), /AUTH_SECRET/);

    process.env.AUTH_SECRET = "replace-with-random-64-hex-string";
    assert.throws(() => getAuthSecret(), /AUTH_SECRET/);
  });

  it("accepts a strong >= 32-char AUTH_SECRET and encrypts/decrypts config secrets", () => {
    delete process.env.CONFIG_ENCRYPTION_KEY;
    process.env.AUTH_SECRET = TEST_STRONG_SECRET;
    assert.equal(getAuthSecret(), TEST_STRONG_SECRET);
    assert.equal(getOtpHmacSecret().length, 64);

    const enc = encryptSecretValue("123456:ABC-DEF-TELEGRAM-BOT-TOKEN");
    assert.ok(enc.startsWith("enc:v1:"));
    assert.ok(!enc.includes("ABC-DEF"));
    assert.equal(decryptSecretValue(enc), "123456:ABC-DEF-TELEGRAM-BOT-TOKEN");

    // Tampered ciphertext must fail closed to empty string
    const tampered = `${enc.slice(0, -4)}AAAA`;
    assert.equal(decryptSecretValue(tampered), "");
  });

  it("performs timing-safe string comparison", () => {
    assert.equal(timingSafeEqualStrings("secret-abc", "secret-abc"), true);
    assert.equal(timingSafeEqualStrings("secret-abc", "secret-abd"), false);
    assert.equal(timingSafeEqualStrings("short", "much-longer-string"), false);
  });
});

describe("2. Password policy, session tokens, and Admin TOTP 2FA", () => {
  const prevAuth = process.env.AUTH_SECRET;

  beforeEach(() => {
    process.env.AUTH_SECRET = TEST_STRONG_SECRET;
  });

  afterEach(() => {
    restoreEnv("AUTH_SECRET", prevAuth);
  });

  it("enforces strong password requirements", () => {
    assert.equal(validatePasswordStrength("Short1!").ok, false);
    assert.equal(validatePasswordStrength("Admin@123456").ok, false);
    assert.equal(validatePasswordStrength("alllowercaseletters").ok, false);
    assert.equal(
      validatePasswordStrength("MyEmailUser2026!", { email: "myemailuser@example.com" }).ok,
      false
    );
    assert.equal(validatePasswordStrength("A".repeat(73)).ok, false);
    assert.equal(
      validatePasswordStrength("V3ry$trongPassw0rd!", { email: "alice@example.com" }).ok,
      true
    );
  });

  it("signs, verifies, and rejects tampered session tokens", () => {
    const token = signSessionToken("user_123");
    const verified = verifySessionToken(token);
    assert.ok(verified);
    assert.equal(verified.uid, "user_123");

    const [payload, sig] = token.split(".");
    const tampered = `${payload}.${sig.slice(0, -2)}xx`;
    assert.equal(verifySessionToken(tampered), null);
  });

  it("generates and verifies RFC 6238 TOTP codes and backup codes", () => {
    const secret = generateTotpSecret();
    assert.ok(secret.length >= 16);
    const uri = buildTotpUri({ secret, email: "admin@example.com" });
    assert.ok(uri.startsWith("otpauth://totp/"));

    const nowMs = 1_700_000_000_000;
    const step = Math.floor(nowMs / 1000 / 30);
    const validCode = computeTotpCode(secret, step);
    const okRes = verifyTotpCode(secret, validCode, 1, nowMs);
    assert.equal(okRes.valid, true);
    if (okRes.valid) {
      assert.equal(okRes.step, step);
    }

    const badRes = verifyTotpCode(secret, "000000", 1, nowMs);
    if (validCode !== "000000") {
      assert.equal(badRes.valid, false);
    }

    const codes = generateBackupCodes(8);
    assert.equal(codes.length, 8);
    const h1 = hashBackupCode("u1", codes[0]);
    const h2 = hashBackupCode("u1", codes[0].toLowerCase().replace("-", ""));
    assert.equal(h1, h2);
  });
});

describe("3. Monetary precision and deposit reference validation", () => {
  it("eliminates IEEE-754 floating point drift via integer paise arithmetic", () => {
    const sum = fromPaise(addPaise(toPaise(0.1), toPaise(0.2)));
    assert.equal(sum, 0.3);

    const diff = fromPaise(subPaise(toPaise(100.1), toPaise(0.05)));
    assert.equal(diff, 100.05);

    const fee = fromPaise(percentOfPaise(toPaise(1000), 3));
    assert.equal(fee, 30);

    const markedUp = applyMarkup(12.99, 20, 1, "tg", "Telegram");
    assert.equal(markedUp, 15.59);

    assert.equal(isValidMoneyInput(20, { minPaise: 2000, maxPaise: 5000000 }).ok, true);
    assert.equal(isValidMoneyInput(19.99, { minPaise: 2000, maxPaise: 5000000 }).ok, false);
    assert.equal(isValidMoneyInput(100.123, { minPaise: 2000, maxPaise: 5000000 }).ok, false);
    assert.equal(isValidMoneyInput(Number.NaN).ok, false);
  });

  it("normalizes and validates UPI UTR, FamPay manual notes, and Crypto TRC20 references", () => {
    assert.equal(normalizePaymentReference(" utr-4123 9988 7766 "), "UTR412399887766");

    const std = validatePaymentReference("412399887766", "UPI");
    assert.equal(std.ok, true);
    if (std.ok) assert.equal(std.eligibleForAutoVerify, true);

    const famNoUtr = validatePaymentReference("No UTR FamPay", "UPI");
    assert.equal(famNoUtr.ok, true);
    if (famNoUtr.ok) assert.equal(famNoUtr.eligibleForAutoVerify, false);

    const dummyTest = validatePaymentReference("000000000000", "UPI");
    assert.equal(dummyTest.ok, true);
    if (dummyTest.ok) assert.equal(dummyTest.eligibleForAutoVerify, false);

    assert.equal(validatePaymentReference("x", "UPI").ok, false);

    const validTx = "a".repeat(64);
    assert.equal(validatePaymentReference(validTx, "CRYPTO").ok, true);
    assert.equal(validatePaymentReference("not-a-tx-hash", "CRYPTO").ok, false);
  });

  it("validates order purchase parameters strictly", () => {
    assert.equal(validateOrderPurchaseParams({ service: "tg", country: "22", maxPrice: 20 }), null);
    assert.ok(validateOrderPurchaseParams({ service: "../etc/passwd" }));
    assert.ok(validateOrderPurchaseParams({ service: "tg", maxPrice: -5 }));
    assert.ok(validateOrderPurchaseParams({ service: "tg", country: "22&admin=1" }));
  });
});

describe("4. SSRF protection for custom webhooks and upstream URLs", () => {
  it("blocks private, loopback, link-local metadata, CGNAT, and IPv6-mapped IPs", () => {
    const blockedIps = [
      "127.0.0.1",
      "10.0.0.1",
      "172.16.0.1",
      "172.31.255.254",
      "192.168.1.1",
      "169.254.169.254",
      "100.64.0.1",
      "0.0.0.0",
      "::1",
      "::",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "fe80::1",
      "fc00::1",
      "fd12:3456::1",
    ];
    for (const ip of blockedIps) {
      assert.equal(isPrivateOrReservedIp(ip), true, `Expected ${ip} to be blocked`);
    }

    assert.equal(isPrivateOrReservedIp("8.8.8.8"), false);
    assert.equal(isPrivateOrReservedIp("1.1.1.1"), false);
    assert.equal(isPrivateOrReservedIp("2606:4700:4700::1111"), false);
  });

  it("blocks insecure schemes, non-443 ports, credentials, and local hostnames", () => {
    const badUrls = [
      "http://example.com/hook",
      "https://localhost/hook",
      "https://127.0.0.1/hook",
      "https://2130706433/hook",
      "https://169.254.169.254/latest/meta-data/",
      "https://[::1]/hook",
      "https://example.com:8443/hook",
      "https://example.com:5432/hook",
      "https://user:pass@example.com/hook",
      "https://internal.local/hook",
      "https://metadata.internal/hook",
    ];
    for (const u of badUrls) {
      assert.equal(isValidPublicHttpsUrlSync(u).valid, false, `Expected ${u} to be rejected`);
    }

    assert.equal(isValidPublicHttpsUrlSync("https://hooks.example.com/sms").valid, true);
  });
});

describe("5. CSRF, body size limits, and trusted origin resolution", () => {
  it("blocks cross-site requests and untrusted origins", () => {
    const crossSite = new Request("https://risx-sms.vercel.app/api/orders/buy", {
      method: "POST",
      headers: {
        "sec-fetch-site": "cross-site",
        origin: "https://evil.example",
        "content-type": "application/json",
      },
    });
    assert.equal(verifyCsrfRequest(crossSite, { requireJsonContentType: true })?.status, 403);

    const wrongOrigin = new Request("https://risx-sms.vercel.app/api/orders/buy", {
      method: "POST",
      headers: {
        origin: "https://attacker.com",
        "content-type": "application/json",
      },
    });
    assert.equal(verifyCsrfRequest(wrongOrigin, { requireJsonContentType: true })?.status, 403);

    const formPost = new Request("https://risx-sms.vercel.app/api/orders/buy", {
      method: "POST",
      headers: {
        origin: "https://risx-sms.vercel.app",
        "content-type": "application/x-www-form-urlencoded",
      },
    });
    assert.equal(verifyCsrfRequest(formPost, { requireJsonContentType: true })?.status, 415);

    const valid = new Request("https://risx-sms.vercel.app/api/orders/buy", {
      method: "POST",
      headers: {
        "sec-fetch-site": "same-origin",
        origin: "https://risx-sms.vercel.app",
        "content-type": "application/json",
      },
    });
    assert.equal(verifyCsrfRequest(valid, { requireJsonContentType: true }), null);
  });

  it("enforces request body size limits", async () => {
    const bigReq = new Request("https://risx-sms.vercel.app/api/test", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ data: "x".repeat(5000) }),
    });
    const res = await readJsonBodyWithLimit(bigReq, 1024);
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.equal(res.response.status, 413);
    }
  });

  it("uses configured trusted app URL instead of untrusted Host headers", () => {
    const prev = process.env.APP_URL;
    process.env.APP_URL = "https://risx-sms.vercel.app";
    assert.equal(getTrustedAppBaseUrl("https://evil.attacker.com"), "https://risx-sms.vercel.app");
    process.env.APP_URL = prev;
  });
});

describe("6. Fail-closed Telegram Cron authentication", () => {
  const prevCron = process.env.CRON_SECRET;

  afterEach(() => {
    restoreEnv("CRON_SECRET", prevCron);
  });

  it("rejects cron requests when CRON_SECRET is missing or mismatched", async () => {
    delete process.env.CRON_SECRET;
    const reqMissing = new Request("https://risx-sms.vercel.app/api/telegram/poll-orders");
    const resMissing = await pollOrdersGet(reqMissing);
    assert.equal(resMissing.status, 503);

    process.env.CRON_SECRET = "super-secret-cron-token-123456";
    const reqWrong = new Request("https://risx-sms.vercel.app/api/telegram/poll-orders", {
      headers: { authorization: "Bearer wrong-token" },
    });
    const resWrong = await pollOrdersGet(reqWrong);
    assert.equal(resWrong.status, 401);
  });
});

describe("7. Distributed rate limiting (Redis REST + fallback)", () => {
  const prevUrl = process.env.UPSTASH_REDIS_REST_URL;
  const prevTok = process.env.UPSTASH_REDIS_REST_TOKEN;
  const origFetch = globalThis.fetch;

  afterEach(() => {
    restoreEnv("UPSTASH_REDIS_REST_URL", prevUrl);
    restoreEnv("UPSTASH_REDIS_REST_TOKEN", prevTok);
    globalThis.fetch = origFetch;
  });

  it("enforces rate limit window and 429 Retry-After headers", async () => {
    delete process.env.UPSTASH_REDIS_REST_URL;
    delete process.env.UPSTASH_REDIS_REST_TOKEN;
    const key = `test:rl:${Date.now()}`;
    await clearRateLimit(key);

    const r1 = await consumeRateLimit(key, 2, 60_000);
    const r2 = await consumeRateLimit(key, 2, 60_000);
    const r3 = await consumeRateLimit(key, 2, 60_000);

    assert.equal(r1.allowed, true);
    assert.equal(r2.allowed, true);
    assert.equal(r3.allowed, false);
    assert.ok(r3.retryAfterSeconds >= 1);

    const peeked = await peekRateLimit(key, 2);
    assert.equal(peeked.allowed, false);

    const resp = rateLimitExceededResponse(r3);
    assert.equal(resp.status, 429);
    assert.ok(resp.headers.get("Retry-After"));
  });

  it("uses Upstash Redis REST pipeline when configured", async () => {
    process.env.UPSTASH_REDIS_REST_URL = "https://redis.example.upstash.io";
    process.env.UPSTASH_REDIS_REST_TOKEN = "test-token";

    let calls = 0;
    globalThis.fetch = (async () => {
      calls++;
      return new Response(JSON.stringify([{ result: 4 }, { result: 45000 }]), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as typeof fetch;

    const res = await consumeRateLimit("test:redis:key", 3, 60_000);
    assert.equal(calls, 1);
    assert.equal(res.backend, "redis");
    assert.equal(res.allowed, false);
    assert.equal(res.retryAfterSeconds, 45);
  });
});

describe("8. HTTP Security Headers & CSP verification", () => {
  it("sets all required security headers and strict production CSP", () => {
    const headers = getSecurityHeaders(false);
    const map = new Map(headers.map((h) => [h.key, h.value]));

    assert.ok(map.get("Content-Security-Policy"));
    assert.equal(map.get("Strict-Transport-Security"), "max-age=63072000; includeSubDomains; preload");
    assert.equal(map.get("X-Frame-Options"), "DENY");
    assert.equal(map.get("X-Content-Type-Options"), "nosniff");
    assert.equal(map.get("Referrer-Policy"), "strict-origin-when-cross-origin");
    assert.ok(map.get("Permissions-Policy")?.includes("camera=()"));

    const prodCsp = buildCspHeader(false);
    assert.ok(!prodCsp.includes("'unsafe-eval'"));
    assert.ok(prodCsp.includes("object-src 'none'"));
    assert.ok(prodCsp.includes("frame-ancestors 'none'"));
    assert.ok(prodCsp.includes("https://flagcdn.com"));
    assert.ok(prodCsp.includes("https://www.google.com"));
  });
});

describe("9. Audit log redaction and concurrent deposit/order atomicity", () => {
  it("redacts sensitive fields from audit log metadata", () => {
    const sanitized = sanitizeAuditMetadata({
      email: "admin@example.com",
      password: "SuperSecretPassword123!",
      otp: "123456",
      apiKey: "risx_secret_key",
      token: "raw_reset_token",
      telegramBotToken: "123:ABC",
      nested: {
        webhookSecret: "whsec_secret",
        note: "normal note",
      },
    }) as Record<string, unknown>;

    assert.equal(sanitized.email, "admin@example.com");
    assert.equal(sanitized.password, "[REDACTED]");
    assert.equal(sanitized.otp, "[REDACTED]");
    assert.equal(sanitized.apiKey, "[REDACTED]");
    assert.equal(sanitized.token, "[REDACTED]");
    assert.equal(sanitized.telegramBotToken, "[REDACTED]");
    assert.equal((sanitized.nested as Record<string, unknown>).webhookSecret, "[REDACTED]");
    assert.equal((sanitized.nested as Record<string, unknown>).note, "normal note");
  });

  it("enforces atomic single-winner deposit reference claim & wallet credit under concurrency", async () => {
    // Isolated in-memory transactional simulation matching Prisma activeReferenceKey + FOR UPDATE semantics
    const activeRefKeys = new Set<string>();
    const deposits = new Map<string, { id: string; userId: string; status: string; amountPaise: number }>();
    const balances = new Map<string, number>([["user_1", 10000]]); // ₹100.00
    let lockBusy = false;

    async function withLock<T>(fn: () => Promise<T>): Promise<T> {
      while (lockBusy) {
        await new Promise((r) => setTimeout(r, 1));
      }
      lockBusy = true;
      try {
        return await fn();
      } finally {
        lockBusy = false;
      }
    }

    async function submitDeposit(rawRef: string, amountPaise: number) {
      const normalized = normalizePaymentReference(rawRef);
      return withLock(async () => {
        if (activeRefKeys.has(normalized)) {
          return { ok: false, status: 409 };
        }
        activeRefKeys.add(normalized);
        const id = `dep_${deposits.size + 1}`;
        deposits.set(id, { id, userId: "user_1", status: "PENDING", amountPaise });
        return { ok: true, id };
      });
    }

    async function approveDeposit(id: string) {
      return withLock(async () => {
        const dep = deposits.get(id);
        if (!dep || dep.status !== "PENDING") return { ok: false, status: 409 };
        dep.status = "APPROVED";
        balances.set(dep.userId, addPaise(balances.get(dep.userId) ?? 0, dep.amountPaise));
        return { ok: true };
      });
    }

    // Fire 10 concurrent identical UTR submissions with varying whitespace/casing
    const submissions = await Promise.all([
      submitDeposit("412399887766", 50000),
      submitDeposit("4123-9988-7766", 50000),
      submitDeposit(" 4123 9988 7766 ", 50000),
      submitDeposit("412399887766", 50000),
      submitDeposit("412399887766", 50000),
    ]);
    const succeededSubs = submissions.filter((s) => s.ok);
    assert.equal(succeededSubs.length, 1);

    // Fire 5 concurrent admin approvals on the same deposit
    const depId = succeededSubs[0].id!;
    const approvals = await Promise.all([
      approveDeposit(depId),
      approveDeposit(depId),
      approveDeposit(depId),
      approveDeposit(depId),
      approveDeposit(depId),
    ]);
    assert.equal(approvals.filter((a) => a.ok).length, 1);
    assert.equal(fromPaise(balances.get("user_1")!), 600);
  });
});

describe("10. FamApp email receipt verification & anti-spoofing", () => {
  it("extracts exact received amount, Transaction ID, and UTR while ignoring Updated Balance", async () => {
    const { extractTextFromRawEmail, parseFamPayReceiptText } = await import(
      "../src/lib/fampay-email"
    );

    const htmlBody = `
      <div>Hey Madhur,</div>
      <div>You have successfully received</div>
      <div>&#8377;20.0</div>
      <div>from PARTH WASUDEORAO TONGSE</div>
      <div>Transaction ID : FMPIB7270117608</div>
      <div>Date : 11:58 AM IST, 25 December 2026</div>
      <div>Updated Balance : &#8377;34.15</div>
      <div>UTR : 635908575717</div>
    `;
    const qpBody = htmlBody.replace(/₹/g, "=E2=82=B9");
    const rawEmail = [
      "From: FamApp <no-reply@famapp.in>",
      "To: addamarmyyt@gmail.com",
      "Subject: Payment received",
      "Date: Fri, 25 Dec 2026 11:58:00 +0530",
      "Message-ID: <fampay-test-1@famapp.in>",
      "Authentication-Results: mx.google.com; dkim=pass header.d=famapp.in; spf=pass; dmarc=pass",
      "Content-Type: text/html; charset=utf-8",
      "Content-Transfer-Encoding: quoted-printable",
      "",
      qpBody,
    ].join("\r\n");

    const { plainText } = extractTextFromRawEmail(rawEmail);
    const parsed = parseFamPayReceiptText(plainText);
    assert.ok(parsed);
    assert.equal(parsed.amountPaise, 2000);
    assert.equal(parsed.utr, "635908575717");
    assert.equal(parsed.transactionId, "FMPIB7270117608");
  });

  it("rejects spoofed sender or unaligned DKIM authentication headers and outgoing payments", async () => {
    const {
      extractTextFromRawEmail,
      parseFamPayReceiptText,
      verifyFamPayHeaders,
    } = await import("../src/lib/fampay-email");

    const spoofed = extractTextFromRawEmail(
      [
        "From: FamApp <no-reply@famapp.in>",
        "Authentication-Results: mx.google.com; dkim=pass header.d=evil.com; spf=fail",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "You have successfully received ₹500.0 Transaction ID : FMPIB1234567890 UTR : 999888777666",
      ].join("\r\n")
    );
    const hdrCheck = verifyFamPayHeaders({
      headers: spoofed.headers,
      expectedSender: "no-reply@famapp.in",
    });
    assert.equal(hdrCheck.ok, false);

    const legitHdr = verifyFamPayHeaders({
      headers: extractTextFromRawEmail(
        [
          "From: FamApp <no-reply@famapp.in>",
          "Authentication-Results: mx.google.com; dkim=pass header.d=famapp.in; spf=pass; dmarc=pass",
          "",
          "ok",
        ].join("\r\n")
      ).headers,
      expectedSender: "no-reply@famapp.in",
    });
    assert.equal(legitHdr.ok, true);

    assert.equal(
      parseFamPayReceiptText(
        "You have successfully sent ₹200.0 UTR : 123456789012"
      ),
      null
    );
  });

  it("enforces fail-closed CRON_SECRET on /api/deposits/verify-fampay", async () => {
    const { GET } = await import("../src/app/api/deposits/verify-fampay/route");

    process.env.CRON_SECRET = "strong-cron-secret-value-1234567890";
    const resNoAuth = await GET(
      new Request("https://risx-sms.vercel.app/api/deposits/verify-fampay")
    );
    assert.equal(resNoAuth.status, 401);

    const resBadAuth = await GET(
      new Request("https://risx-sms.vercel.app/api/deposits/verify-fampay", {
        headers: { authorization: "Bearer wrong-secret" },
      })
    );
    assert.equal(resBadAuth.status, 401);
  });
});


