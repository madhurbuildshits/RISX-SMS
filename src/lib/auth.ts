import crypto from "crypto";
import bcrypt from "bcryptjs";
import { cookies } from "next/headers";
import { NextResponse } from "next/server";
import { prisma } from "./prisma";
import { decimalToNumber } from "./money";
import { getAuthSecret } from "./secrets";

export const SESSION_COOKIE_NAME = "risx_session";
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 days
const MFA_PENDING_TTL_MS = 1000 * 60 * 10; // 10 minutes
const SESSION_ROTATE_INTERVAL_MS = 1000 * 60 * 60 * 12; // 12 hours
const BCRYPT_ROUNDS = 12;

// Precomputed dummy bcrypt hash for timing-safe login failures when email does not exist
const DUMMY_PASSWORD_HASH =
  "$2b$12$C6UzMDM.H6dfI/f/IKcEeO6G7E9B8F8zQ8sI9vO6x9m3T2jP7x8Qy";

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, BCRYPT_ROUNDS);
}

export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return bcrypt.compare(password, hash);
}

export async function verifyDummyPassword(password: string): Promise<void> {
  await bcrypt.compare(password, DUMMY_PASSWORD_HASH).catch(() => {});
}

export function generateApiKey(): string {
  return `risx_${crypto.randomBytes(24).toString("hex")}`;
}

export function generateReferralCode(): string {
  return crypto.randomBytes(4).toString("hex").toUpperCase();
}

export function generateWebhookSecret(): string {
  return `whsec_${crypto.randomBytes(24).toString("hex")}`;
}

function hashSessionSecret(rawSecret: string): string {
  return crypto.createHash("sha256").update(rawSecret).digest("hex");
}

function signCookieEnvelope(sessionId: string, rawSecret: string): string {
  const body = `${sessionId}.${rawSecret}`;
  const sig = crypto
    .createHmac("sha256", getAuthSecret())
    .update(body)
    .digest("base64url");
  return `${body}.${sig}`;
}

function verifyCookieEnvelope(token: string): { sessionId: string; rawSecret: string } | null {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    const [sessionId, rawSecret, sig] = parts;
    if (!sessionId || !rawSecret || !sig) return null;
    const body = `${sessionId}.${rawSecret}`;
    const expectedSig = crypto
      .createHmac("sha256", getAuthSecret())
      .update(body)
      .digest("base64url");
    const sigBuf = Buffer.from(sig);
    const expectedBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expectedBuf.length) return null;
    if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;
    return { sessionId, rawSecret };
  } catch {
    return null;
  }
}

export function signSessionToken(userId: string): string {
  const payload = {
    uid: userId,
    exp: Date.now() + SESSION_TTL_MS,
    jti: crypto.randomBytes(16).toString("hex"),
  };
  const encoded = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sig = crypto
    .createHmac("sha256", getAuthSecret())
    .update(encoded)
    .digest("base64url");
  return `${encoded}.${sig}`;
}

export function verifySessionToken(token: string): { uid: string; exp: number } | null {
  try {
    const [encoded, sig] = token.split(".");
    if (!encoded || !sig) return null;
    const expectedSig = crypto
      .createHmac("sha256", getAuthSecret())
      .update(encoded)
      .digest("base64url");
    const sigBuf = Buffer.from(sig);
    const expectedBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expectedBuf.length) return null;
    if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return null;

    const payload = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8")) as {
      uid?: string;
      exp?: number;
    };
    if (!payload.uid || !payload.exp || Date.now() > payload.exp) return null;
    return { uid: payload.uid, exp: payload.exp };
  } catch {
    return null;
  }
}

function getCookieOptions(ttlMs: number) {
  return {
    httpOnly: true,
    sameSite: "lax" as const,
    path: "/",
    secure: process.env.NODE_ENV === "production",
    maxAge: Math.floor(ttlMs / 1000),
  };
}

export async function setSessionCookie(
  userId: string,
  options: {
    mfaVerified?: boolean;
    ttlMs?: number;
    ipAddress?: string | null;
    userAgent?: string | null;
  } = {}
): Promise<string> {
  const ttlMs = options.ttlMs ?? SESSION_TTL_MS;
  const rawSecret = crypto.randomBytes(32).toString("hex");
  const tokenHash = hashSessionSecret(rawSecret);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlMs);

  const session = await prisma.session.create({
    data: {
      userId,
      tokenHash,
      mfaVerified: Boolean(options.mfaVerified),
      ipAddress: options.ipAddress ? options.ipAddress.slice(0, 64) : null,
      userAgent: options.userAgent ? options.userAgent.slice(0, 256) : null,
      expiresAt,
      lastRotatedAt: now,
    },
    select: { id: true },
  });

  const cookieValue = signCookieEnvelope(session.id, rawSecret);
  const cookieStore = await cookies();
  cookieStore.set(SESSION_COOKIE_NAME, cookieValue, getCookieOptions(ttlMs));
  return session.id;
}

export async function rotateSessionCookie(
  sessionId: string,
  options: { mfaVerified?: boolean; ttlMs?: number } = {}
): Promise<void> {
  const ttlMs = options.ttlMs ?? SESSION_TTL_MS;
  const rawSecret = crypto.randomBytes(32).toString("hex");
  const tokenHash = hashSessionSecret(rawSecret);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + ttlMs);

  const updated = await prisma.session.updateMany({
    where: {
      id: sessionId,
      revokedAt: null,
      expiresAt: { gt: now },
    },
    data: {
      tokenHash,
      lastRotatedAt: now,
      expiresAt,
      ...(options.mfaVerified !== undefined ? { mfaVerified: options.mfaVerified } : {}),
    },
  });

  if (updated.count === 1) {
    const cookieValue = signCookieEnvelope(sessionId, rawSecret);
    const cookieStore = await cookies();
    cookieStore.set(SESSION_COOKIE_NAME, cookieValue, getCookieOptions(ttlMs));
  }
}

export async function clearSessionCookie(): Promise<void> {
  const cookieStore = await cookies();
  const raw = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  if (raw) {
    const verified = verifyCookieEnvelope(raw);
    if (verified) {
      await prisma.session
        .updateMany({
          where: { id: verified.sessionId, revokedAt: null },
          data: { revokedAt: new Date() },
        })
        .catch(() => {});
    }
  }
  cookieStore.set(SESSION_COOKIE_NAME, "", {
    httpOnly: true,
    sameSite: "lax",
    path: "/",
    secure: process.env.NODE_ENV === "production",
    maxAge: 0,
  });
}

export async function revokeAllUserSessions(
  userId: string,
  exceptSessionId?: string
): Promise<void> {
  await prisma.session.updateMany({
    where: {
      userId,
      revokedAt: null,
      ...(exceptSessionId ? { id: { not: exceptSessionId } } : {}),
    },
    data: { revokedAt: new Date() },
  });
}

export async function revokeExpiredSessionsCleanup(): Promise<void> {
  await prisma.session
    .deleteMany({
      where: {
        OR: [
          { expiresAt: { lt: new Date() } },
          { revokedAt: { lt: new Date(Date.now() - 1000 * 60 * 60 * 24 * 30) } },
        ],
      },
    })
    .catch(() => {});
}

export interface SessionContext {
  sessionId: string;
  mfaVerified: boolean;
  needsRotation: boolean;
  user: {
    id: string;
    name: string;
    email: string;
    role: string;
    twoFactorEnabled: boolean;
    telegramId: string | null;
    telegramUsername: string | null;
    balance: number;
    currency: string;
    apiKey: string;
    referralCode: string;
    referredById: string | null;
    soundOnCode: boolean;
    soundOnNumber: boolean;
    emailNotifications: boolean;
    webhookUrl: string | null;
    webhookEnabled: boolean;
    webhookSecret: string | null;
    webhookFailCount: number;
    createdAt: Date;
  };
}

export async function getSessionContext(): Promise<SessionContext | null> {
  const cookieStore = await cookies();
  const token = cookieStore.get(SESSION_COOKIE_NAME)?.value;
  if (!token) return null;

  const parsed = verifyCookieEnvelope(token);
  if (!parsed) return null;

  const now = new Date();
  const session = await prisma.session.findUnique({
    where: { id: parsed.sessionId },
    include: {
      user: {
        select: {
          id: true,
          name: true,
          email: true,
          role: true,
          passwordUpdatedAt: true,
          twoFactorEnabled: true,
          telegramId: true,
          telegramUsername: true,
          balance: true,
          currency: true,
          apiKey: true,
          referralCode: true,
          referredById: true,
          soundOnCode: true,
          soundOnNumber: true,
          emailNotifications: true,
          webhookUrl: true,
          webhookEnabled: true,
          webhookSecret: true,
          webhookFailCount: true,
          createdAt: true,
        },
      },
    },
  });

  if (!session || session.revokedAt || session.expiresAt <= now) {
    return null;
  }

  const incomingHash = hashSessionSecret(parsed.rawSecret);
  const a = Buffer.from(incomingHash, "hex");
  const b = Buffer.from(session.tokenHash, "hex");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  if (
    session.user.passwordUpdatedAt &&
    session.createdAt.getTime() + 1000 < session.user.passwordUpdatedAt.getTime()
  ) {
    return null;
  }

  const needsRotation =
    now.getTime() - session.lastRotatedAt.getTime() > SESSION_ROTATE_INTERVAL_MS;

  return {
    sessionId: session.id,
    mfaVerified: session.mfaVerified,
    needsRotation,
    user: {
      ...session.user,
      balance: decimalToNumber(session.user.balance),
    },
  };
}

export async function getSessionUser() {
  const ctx = await getSessionContext();
  if (!ctx) return null;
  // Admin accounts with 2FA enabled must complete 2FA verification before session is active
  if (ctx.user.role === "ADMIN" && ctx.user.twoFactorEnabled && !ctx.mfaVerified) {
    return null;
  }
  return ctx.user;
}

export async function requireAdminSession(): Promise<
  | { ok: true; ctx: SessionContext }
  | { ok: false; response: NextResponse }
> {
  const ctx = await getSessionContext();
  if (!ctx || ctx.user.role !== "ADMIN") {
    return {
      ok: false,
      response: NextResponse.json({ error: "Forbidden" }, { status: 403 }),
    };
  }
  if (!ctx.user.twoFactorEnabled) {
    return {
      ok: false,
      response: NextResponse.json(
        {
          error: "Admin two-factor authentication setup is required",
          code: "ADMIN_2FA_SETUP_REQUIRED",
        },
        { status: 403 }
      ),
    };
  }
  if (!ctx.mfaVerified) {
    return {
      ok: false,
      response: NextResponse.json(
        {
          error: "Admin two-factor verification required",
          code: "ADMIN_2FA_REQUIRED",
        },
        { status: 403 }
      ),
    };
  }
  return { ok: true, ctx };
}

export function getMfaPendingTtlMs(): number {
  return MFA_PENDING_TTL_MS;
}

export function maskApiKey(key: string): string {
  if (key.length <= 12) return "••••••••";
  return `${key.slice(0, 8)}••••••••••${key.slice(-6)}`;
}
