import crypto from "crypto";

const KNOWN_WEAK_SECRETS = new Set([
  "replace-with-random-64-hex-string",
  "risx-sms-dev-secret-change-in-production-32chars",
  "risxsms-dev-otp-secret",
  "changeme",
  "secret",
  "development",
]);

const MIN_SECRET_LENGTH = 32;

export function getAuthSecret(): string {
  const secret = (process.env.AUTH_SECRET || "").trim();
  if (!secret || secret.length < MIN_SECRET_LENGTH || KNOWN_WEAK_SECRETS.has(secret)) {
    throw new Error(
      "AUTH_SECRET environment variable is missing or weak. Set a random secret of at least 32 characters."
    );
  }
  return secret;
}

export function getOtpHmacSecret(): string {
  const base = getAuthSecret();
  return crypto
    .createHmac("sha256", base)
    .update("risx-sms:signup-otp:v1")
    .digest("hex");
}

function getConfigEncryptionKey(): Buffer {
  const explicit = (process.env.CONFIG_ENCRYPTION_KEY || "").trim();
  if (explicit) {
    if (explicit.length < 32 || KNOWN_WEAK_SECRETS.has(explicit)) {
      throw new Error("CONFIG_ENCRYPTION_KEY must be at least 32 characters.");
    }
    return crypto.createHash("sha256").update(`config-key:${explicit}`).digest();
  }
  const authSecret = getAuthSecret();
  return crypto
    .createHmac("sha256", authSecret)
    .update("risx-sms:config-encryption:v1")
    .digest();
}

const ENC_PREFIX = "enc:v1:";

export function encryptSecretValue(plaintext: string): string {
  if (!plaintext) return "";
  if (plaintext.startsWith(ENC_PREFIX)) return plaintext;
  const key = getConfigEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${ENC_PREFIX}${iv.toString("base64url")}.${tag.toString("base64url")}.${encrypted.toString("base64url")}`;
}

export function decryptSecretValue(stored: string | null | undefined): string {
  if (!stored) return "";
  if (!stored.startsWith(ENC_PREFIX)) {
    return stored;
  }
  try {
    const rest = stored.slice(ENC_PREFIX.length);
    const [ivB64, tagB64, dataB64] = rest.split(".");
    if (!ivB64 || !tagB64 || !dataB64) return "";
    const key = getConfigEncryptionKey();
    const iv = Buffer.from(ivB64, "base64url");
    const tag = Buffer.from(tagB64, "base64url");
    const data = Buffer.from(dataB64, "base64url");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
  } catch {
    return "";
  }
}

export function timingSafeEqualStrings(a: string, b: string): boolean {
  const hashA = crypto.createHash("sha256").update(a).digest();
  const hashB = crypto.createHash("sha256").update(b).digest();
  return crypto.timingSafeEqual(hashA, hashB) && a.length === b.length;
}
