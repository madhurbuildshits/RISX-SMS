import { prisma } from "./prisma";
import { getClientIp } from "./rate-limit";

const REDACTED_KEYS = new Set([
  "password",
  "currentpassword",
  "newpassword",
  "temporarypassword",
  "token",
  "rawtoken",
  "reseturl",
  "otp",
  "code",
  "totpcode",
  "secret",
  "apikey",
  "webhooksecret",
  "upstreamapikey",
  "telegrambottoken",
  "telegramwebhooksecret",
  "authorization",
  "cookie",
]);

export function sanitizeAuditMetadata(input: unknown, depth = 0): unknown {
  if (depth > 4) return "[truncated]";
  if (input === null || input === undefined) return input;
  if (typeof input === "string") {
    return input.length > 256 ? `${input.slice(0, 256)}...` : input;
  }
  if (typeof input === "number" || typeof input === "boolean") {
    return input;
  }
  if (Array.isArray(input)) {
    return input.map((item) => sanitizeAuditMetadata(item, depth + 1)).slice(0, 20);
  }
  if (typeof input === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
      if (REDACTED_KEYS.has(k.toLowerCase())) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = sanitizeAuditMetadata(v, depth + 1);
      }
    }
    return out;
  }
  return String(input);
}

export async function logSecurityEvent(params: {
  action: string;
  status: "SUCCESS" | "FAILURE" | "BLOCKED";
  actorUserId?: string | null;
  targetUserId?: string | null;
  request?: Request;
  ipAddress?: string | null;
  userAgent?: string | null;
  metadata?: Record<string, unknown>;
}): Promise<void> {
  try {
    const ipAddress =
      params.ipAddress ?? (params.request ? getClientIp(params.request) : null);
    const rawUa =
      params.userAgent ?? params.request?.headers.get("user-agent") ?? null;
    const userAgent = rawUa ? rawUa.slice(0, 256) : null;

    const cleanMeta = sanitizeAuditMetadata(params.metadata || {});
    const metadataJson = JSON.stringify(cleanMeta).slice(0, 2000);

    await prisma.securityAuditLog.create({
      data: {
        action: params.action.slice(0, 100),
        status: params.status,
        actorUserId: params.actorUserId || null,
        targetUserId: params.targetUserId || null,
        ipAddress: ipAddress ? ipAddress.slice(0, 64) : null,
        userAgent,
        metadataJson,
      },
    });
  } catch (err) {
    console.error("Failed to write security audit log:", err instanceof Error ? err.message : "unknown");
  }
}
