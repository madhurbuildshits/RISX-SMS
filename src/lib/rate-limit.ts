import { NextResponse } from "next/server";
import { prisma } from "./prisma";

interface MemoryEntry {
  count: number;
  resetAt: number;
}

const memoryStore = new Map<string, MemoryEntry>();
let lastPruneAt = Date.now();

function pruneMemoryStore(now: number) {
  if (now - lastPruneAt < 60_000) return;
  lastPruneAt = now;
  for (const [k, v] of memoryStore.entries()) {
    if (now >= v.resetAt) memoryStore.delete(k);
  }
}

export function getClientIp(request: Request): string {
  const vercelIp = request.headers.get("x-vercel-forwarded-for");
  if (vercelIp) {
    const first = vercelIp.split(",")[0]?.trim();
    if (first) return first;
  }
  const realIp = request.headers.get("x-real-ip")?.trim();
  if (realIp) return realIp;
  const forwarded = request.headers.get("x-forwarded-for");
  if (forwarded) {
    const first = forwarded.split(",")[0]?.trim();
    if (first) return first;
  }
  return "unknown";
}

function getRedisRestConfig(): { url: string; token: string } | null {
  const url = (
    process.env.UPSTASH_REDIS_REST_URL ||
    process.env.KV_REST_API_URL ||
    ""
  )
    .trim()
    .replace(/\/+$/, "");
  const token = (
    process.env.UPSTASH_REDIS_REST_TOKEN ||
    process.env.KV_REST_API_TOKEN ||
    ""
  ).trim();
  if (!url || !token) return null;
  return { url, token };
}

export function isRedisRateLimitConfigured(): boolean {
  return getRedisRestConfig() !== null;
}

async function redisPipeline(commands: Array<Array<string | number>>): Promise<unknown[] | null> {
  const cfg = getRedisRestConfig();
  if (!cfg) return null;

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    const res = await fetch(`${cfg.url}/pipeline`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${cfg.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(commands),
      cache: "no-store",
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) return null;
    const json = (await res.json()) as Array<{ result?: unknown; error?: string }>;
    if (!Array.isArray(json)) return null;
    return json.map((item) => item.result);
  } catch {
    return null;
  }
}

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
  backend: "redis" | "postgres" | "memory";
}

function memoryConsume(key: string, limit: number, windowMs: number): RateLimitResult {
  const now = Date.now();
  pruneMemoryStore(now);
  const existing = memoryStore.get(key);
  if (!existing || now >= existing.resetAt) {
    memoryStore.set(key, { count: 1, resetAt: now + windowMs });
    return {
      allowed: true,
      limit,
      remaining: Math.max(0, limit - 1),
      retryAfterSeconds: 0,
      backend: "memory",
    };
  }
  existing.count += 1;
  if (existing.count > limit) {
    const retryAfterSeconds = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
    return {
      allowed: false,
      limit,
      remaining: 0,
      retryAfterSeconds,
      backend: "memory",
    };
  }
  return {
    allowed: true,
    limit,
    remaining: Math.max(0, limit - existing.count),
    retryAfterSeconds: 0,
    backend: "memory",
  };
}

function memoryPeek(key: string, limit: number): RateLimitResult {
  const now = Date.now();
  const existing = memoryStore.get(key);
  if (!existing || now >= existing.resetAt) {
    return { allowed: true, limit, remaining: limit, retryAfterSeconds: 0, backend: "memory" };
  }
  if (existing.count >= limit) {
    return {
      allowed: false,
      limit,
      remaining: 0,
      retryAfterSeconds: Math.max(1, Math.ceil((existing.resetAt - now) / 1000)),
      backend: "memory",
    };
  }
  return {
    allowed: true,
    limit,
    remaining: Math.max(0, limit - existing.count),
    retryAfterSeconds: 0,
    backend: "memory",
  };
}

export async function consumeRateLimit(
  key: string,
  limit: number,
  windowMs: number
): Promise<RateLimitResult> {
  const scopedKey = `rl:${key}`;

  // 1. Distributed Upstash / Vercel KV Redis REST backend
  const redisCfg = getRedisRestConfig();
  if (redisCfg) {
    const res = await redisPipeline([
      ["INCR", scopedKey],
      ["PTTL", scopedKey],
    ]);
    if (res && typeof res[0] === "number") {
      const count = res[0];
      let ttlMs = typeof res[1] === "number" ? res[1] : -1;
      if (count === 1 || ttlMs < 0) {
        await redisPipeline([["PEXPIRE", scopedKey, windowMs]]);
        ttlMs = windowMs;
      }
      const allowed = count <= limit;
      return {
        allowed,
        limit,
        remaining: Math.max(0, limit - count),
        retryAfterSeconds: allowed ? 0 : Math.max(1, Math.ceil(ttlMs / 1000)),
        backend: "redis",
      };
    }
  }

  // 2. Distributed PostgreSQL fallback for multi-instance serverless when Redis is unconfigured
  try {
    const nextResetAt = new Date(Date.now() + windowMs);
    const rows = await prisma.$queryRaw<Array<{ count: number; resetAt: Date }>>`
      INSERT INTO "RateLimitBucket" ("key", "count", "resetAt")
      VALUES (${scopedKey}, 1, ${nextResetAt})
      ON CONFLICT ("key") DO UPDATE SET
        "count" = CASE
          WHEN "RateLimitBucket"."resetAt" <= NOW() THEN 1
          ELSE "RateLimitBucket"."count" + 1
        END,
        "resetAt" = CASE
          WHEN "RateLimitBucket"."resetAt" <= NOW() THEN ${nextResetAt}
          ELSE "RateLimitBucket"."resetAt"
        END
      RETURNING "count", "resetAt"
    `;
    const row = rows[0];
    if (row) {
      const allowed = row.count <= limit;
      const ttlMs = Math.max(1000, new Date(row.resetAt).getTime() - Date.now());
      return {
        allowed,
        limit,
        remaining: Math.max(0, limit - row.count),
        retryAfterSeconds: allowed ? 0 : Math.max(1, Math.ceil(ttlMs / 1000)),
        backend: "postgres",
      };
    }
  } catch {
    // Fall back to process memory in offline/unit-test environments without DB
  }

  return memoryConsume(scopedKey, limit, windowMs);
}

export async function peekRateLimit(
  key: string,
  limit: number
): Promise<RateLimitResult> {
  const scopedKey = `rl:${key}`;

  if (getRedisRestConfig()) {
    const res = await redisPipeline([
      ["GET", scopedKey],
      ["PTTL", scopedKey],
    ]);
    if (res) {
      const count = res[0] ? Number(res[0]) || 0 : 0;
      const ttlMs = typeof res[1] === "number" && res[1] > 0 ? res[1] : 60_000;
      const allowed = count < limit;
      return {
        allowed,
        limit,
        remaining: Math.max(0, limit - count),
        retryAfterSeconds: allowed ? 0 : Math.max(1, Math.ceil(ttlMs / 1000)),
        backend: "redis",
      };
    }
  }

  try {
    const bucket = await prisma.rateLimitBucket.findUnique({
      where: { key: scopedKey },
    });
    if (!bucket || bucket.resetAt.getTime() <= Date.now()) {
      return { allowed: true, limit, remaining: limit, retryAfterSeconds: 0, backend: "postgres" };
    }
    const allowed = bucket.count < limit;
    const ttlMs = Math.max(1000, bucket.resetAt.getTime() - Date.now());
    return {
      allowed,
      limit,
      remaining: Math.max(0, limit - bucket.count),
      retryAfterSeconds: allowed ? 0 : Math.max(1, Math.ceil(ttlMs / 1000)),
      backend: "postgres",
    };
  } catch {
    // Fall back to memory
  }

  return memoryPeek(scopedKey, limit);
}

export async function clearRateLimit(key: string): Promise<void> {
  const scopedKey = `rl:${key}`;
  memoryStore.delete(scopedKey);

  if (getRedisRestConfig()) {
    await redisPipeline([["DEL", scopedKey]]);
  }

  await prisma.rateLimitBucket
    .deleteMany({ where: { key: scopedKey } })
    .catch(() => {});
}

export function rateLimitExceededResponse(
  result: RateLimitResult,
  message?: string
): NextResponse {
  return NextResponse.json(
    {
      error:
        message ||
        `Too many requests. Please try again in ${result.retryAfterSeconds}s`,
      retryAfterSeconds: result.retryAfterSeconds,
    },
    {
      status: 429,
      headers: {
        "Retry-After": String(result.retryAfterSeconds),
        "X-RateLimit-Limit": String(result.limit),
        "X-RateLimit-Remaining": "0",
        "Cache-Control": "private, no-store",
      },
    }
  );
}
