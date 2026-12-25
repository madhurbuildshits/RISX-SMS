import { NextResponse } from "next/server";

function normalizeOrigin(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    return new URL(raw).origin.toLowerCase();
  } catch {
    return null;
  }
}

export function getAllowedAppOrigins(request?: Request): Set<string> {
  const origins = new Set<string>();
  const envUrls = [
    process.env.APP_URL,
    process.env.NEXT_PUBLIC_APP_URL,
    process.env.NEXT_PUBLIC_CANONICAL_URL,
  ];
  for (const u of envUrls) {
    const o = normalizeOrigin(u);
    if (o) origins.add(o);
  }
  if (process.env.VERCEL_URL) {
    const o = normalizeOrigin(`https://${process.env.VERCEL_URL}`);
    if (o) origins.add(o);
  }
  if (process.env.VERCEL_BRANCH_URL) {
    const o = normalizeOrigin(`https://${process.env.VERCEL_BRANCH_URL}`);
    if (o) origins.add(o);
  }
  if (request) {
    const host = (request.headers.get("x-forwarded-host") || request.headers.get("host") || "")
      .split(",")[0]
      ?.trim()
      .toLowerCase();
    const proto = (request.headers.get("x-forwarded-proto") || "")
      .split(",")[0]
      ?.trim()
      .toLowerCase();
    if (host && /^[a-z0-9.-]+(:\d+)?$/.test(host)) {
      const scheme = proto === "http" || host.startsWith("localhost") || host.startsWith("127.0.0.1")
        ? proto || "http"
        : "https";
      origins.add(`${scheme}://${host}`);
    }
    try {
      origins.add(new URL(request.url).origin.toLowerCase());
    } catch {
      // ignore invalid request.url
    }
  }
  return origins;
}

export function getTrustedAppBaseUrl(fallbackOrigin?: string): string {
  const candidates = [
    process.env.APP_URL,
    process.env.NEXT_PUBLIC_APP_URL,
    process.env.NEXT_PUBLIC_CANONICAL_URL,
    process.env.VERCEL_URL ? `https://${process.env.VERCEL_URL}` : undefined,
    fallbackOrigin,
    "https://risxsms.vercel.app",
  ];
  for (const c of candidates) {
    if (!c) continue;
    try {
      const parsed = new URL(c.trim());
      if (parsed.protocol === "https:" || (process.env.NODE_ENV !== "production" && parsed.protocol === "http:")) {
        return parsed.origin;
      }
    } catch {
      // skip invalid
    }
  }
  return "https://risxsms.vercel.app";
}

export function verifyCsrfRequest(
  request: Request,
  options: { requireJsonContentType?: boolean } = {}
): NextResponse | null {
  const secFetchSite = (request.headers.get("sec-fetch-site") || "").toLowerCase();
  if (secFetchSite === "cross-site") {
    return NextResponse.json({ error: "Cross-site request blocked" }, { status: 403 });
  }

  const allowed = getAllowedAppOrigins(request);
  const origin = normalizeOrigin(request.headers.get("origin"));
  const referer = normalizeOrigin(request.headers.get("referer"));

  if (origin && !allowed.has(origin)) {
    return NextResponse.json({ error: "Invalid request origin" }, { status: 403 });
  }
  if (!origin && referer && !allowed.has(referer)) {
    return NextResponse.json({ error: "Invalid request referer" }, { status: 403 });
  }

  if (options.requireJsonContentType) {
    const contentType = (request.headers.get("content-type") || "").toLowerCase();
    if (!contentType.includes("application/json")) {
      return NextResponse.json({ error: "Content-Type must be application/json" }, { status: 415 });
    }
  }

  return null;
}

export async function readJsonBodyWithLimit<T = Record<string, unknown>>(
  request: Request,
  maxBytes = 65_536
): Promise<{ ok: true; data: T } | { ok: false; response: NextResponse }> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return {
        ok: false,
        response: NextResponse.json({ error: "Request body too large" }, { status: 413 }),
      };
    }
  }

  try {
    const raw = await request.text();
    if (Buffer.byteLength(raw, "utf8") > maxBytes) {
      return {
        ok: false,
        response: NextResponse.json({ error: "Request body too large" }, { status: 413 }),
      };
    }
    if (!raw.trim()) {
      return { ok: true, data: {} as T };
    }
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ok: false,
        response: NextResponse.json({ error: "Invalid JSON object payload" }, { status: 400 }),
      };
    }
    return { ok: true, data: parsed as T };
  } catch {
    return {
      ok: false,
      response: NextResponse.json({ error: "Malformed JSON payload" }, { status: 400 }),
    };
  }
}
