import { NextRequest, NextResponse } from "next/server";
import { fetchServiceCountryOffers } from "@/lib/sastasms";
import {
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";

export async function GET(request: NextRequest) {
  const service = (request.nextUrl.searchParams.get("service") || "tg").trim();
  if (!/^[a-zA-Z0-9_-]{1,32}$/.test(service)) {
    return NextResponse.json({ error: "Invalid service code" }, { status: 400 });
  }
  const refresh = request.nextUrl.searchParams.get("refresh") === "1";
  if (refresh) {
    const ip = getClientIp(request);
    const rl = await consumeRateLimit(`catalog:refresh:${ip}`, 10, 60 * 1000);
    if (!rl.allowed) return rateLimitExceededResponse(rl);
  }

  const res = await fetchServiceCountryOffers(service, refresh);

  return NextResponse.json(res, {
    headers: {
      "Cache-Control":
        refresh || res.error
          ? "private, no-store"
          : "public, s-maxage=30, stale-while-revalidate=120",
    },
  });
}
