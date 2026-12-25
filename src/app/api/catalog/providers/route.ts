import { NextRequest, NextResponse } from "next/server";
import { fetchUpstreamProviders } from "@/lib/sastasms";

export async function GET(request: NextRequest) {
  const service = (request.nextUrl.searchParams.get("service") || "").trim();
  const country = (request.nextUrl.searchParams.get("country") || "").trim();

  if (!service || !country) {
    return NextResponse.json(
      { error: "service and country parameters are required" },
      { status: 400 }
    );
  }
  if (!/^[a-zA-Z0-9_-]{1,32}$/.test(service) || !/^[a-zA-Z0-9_-]{1,16}$/.test(country)) {
    return NextResponse.json(
      { error: "Invalid service or country parameter" },
      { status: 400 }
    );
  }

  const res = await fetchUpstreamProviders(service, country);
  if (!res.ok) {
    return NextResponse.json(
      { error: res.error, code: res.code },
      { status: 400, headers: { "Cache-Control": "private, no-store" } }
    );
  }
  return NextResponse.json(res, {
    headers: {
      "Cache-Control": "public, s-maxage=20, stale-while-revalidate=60",
    },
  });
}
