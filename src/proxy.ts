import { NextRequest, NextResponse } from "next/server";
import { getSecurityHeaders } from "@/lib/security-headers";
import { verifyCsrfRequest } from "@/lib/csrf";

const SENSITIVE_NO_STORE_PREFIXES = [
  "/dashboard",
  "/admin",
  "/login",
  "/register",
  "/forgot-password",
  "/reset-password",
  "/stubs",
  "/api/auth",
  "/api/admin",
  "/api/orders",
  "/api/wallet",
  "/api/settings",
  "/api/affiliate",
  "/api/dashboard",
  "/api/telegram",
  "/api/deposits",
  "/api/health",
];

const CSRF_EXEMPT_PREFIXES = [
  "/api/telegram/webhook",
  "/api/telegram/poll-orders",
  "/api/deposits/verify-fampay",
  "/stubs/handler_api.php",
];

export function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const method = request.method.toUpperCase();

  // Enforce CSRF same-origin check for browser state-changing API requests
  if (
    pathname.startsWith("/api/") &&
    ["POST", "PUT", "PATCH", "DELETE"].includes(method) &&
    !CSRF_EXEMPT_PREFIXES.some((p) => pathname.startsWith(p))
  ) {
    const csrfErr = verifyCsrfRequest(request);
    if (csrfErr) {
      return csrfErr;
    }
  }

  const response = NextResponse.next();

  for (const h of getSecurityHeaders(process.env.NODE_ENV === "development")) {
    response.headers.set(h.key, h.value);
  }

  if (SENSITIVE_NO_STORE_PREFIXES.some((p) => pathname.startsWith(p))) {
    response.headers.set(
      "Cache-Control",
      "private, no-store, no-cache, must-revalidate, max-age=0"
    );
    response.headers.set("Pragma", "no-cache");
  }

  return response;
}

export const config = {
  matcher: [
    {
      source: "/((?!_next/static|_next/image|favicon.ico).*)",
    },
  ],
};
