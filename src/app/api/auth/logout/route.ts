import { NextResponse } from "next/server";
import { clearSessionCookie, getSessionContext } from "@/lib/auth";
import { verifyCsrfRequest } from "@/lib/csrf";
import { logSecurityEvent } from "@/lib/audit";

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request);
  if (csrfErr) return csrfErr;

  const ctx = await getSessionContext();
  await clearSessionCookie();

  if (ctx) {
    await logSecurityEvent({
      action: "LOGOUT",
      status: "SUCCESS",
      actorUserId: ctx.user.id,
      request,
    });
  }

  return NextResponse.json({ ok: true });
}
