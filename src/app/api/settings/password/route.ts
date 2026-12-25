import { NextResponse } from "next/server";
import {
  getSessionContext,
  getSessionUser,
  hashPassword,
  revokeAllUserSessions,
  rotateSessionCookie,
  verifyPassword,
} from "@/lib/auth";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import { validatePasswordStrength } from "@/lib/password";
import { prisma } from "@/lib/prisma";
import {
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";
import { logSecurityEvent } from "@/lib/audit";

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const ctx = await getSessionContext();
  const user = await getSessionUser();
  if (!user || !ctx) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const ip = getClientIp(request);
  const rl = await consumeRateLimit(`pw-change:${user.id}:${ip}`, 8, 15 * 60 * 1000);
  if (!rl.allowed) return rateLimitExceededResponse(rl);

  const bodyRes = await readJsonBodyWithLimit<{
    currentPassword?: unknown;
    newPassword?: unknown;
  }>(request, 8192);
  if (!bodyRes.ok) return bodyRes.response;

  const currentPassword = String(bodyRes.data.currentPassword || "");
  const newPassword = String(bodyRes.data.newPassword || "");

  const pwCheck = validatePasswordStrength(newPassword, {
    email: user.email,
    name: user.name,
  });
  if (!pwCheck.ok) {
    return NextResponse.json({ error: pwCheck.error }, { status: 400 });
  }

  const fullUser = await prisma.user.findUnique({
    where: { id: user.id },
    select: { passwordHash: true },
  });
  if (!fullUser || !(await verifyPassword(currentPassword, fullUser.passwordHash))) {
    await logSecurityEvent({
      action: "PASSWORD_CHANGE_FAILED",
      status: "FAILURE",
      actorUserId: user.id,
      request,
    });
    return NextResponse.json({ error: "Current password is incorrect" }, { status: 400 });
  }

  const now = new Date();
  const newHash = await hashPassword(newPassword);

  await prisma.user.update({
    where: { id: user.id },
    data: { passwordHash: newHash, passwordUpdatedAt: now },
  });

  // Invalidate all other sessions and rotate the current session token
  await revokeAllUserSessions(user.id, ctx.sessionId);
  await rotateSessionCookie(ctx.sessionId, { mfaVerified: ctx.mfaVerified });

  await logSecurityEvent({
    action: "PASSWORD_CHANGED",
    status: "SUCCESS",
    actorUserId: user.id,
    request,
  });

  return NextResponse.json({ ok: true });
}
