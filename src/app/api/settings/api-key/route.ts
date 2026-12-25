import { NextResponse } from "next/server";
import { generateApiKey, getSessionUser } from "@/lib/auth";
import { verifyCsrfRequest } from "@/lib/csrf";
import { prisma } from "@/lib/prisma";
import {
  consumeRateLimit,
  getClientIp,
  rateLimitExceededResponse,
} from "@/lib/rate-limit";
import { logSecurityEvent } from "@/lib/audit";

export async function POST(request: Request) {
  const csrfErr = verifyCsrfRequest(request);
  if (csrfErr) return csrfErr;

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const ip = getClientIp(request);
  const rl = await consumeRateLimit(`apikey:regen:${user.id}:${ip}`, 5, 10 * 60 * 1000);
  if (!rl.allowed) return rateLimitExceededResponse(rl);

  const apiKey = generateApiKey();
  await prisma.user.update({
    where: { id: user.id },
    data: { apiKey },
  });

  await logSecurityEvent({
    action: "API_KEY_REGENERATED",
    status: "SUCCESS",
    actorUserId: user.id,
    request,
  });

  return NextResponse.json({ apiKey });
}
