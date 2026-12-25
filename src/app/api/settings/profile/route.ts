import { NextResponse } from "next/server";
import { getSessionUser } from "@/lib/auth";
import { readJsonBodyWithLimit, verifyCsrfRequest } from "@/lib/csrf";
import { prisma } from "@/lib/prisma";

export async function PATCH(request: Request) {
  const csrfErr = verifyCsrfRequest(request, { requireJsonContentType: true });
  if (csrfErr) return csrfErr;

  const user = await getSessionUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const bodyRes = await readJsonBodyWithLimit<Record<string, unknown>>(request, 8192);
  if (!bodyRes.ok) return bodyRes.response;
  const body = bodyRes.data;

  const data: Record<string, unknown> = {};

  if (typeof body.currency === "string" && ["INR", "USD", "EUR"].includes(body.currency)) {
    data.currency = body.currency;
  }
  if (typeof body.soundOnCode === "boolean") data.soundOnCode = body.soundOnCode;
  if (typeof body.soundOnNumber === "boolean") data.soundOnNumber = body.soundOnNumber;
  if (typeof body.emailNotifications === "boolean") {
    data.emailNotifications = body.emailNotifications;
  }
  if (typeof body.name === "string") {
    const cleanName = body.name.trim();
    if (cleanName.length < 2 || cleanName.length > 80) {
      return NextResponse.json({ error: "Name must be 2–80 characters" }, { status: 400 });
    }
    data.name = cleanName;
  }
  if (typeof body.telegramUsername === "string") {
    const rawTg = body.telegramUsername.trim();
    if (rawTg) {
      const normalized = rawTg.startsWith("@") ? rawTg : `@${rawTg}`;
      if (!/^@[a-zA-Z0-9_]{3,32}$/.test(normalized)) {
        return NextResponse.json({ error: "Invalid Telegram username" }, { status: 400 });
      }
      data.telegramUsername = normalized;
    } else {
      data.telegramUsername = null;
    }
  }

  const updated = await prisma.user.update({
    where: { id: user.id },
    data,
    select: {
      currency: true,
      soundOnCode: true,
      soundOnNumber: true,
      emailNotifications: true,
      name: true,
      telegramUsername: true,
    },
  });

  return NextResponse.json({ user: updated });
}
