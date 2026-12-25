import { NextResponse, connection } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET() {
  await connection();
  try {
    await prisma.$queryRaw`SELECT 1`;
    return NextResponse.json(
      { ok: true, database: "connected" },
      { headers: { "Cache-Control": "private, no-store" } }
    );
  } catch (err) {
    console.error("Health check error:", err instanceof Error ? err.message : "unknown");
    return NextResponse.json(
      {
        ok: false,
        database: "disconnected",
      },
      { status: 500, headers: { "Cache-Control": "private, no-store" } }
    );
  }
}
