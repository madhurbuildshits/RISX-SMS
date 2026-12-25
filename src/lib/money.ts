import { Prisma } from "@prisma/client";

/**
 * Exact monetary helpers using integer paise/cents (1 unit = 100 subunits)
 * to eliminate IEEE-754 floating-point arithmetic drift.
 */

export function decimalToNumber(val: unknown): number {
  if (typeof val === "number") {
    return Number.isFinite(val) ? round2(val) : 0;
  }
  if (val && typeof val === "object" && "toNumber" in val && typeof (val as Prisma.Decimal).toNumber === "function") {
    return round2((val as Prisma.Decimal).toNumber());
  }
  const n = Number(val);
  return Number.isFinite(n) ? round2(n) : 0;
}

export function round2(val: number): number {
  return Math.round((val + Number.EPSILON) * 100) / 100;
}

export function toPaise(val: unknown): number {
  const num = decimalToNumber(val);
  return Math.round(num * 100);
}

export function fromPaise(paise: number): number {
  return Math.round(paise) / 100;
}

export function toDecimal(paise: number): Prisma.Decimal {
  return new Prisma.Decimal((Math.round(paise) / 100).toFixed(2));
}

export function addPaise(aPaise: number, bPaise: number): number {
  return Math.round(aPaise) + Math.round(bPaise);
}

export function subPaise(aPaise: number, bPaise: number): number {
  return Math.round(aPaise) - Math.round(bPaise);
}

export function percentOfPaise(amountPaise: number, ratePercent: number): number {
  if (!Number.isFinite(amountPaise) || !Number.isFinite(ratePercent) || ratePercent <= 0) {
    return 0;
  }
  // Basis points (percent * 100) to avoid intermediate floats
  const bps = Math.round(ratePercent * 100);
  return Math.round((Math.round(amountPaise) * bps) / 10000);
}

export function formatPaiseInr(paise: number): string {
  return (Math.round(paise) / 100).toFixed(2);
}

export function isValidMoneyInput(
  raw: unknown,
  options: { minPaise?: number; maxPaise?: number } = {}
): { ok: true; paise: number; amount: number } | { ok: false; error: string } {
  const num = typeof raw === "number" ? raw : Number(raw);
  if (!Number.isFinite(num)) {
    return { ok: false, error: "Invalid monetary amount" };
  }
  const paise = Math.round(num * 100);
  if (Math.abs(num * 100 - paise) > 0.01) {
    return { ok: false, error: "Amount supports at most 2 decimal places" };
  }
  if (options.minPaise !== undefined && paise < options.minPaise) {
    return { ok: false, error: `Amount must be at least ₹${formatPaiseInr(options.minPaise)}` };
  }
  if (options.maxPaise !== undefined && paise > options.maxPaise) {
    return { ok: false, error: `Amount cannot exceed ₹${formatPaiseInr(options.maxPaise)}` };
  }
  return { ok: true, paise, amount: fromPaise(paise) };
}
