import dns from "dns/promises";
import https from "https";
import net from "net";

function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    result = ((result << 8) | n) >>> 0;
  }
  return result;
}

function inCidrV4(ipUint32: number, baseStr: string, prefixLen: number): boolean {
  const base = parseIpv4ToUint32(baseStr);
  if (base === null) return true;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipUint32 & mask) === (base & mask);
}

export function isPrivateOrReservedIpv4(ip: string): boolean {
  const num = parseIpv4ToUint32(ip);
  if (num === null) return true;
  const blockedCidrs: Array<[string, number]> = [
    ["0.0.0.0", 8],
    ["10.0.0.0", 8],
    ["100.64.0.0", 10],
    ["127.0.0.0", 8],
    ["169.254.0.0", 16],
    ["172.16.0.0", 12],
    ["192.0.0.0", 24],
    ["192.0.2.0", 24],
    ["192.88.99.0", 24],
    ["192.168.0.0", 16],
    ["198.18.0.0", 15],
    ["198.51.100.0", 24],
    ["203.0.113.0", 24],
    ["224.0.0.0", 4],
    ["240.0.0.0", 4],
  ];
  return blockedCidrs.some(([base, prefix]) => inCidrV4(num, base, prefix));
}

function expandIpv6ToHextets(rawIp: string): number[] | null {
  const ip = rawIp.split("%")[0].toLowerCase();
  const halves = ip.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4ToUint32(tok);
        if (v4 === null) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  if (halves.length === 1) {
    const groups = parseSide(halves[0]);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSide(halves[0]);
  const right = parseSide(halves[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function hextetsToIpv4(hi: number, lo: number): string {
  return `${(hi >>> 8) & 0xff}.${hi & 0xff}.${(lo >>> 8) & 0xff}.${lo & 0xff}`;
}

export function isPrivateOrReservedIpv6(ip: string): boolean {
  const h = expandIpv6ToHextets(ip);
  if (!h) return true;

  const allZero = h.every((x) => x === 0);
  if (allZero) return true; // ::

  // ::1
  if (h.slice(0, 7).every((x) => x === 0) && h[7] === 1) return true;

  // ::ffff:0:0/96 (IPv4-mapped) or ::/96 (IPv4-compatible)
  if (
    h[0] === 0 &&
    h[1] === 0 &&
    h[2] === 0 &&
    h[3] === 0 &&
    h[4] === 0 &&
    (h[5] === 0xffff || h[5] === 0)
  ) {
    return isPrivateOrReservedIpv4(hextetsToIpv4(h[6], h[7]));
  }

  // 64:ff9b::/96 or 64:ff9b:1::/48 (NAT64)
  if (h[0] === 0x0064 && h[1] === 0xff9b && (h[2] === 0 || h[2] === 1)) {
    return isPrivateOrReservedIpv4(hextetsToIpv4(h[6], h[7]));
  }

  // 2002::/16 (6to4 embedded IPv4)
  if (h[0] === 0x2002) {
    return isPrivateOrReservedIpv4(hextetsToIpv4(h[1], h[2]));
  }

  // 100::/64 (discard)
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;

  // 2001:db8::/32 (documentation)
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true;

  // fc00::/7 (Unique local address)
  if ((h[0] & 0xfe00) === 0xfc00) return true;

  // fe80::/10 (Link-local)
  if ((h[0] & 0xffc0) === 0xfe80) return true;

  // fec0::/10 (Deprecated site-local)
  if ((h[0] & 0xffc0) === 0xfec0) return true;

  // ff00::/8 (Multicast)
  if ((h[0] & 0xff00) === 0xff00) return true;

  return false;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const cleaned = ip.replace(/^\[|\]$/g, "").split("%")[0];
  const version = net.isIP(cleaned);
  if (version === 4) return isPrivateOrReservedIpv4(cleaned);
  if (version === 6) return isPrivateOrReservedIpv6(cleaned);
  return true;
}

export function isValidPublicHttpsUrlSync(rawUrl: string): { valid: boolean; reason?: string } {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:") {
      return { valid: false, reason: "URL must use https://" };
    }
    if (parsed.username || parsed.password) {
      return { valid: false, reason: "Credentials in URL are not allowed" };
    }
    if (parsed.port && parsed.port !== "443") {
      return { valid: false, reason: "Only standard HTTPS port 443 is allowed" };
    }

    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (!host) {
      return { valid: false, reason: "Hostname is required" };
    }
    if (
      host === "localhost" ||
      host.endsWith(".localhost") ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      host.endsWith(".arpa") ||
      host.endsWith(".lan") ||
      host.endsWith(".home")
    ) {
      return { valid: false, reason: "Private or local hostnames are not allowed" };
    }

    if (net.isIP(host) !== 0 && isPrivateOrReservedIp(host)) {
      return { valid: false, reason: "Private, loopback, or reserved IP addresses are not allowed" };
    }

    return { valid: true };
  } catch {
    return { valid: false, reason: "Invalid URL format" };
  }
}

export async function resolveAndValidatePublicHttpsUrl(rawUrl: string): Promise<
  | { ok: true; url: URL; pinnedIp: string; pinnedFamily: 4 | 6 }
  | { ok: false; reason: string }
> {
  const syncCheck = isValidPublicHttpsUrlSync(rawUrl);
  if (!syncCheck.valid) {
    return { ok: false, reason: syncCheck.reason || "Invalid URL" };
  }

  const parsed = new URL(rawUrl);
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  const literalType = net.isIP(host);
  if (literalType === 4 || literalType === 6) {
    if (isPrivateOrReservedIp(host)) {
      return { ok: false, reason: "Private or reserved IP address blocked" };
    }
    return { ok: true, url: parsed, pinnedIp: host, pinnedFamily: literalType };
  }

  try {
    const records = await dns.lookup(host, { all: true, verbatim: true });
    if (!records || records.length === 0) {
      return { ok: false, reason: "Hostname could not be resolved" };
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return { ok: false, reason: "Resolved IP address belongs to a restricted/private range" };
      }
    }
    const primary = records[0];
    return {
      ok: true,
      url: parsed,
      pinnedIp: primary.address,
      pinnedFamily: primary.family === 6 ? 6 : 4,
    };
  } catch {
    return { ok: false, reason: "DNS resolution failed for URL host" };
  }
}

export async function postJsonToPinnedHttpsUrl(params: {
  url: URL;
  pinnedIp: string;
  pinnedFamily: 4 | 6;
  headers: Record<string, string>;
  body: string;
  timeoutMs?: number;
  maxResponseBytes?: number;
}): Promise<{ statusCode: number; bodySnippet: string }> {
  const timeoutMs = params.timeoutMs ?? 8000;
  const maxResponseBytes = params.maxResponseBytes ?? 8192;
  const targetHost = params.url.hostname.replace(/^\[|\]$/g, "");

  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        protocol: "https:",
        hostname: targetHost,
        port: 443,
        path: `${params.url.pathname}${params.url.search}`,
        method: "POST",
        headers: {
          ...params.headers,
          Host: params.url.host,
          "Content-Length": String(Buffer.byteLength(params.body, "utf8")),
        },
        servername: net.isIP(targetHost) ? undefined : targetHost,
        rejectUnauthorized: true,
        timeout: timeoutMs,
        lookup: (_hostname, _options, callback) => {
          callback(null, params.pinnedIp, params.pinnedFamily);
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer) => {
          if (total < maxResponseBytes) {
            const remaining = maxResponseBytes - total;
            chunks.push(chunk.subarray(0, remaining));
            total += Math.min(chunk.length, remaining);
          }
          if (total >= maxResponseBytes) {
            res.destroy();
          }
        });
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            bodySnippet: Buffer.concat(chunks).toString("utf8"),
          });
        });
        res.on("close", () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            bodySnippet: Buffer.concat(chunks).toString("utf8"),
          });
        });
        res.on("error", (err) => reject(err));
      }
    );

    req.on("timeout", () => {
      req.destroy(new Error("Webhook request timed out"));
    });
    req.on("error", (err) => reject(err));
    req.write(params.body);
    req.end();
  });
}
