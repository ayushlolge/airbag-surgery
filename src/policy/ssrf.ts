import { isIP } from 'node:net';
import type { AirbagPolicy } from './types.js';

export interface SsrfCheckResult {
  allowed: boolean;
  reason?: 'invalid_url' | 'scheme_blocked' | 'origin_not_allowlisted' | 'private_ip_blocked';
  normalizedOrigin?: string;
}

function parseNonCanonicalIpv4(input: string): string | null {
  const s = input.trim();
  if (!s || /[^0-9a-fxA-FX.]/.test(s)) return null;
  const parts = s.split('.');
  if (parts.length < 1 || parts.length > 4) return null;

  const parsePart = (p: string): number | null => {
    if (!p) return null;
    if (/^0[xX][0-9a-fA-F]+$/.test(p)) return parseInt(p.slice(2), 16);
    if (/^0[0-7]+$/.test(p)) return parseInt(p, 8);
    if (/^\d+$/.test(p)) return Number(p);
    return null;
  };

  const nums: number[] = [];
  for (const p of parts) {
    const n = parsePart(p);
    if (n === null || !Number.isFinite(n) || n < 0) return null;
    nums.push(n);
  }
  const hasNonCanonical = parts.length < 4 || parts.some((p) => /^0[xX]/.test(p) || /^0\d/.test(p));
  if (!hasNonCanonical) return null;

  let value = 0;
  if (nums.length === 1) {
    if (nums[0]! > 0xffffffff) return null;
    value = nums[0]!;
  } else {
    for (let i = 0; i < nums.length - 1; i++) {
      if (nums[i]! > 0xff) return null;
    }
    const lastBits = 8 * (5 - nums.length);
    const lastMax = lastBits === 32 ? 0xffffffff : (1 << lastBits) - 1;
    if (nums[nums.length - 1]! > lastMax) return null;
    value = nums[nums.length - 1]!;
    for (let i = 0; i < nums.length - 1; i++) {
      value += nums[i]! * 2 ** (8 * (3 - i));
    }
  }
  const a = Math.floor(value / 16777216) & 0xff;
  const b = Math.floor(value / 65536) & 0xff;
  const c = Math.floor(value / 256) & 0xff;
  const d = Math.floor(value) & 0xff;
  return `${a}.${b}.${c}.${d}`;
}

function expandIpv6Hextets(ip: string): number[] | null {
  const withoutZone = ip.toLowerCase().split('%')[0]!;
  let work = withoutZone;
  // Convert trailing dotted-quad IPv4 suffix into two hextets.
  const lastColon = work.lastIndexOf(':');
  if (lastColon !== -1) {
    const tail = work.slice(lastColon + 1);
    if (tail.includes('.')) {
      const v4 = isIP(tail) === 4 ? tail : parseNonCanonicalIpv4(tail);
      if (!v4) return null;
      const [a = 0, b = 0, c = 0, d = 0] = v4.split('.').map(Number);
      const hi = ((a << 8) | b).toString(16);
      const lo = ((c << 8) | d).toString(16);
      work = `${work.slice(0, lastColon + 1)}${hi}:${lo}`;
    }
  }
  const halves = work.split('::');
  if (halves.length > 2) return null;
  const parseGroup = (g: string): number[] | null => {
    if (!g) return [];
    const segs = g.split(':');
    const out: number[] = [];
    for (const seg of segs) {
      if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
      out.push(parseInt(seg, 16));
    }
    return out;
  };
  const left = parseGroup(halves[0]!);
  if (!left) return null;
  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parseGroup(halves[1]!);
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function parseIpv4MappedIpv6(ip: string): string | null {
  const hextets = expandIpv6Hextets(ip);
  if (!hextets) return null;
  const firstFiveZero = hextets[0] === 0 && hextets[1] === 0 && hextets[2] === 0 && hextets[3] === 0 && hextets[4] === 0;
  if (firstFiveZero && hextets[5] === 0xffff) {
    const hi = hextets[6]!;
    const lo = hextets[7]!;
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return null;
}

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0]!;
  if (normalized === 'localhost' || normalized === '127.0.0.1' || normalized === '::1' || normalized.startsWith('127.')) {
    return true;
  }
  const mappedV4 = parseIpv4MappedIpv6(normalized);
  if (mappedV4 !== null && mappedV4.startsWith('127.')) return true;
  const nonCanon = parseNonCanonicalIpv4(normalized);
  if (nonCanon !== null && nonCanon.startsWith('127.')) return true;
  const hextets = expandIpv6Hextets(normalized);
  if (hextets && hextets.slice(0, 7).every((h) => h === 0) && hextets[7] === 1) return true;
  return false;
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const clean = ip.replace(/^\[|\]$/g, '').toLowerCase().split('%')[0]!;
  const nonCanonV4 = parseNonCanonicalIpv4(clean);
  if (nonCanonV4 !== null) {
    return isPrivateOrReservedIp(nonCanonV4);
  }
  const family = isIP(clean);
  if (family === 4) {
    const parts = clean.split('.').map(Number);
    const [a = -1, b = -1, c = -1] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1 (RFC 5737)
    if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking (RFC 2544)
    if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2 (RFC 5737)
    if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3 (RFC 5737)
    if (a >= 224) return true; // multicast (224.0.0.0/4) & reserved (240.0.0.0/4)
    return false;
  }
  if (family === 6) {
    const h = expandIpv6Hextets(clean);
    if (!h) return false;
    const isUnspecified = h.every((x) => x === 0);
    const isLoopback = h.slice(0, 7).every((x) => x === 0) && h[7] === 1;
    if (isUnspecified || isLoopback) return true;
    // Link-local fe80::/10, unique local fc00::/7, multicast ff00::/8
    if ((h[0]! & 0xffc0) === 0xfe80) return true;
    if ((h[0]! & 0xfe00) === 0xfc00) return true;
    if ((h[0]! & 0xff00) === 0xff00) return true;
    // NAT64 64:ff9b::/96, 6to4 2002::/16, Documentation 2001:db8::/32
    if (h[0] === 0x0064 && h[1] === 0xff9b) return true;
    if (h[0] === 0x2002) return true;
    if (h[0] === 0x2001 && h[1] === 0x0db8) return true;
    // IPv4-mapped (::ffff:a.b.c.d) & deprecated IPv4-compatible (::a.b.c.d)
    const firstFiveZero = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0;
    if (firstFiveZero && (h[5] === 0xffff || h[5] === 0)) {
      const hi = h[6]!;
      const lo = h[7]!;
      const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isPrivateOrReservedIp(v4);
    }
    return false;
  }
  return false;
}

export function checkUpstreamUrlAllowed(
  policy: AirbagPolicy,
  targetUrl: string,
  options?: { allowLoopbackFromAllowlist?: boolean }
): SsrfCheckResult {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return { allowed: false, reason: 'invalid_url' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { allowed: false, reason: 'scheme_blocked' };
  }

  // Reject credentialed URLs (e.g. http://user:pass@host) — origin check alone strips userinfo.
  if (parsed.username !== '' || parsed.password !== '') {
    return { allowed: false, reason: 'invalid_url' };
  }

  const origin = parsed.origin;
  const inAllowlist = policy.upstream_allowlist.includes(origin);
  if (!inAllowlist) {
    const bareHost = parsed.hostname.replace(/^\[|\]$/g, '');
    if (isIP(bareHost) !== 0 && isPrivateOrReservedIp(bareHost)) {
      return { allowed: false, reason: 'private_ip_blocked' };
    }
    return { allowed: false, reason: 'origin_not_allowlisted' };
  }

  const bareHost = parsed.hostname.replace(/^\[|\]$/g, '');
  if (isLoopbackHost(bareHost)) {
    if (options?.allowLoopbackFromAllowlist === true) {
      return { allowed: true, normalizedOrigin: origin };
    }
    return { allowed: false, reason: 'private_ip_blocked' };
  }

  if (isIP(bareHost) !== 0 && isPrivateOrReservedIp(bareHost)) {
    return { allowed: false, reason: 'private_ip_blocked' };
  }

  return { allowed: true, normalizedOrigin: origin };
}
