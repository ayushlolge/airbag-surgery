import { isIP } from 'node:net';
import type { AirbagPolicy } from './types.js';

export interface SsrfCheckResult {
  allowed: boolean;
  reason?: 'invalid_url' | 'scheme_blocked' | 'origin_not_allowlisted' | 'private_ip_blocked';
  normalizedOrigin?: string;
}

function parseIpv4MappedIpv6(ip: string): string | null {
  const lower = ip.toLowerCase();
  if (lower.startsWith('::ffff:')) {
    const suffix = lower.slice('::ffff:'.length);
    if (isIP(suffix) === 4) return suffix;
    const hextets = suffix.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (!hextets) return null;
    const hi = parseInt(hextets[1]!, 16);
    const lo = parseInt(hextets[2]!, 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  // Handle expanded IPv4-mapped IPv6 forms (e.g. 0:0:0:0:0:ffff:7f00:1 or 0:0:0:0:0:ffff:127.0.0.1)
  const expanded = lower.match(/^(?:0{1,4}:){5}ffff:(.+)$/);
  if (!expanded) return null;
  const tail = expanded[1]!;
  if (isIP(tail) === 4) return tail;
  const hextets = tail.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (!hextets) return null;
  const hi = parseInt(hextets[1]!, 16);
  const lo = parseInt(hextets[2]!, 16);
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (normalized === 'localhost' || normalized === '127.0.0.1' || normalized === '::1' || normalized.startsWith('127.')) {
    return true;
  }
  const mappedV4 = parseIpv4MappedIpv6(normalized);
  return mappedV4 !== null && mappedV4.startsWith('127.');
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const clean = ip.replace(/^\[|\]$/g, '').toLowerCase();
  const family = isIP(clean);
  if (family === 4) {
    const parts = clean.split('.').map(Number);
    const [a = -1, b = -1] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast (224.0.0.0/4) & reserved (240.0.0.0/4)
    return false;
  }
  if (family === 6) {
    // Normalize fully expanded loopback (0:0:0:0:0:0:0:1) & unspecified (0:0:0:0:0:0:0:0)
    if (clean === '::1' || clean === '::' || /^(?:0{1,4}:){7}0{0,3}[01]$/.test(clean)) return true;
    if (clean.startsWith('fe80:') || clean.startsWith('fc') || clean.startsWith('fd')) return true;
    const mappedV4 = parseIpv4MappedIpv6(clean);
    if (mappedV4 !== null) {
      return isPrivateOrReservedIp(mappedV4);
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
