import { lookup as dnsLookupDefault } from 'node:dns/promises';
import { isIP } from 'node:net';
import { isPrivateOrReservedIp } from '../policy/ssrf.js';

export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string }>>;

export interface AlertWebhookOptions {
  webhookUrl: string;
  timeoutMs?: number;
  allowLoopbackForTest?: boolean;
  fetchImpl?: typeof fetch;
  dnsLookup?: DnsLookupFn;
}

export interface AlertWebhookPayload {
  issueNumber: number;
  title: string;
  severity: 'WARNING' | 'CRITICAL';
  endpointKey: string;
  reason: string;
  url: string;
}

function isLoopbackHostname(bareHost: string): boolean {
  return (
    bareHost === '127.0.0.1' ||
    bareHost === 'localhost' ||
    bareHost.endsWith('.localhost') ||
    bareHost === 'ip6-localhost' ||
    bareHost === '::1'
  );
}

/**
 * Validate outbound alert webhook URL synchronously against SSRF rules:
 * - requires https: (unless explicit loopback test opt-in)
 * - rejects credentialed URLs (user:pass@)
 * - strips trailing dots and rejects localhost / *.localhost / ip6-localhost
 * - rejects private/RFC1918/link-local/metadata IP literals
 */
export function validateAlertWebhookUrl(
  rawUrl: string,
  allowLoopbackForTest = false
): { allowed: true; url: string; bareHost: string } | { allowed: false; reason: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: 'Invalid webhook URL' };
  }

  if (parsed.username !== '' || parsed.password !== '') {
    return { allowed: false, reason: 'Alert webhook URL must not contain embedded credentials' };
  }

  const bareHost = parsed.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '').toLowerCase();
  if (!bareHost) {
    return { allowed: false, reason: 'Alert webhook URL missing hostname' };
  }

  const isLoopback = isLoopbackHostname(bareHost);

  if (parsed.protocol !== 'https:') {
    if (!(parsed.protocol === 'http:' && isLoopback && allowLoopbackForTest)) {
      return { allowed: false, reason: 'Alert webhook URL must use https:' };
    }
  }

  if (isLoopback && !allowLoopbackForTest) {
    return { allowed: false, reason: `Alert webhook loopback hostname is blocked: ${bareHost}` };
  }

  if (isIP(bareHost) !== 0 && isPrivateOrReservedIp(bareHost) && !(isLoopback && allowLoopbackForTest)) {
    return { allowed: false, reason: `Alert webhook target IP is private/reserved: ${bareHost}` };
  }

  return { allowed: true, url: parsed.toString(), bareHost };
}

export async function validateAlertWebhookUrlWithDns(
  rawUrl: string,
  options?: { allowLoopbackForTest?: boolean; dnsLookup?: DnsLookupFn }
): Promise<{ allowed: true; url: string } | { allowed: false; reason: string }> {
  const allowLoopback = options?.allowLoopbackForTest ?? false;
  const syncCheck = validateAlertWebhookUrl(rawUrl, allowLoopback);
  if (!syncCheck.allowed) return syncCheck;

  const { bareHost, url } = syncCheck;
  if (isIP(bareHost) !== 0 || (isLoopbackHostname(bareHost) && allowLoopback)) {
    return { allowed: true, url };
  }

  const lookupFn = options?.dnsLookup ?? ((h: string) => dnsLookupDefault(h, { all: true }));
  let records: Array<{ address: string }>;
  try {
    records = await lookupFn(bareHost);
  } catch (err) {
    return {
      allowed: false,
      reason: `Alert webhook DNS lookup failed for ${bareHost}: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  if (records.length === 0) {
    return { allowed: false, reason: `Alert webhook DNS lookup returned no addresses for ${bareHost}` };
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      return {
        allowed: false,
        reason: `Alert webhook hostname ${bareHost} resolves to private/reserved IP ${rec.address}`,
      };
    }
  }
  return { allowed: true, url };
}

function escapeWebhookText(text: string): string {
  return text
    .replace(/[\r\n]+/g, ' ')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/@([A-Za-z0-9_\-]+)/g, '@\u200b$1')
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, '$1 ($2)');
}

export async function sendAlertWebhook(
  options: AlertWebhookOptions,
  payload: AlertWebhookPayload
): Promise<{ sent: boolean; reason?: string }> {
  // Always run full DNS resolution check for live fetches or when dnsLookup is explicitly supplied.
  const check =
    options.fetchImpl && !options.dnsLookup
      ? validateAlertWebhookUrl(options.webhookUrl, options.allowLoopbackForTest)
      : await validateAlertWebhookUrlWithDns(options.webhookUrl, {
          allowLoopbackForTest: options.allowLoopbackForTest,
          dnsLookup: options.dnsLookup,
        });
  if (!check.allowed) {
    return { sent: false, reason: check.reason };
  }

  const fetchImpl = options.fetchImpl ?? fetch;
  const safeTitle = escapeWebhookText(payload.title);
  const safeEndpoint = escapeWebhookText(payload.endpointKey);
  const safeReason = escapeWebhookText(payload.reason);
  const safeUrl = escapeWebhookText(payload.url);
  try {
    const res = await fetchImpl(check.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: `[Airbag ${payload.severity}] #${payload.issueNumber} ${safeTitle}\nEndpoint: ${safeEndpoint}\nReason: ${safeReason}\nLink: ${safeUrl}`,
        issue: payload,
      }),
      signal: AbortSignal.timeout(options.timeoutMs ?? 5000),
      redirect: 'manual',
    });
    await res.body?.cancel().catch(() => undefined);
    if (!res.ok) {
      return { sent: false, reason: `Webhook responded HTTP ${res.status}` };
    }
    return { sent: true };
  } catch (err) {
    return { sent: false, reason: err instanceof Error ? err.message : String(err) };
  }
}
