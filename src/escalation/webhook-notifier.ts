import { isPrivateOrReservedIp } from '../policy/ssrf.js';

export interface AlertWebhookOptions {
  webhookUrl: string;
  timeoutMs?: number;
  allowLoopbackForTest?: boolean;
  fetchImpl?: typeof fetch;
}

export interface AlertWebhookPayload {
  issueNumber: number;
  title: string;
  severity: 'WARNING' | 'CRITICAL';
  endpointKey: string;
  reason: string;
  url: string;
}

/**
 * Validate outbound alert webhook URL against SSRF rules (requires https: unless
 * explicitly allowlisted for loopback testing; rejects private/RFC1918/link-local IPs).
 */
export function validateAlertWebhookUrl(
  rawUrl: string,
  allowLoopbackForTest = false
): { allowed: true; url: string } | { allowed: false; reason: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: 'Invalid webhook URL' };
  }

  const bareHost = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const isLoopback = bareHost === '127.0.0.1' || bareHost === 'localhost' || bareHost === '::1';

  if (parsed.protocol !== 'https:') {
    if (!(parsed.protocol === 'http:' && isLoopback && allowLoopbackForTest)) {
      return { allowed: false, reason: 'Alert webhook URL must use https:' };
    }
  }

  if (isPrivateOrReservedIp(bareHost) && !(isLoopback && allowLoopbackForTest)) {
    return { allowed: false, reason: `Alert webhook target IP is private/reserved: ${bareHost}` };
  }

  return { allowed: true, url: parsed.toString() };
}

export async function sendAlertWebhook(
  options: AlertWebhookOptions,
  payload: AlertWebhookPayload
): Promise<{ sent: boolean; reason?: string }> {
  const check = validateAlertWebhookUrl(options.webhookUrl, options.allowLoopbackForTest);
  if (!check.allowed) {
    return { sent: false, reason: check.reason };
  }

  const fetchImpl = options.fetchImpl ?? fetch;
  try {
    const res = await fetchImpl(check.url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: `[Airbag ${payload.severity}] #${payload.issueNumber} ${payload.title}\nEndpoint: ${payload.endpointKey}\nReason: ${payload.reason}\nLink: ${payload.url}`,
        issue: payload,
      }),
      signal: AbortSignal.timeout(options.timeoutMs ?? 5000),
      redirect: 'manual',
    });
    if (!res.ok) {
      return { sent: false, reason: `Webhook responded HTTP ${res.status}` };
    }
    return { sent: true };
  } catch (err) {
    return { sent: false, reason: err instanceof Error ? err.message : String(err) };
  }
}
