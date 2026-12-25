import { createHmac, randomBytes } from 'node:crypto';

const SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'stripe-signature',
  'x-hub-signature-256',
]);

const PHONE_REGEX = /^\+?[\d(][\d\-\s()]{6,}\d$/;
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SECRET_PATTERN = /(Bearer\s+[A-Za-z0-9._\-]{8,}|sk_[A-Za-z0-9_]{8,}|ghp_[A-Za-z0-9]{10,}|glpat-[A-Za-z0-9_\-]{10,}|eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)/g;
const ISO_DATE_REGEX = /^\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}(\.\d+)?Z?)?$/;
const NUMERIC_STR_REGEX = /^\d{13,}$/;

function isIdKeyName(keyName?: string): boolean {
  if (!keyName) return false;
  const lower = keyName.toLowerCase();
  return lower === 'id' || lower.endsWith('_seq') || lower.endsWith('_id');
}

function passesLuhn(digits: string): boolean {
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function isPhoneCandidate(value: string): boolean {
  if (!PHONE_REGEX.test(value)) return false;
  const hasSeparator = /[+\-\s()]/.test(value);
  const digits = value.replace(/\D/g, '');
  // Bare digit-only strings longer than 12 chars (e.g. 64-bit ledger_seq) are NOT phones.
  if (!hasSeparator && digits.length > 12) return false;
  return digits.length >= 7 && digits.length <= 15;
}

export function stripSensitiveHeaders(
  headers: Record<string, string | string[] | undefined>
): { sanitized: Record<string, string>; strippedKeys: string[] } {
  const sanitized: Record<string, string> = {};
  const strippedKeys: string[] = [];

  for (const [key, rawValue] of Object.entries(headers)) {
    if (rawValue === undefined) continue;
    if (SENSITIVE_HEADERS.has(key.toLowerCase())) {
      strippedKeys.push(key);
      continue;
    }
    sanitized[key] = Array.isArray(rawValue) ? rawValue.join(', ') : rawValue;
  }

  return { sanitized, strippedKeys };
}

export interface TokenizationResult<T = unknown> {
  value: T;
  redactedCount: number;
  strippedHeaders: string[];
}

export class PiiTokenizer {
  private readonly seedSalt: string;

  constructor(seedSalt?: string) {
    this.seedSalt = seedSalt ?? randomBytes(16).toString('hex');
  }

  private hmacHex(input: string, len: number): string {
    return createHmac('sha256', this.seedSalt).update(input).digest('hex').slice(0, len);
  }

  private tokenizePhone(phone: string): string {
    const hashDigits = BigInt('0x' + this.hmacHex(phone, 12)).toString();
    const digitPositions: number[] = [];
    const chars = phone.split('');
    for (let i = 0; i < chars.length; i++) {
      if (/\d/.test(chars[i]!)) {
        digitPositions.push(i);
      }
    }
    // Preserve leading digits and last 2 digits; deterministically replace middle 2 digits.
    const replaceStart = Math.max(1, digitPositions.length - 4);
    const replaceEnd = Math.max(replaceStart, digitPositions.length - 2);
    let cursor = 0;
    for (let p = replaceStart; p < replaceEnd; p++) {
      const idx = digitPositions[p]!;
      const replacement = hashDigits[cursor % hashDigits.length]!;
      // Ensure replacement actually differs when possible.
      chars[idx] = replacement === chars[idx] ? String((Number(replacement) + 3) % 10) : replacement;
      cursor++;
    }
    return chars.join('');
  }

  tokenizeString(value: string, keyName?: string): { value: string; redacted: boolean } {
    let redacted = false;
    let out = value;

    // Preserve numeric/sequence IDs (e.g. ledger_seq: "9007199254740993") untouched.
    if (isIdKeyName(keyName) && /^\d+$/.test(out)) {
      return { value: out, redacted: false };
    }

    const replacedSecret = out.replace(SECRET_PATTERN, '[REDACTED_SECRET]');
    if (replacedSecret !== out) {
      out = replacedSecret;
      redacted = true;
    }

    if (EMAIL_REGEX.test(out)) {
      return { value: `${this.hmacHex(out.toLowerCase(), 8)}@tokenized.invalid`, redacted: true };
    }

    if (isPhoneCandidate(out)) {
      return { value: this.tokenizePhone(out), redacted: true };
    }

    // Luhn PAN check (only when key is NOT an ID/sequence field).
    const compactDigits = out.replace(/[\s\-]/g, '');
    if (
      !isIdKeyName(keyName) &&
      /^\d{13,19}$/.test(compactDigits) &&
      passesLuhn(compactDigits)
    ) {
      return { value: '[REDACTED_PAN]', redacted: true };
    }

    return { value: out, redacted };
  }

  tokenizePayload<T>(payload: T): TokenizationResult<T> {
    let redactedCount = 0;

    const walk = (node: unknown, keyName?: string): unknown => {
      if (typeof node === 'string') {
        const res = this.tokenizeString(node, keyName);
        if (res.redacted) redactedCount++;
        return res.value;
      }
      if (Array.isArray(node)) {
        return node.map((item) => walk(item, keyName));
      }
      if (node !== null && typeof node === 'object') {
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(node)) {
          // Guard against __proto__ prototype tampering when cloning parsed JSON.
          if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
          Object.defineProperty(out, k, {
            value: walk(v, k),
            enumerable: true,
            configurable: true,
            writable: true,
          });
        }
        return out;
      }
      return node;
    };

    return {
      value: walk(payload) as T,
      redactedCount,
      strippedHeaders: [],
    };
  }

  stripValuesForLlm(payload: unknown): Record<string, string> {
    const out: Record<string, string> = {};

    const describe = (val: unknown, keyName?: string): string => {
      if (val === null) return 'null';
      if (typeof val === 'boolean') return 'boolean';
      if (typeof val === 'number') return Number.isInteger(val) ? 'number:integer' : 'number:decimal';
      if (Array.isArray(val)) return 'array';
      if (typeof val === 'object') return 'object';
      if (typeof val === 'string') {
        if (EMAIL_REGEX.test(val)) return 'string:email';
        if (isIdKeyName(keyName) && NUMERIC_STR_REGEX.test(val)) return 'string:numeric_str';
        if (isPhoneCandidate(val)) return 'string:e164_phone';
        if (ISO_DATE_REGEX.test(val)) return 'string:iso_date';
        if (NUMERIC_STR_REGEX.test(val)) return 'string:numeric_str';
        return 'string:text';
      }
      return 'unknown';
    };

    const walkDescribe = (node: Record<string, unknown>, prefix: string, depth: number) => {
      if (depth > 3) return;
      for (const [k, v] of Object.entries(node)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
        const fullKey = prefix ? `${prefix}.${k}` : k;
        if (v !== null && typeof v === 'object' && !Array.isArray(v) && depth < 3) {
          walkDescribe(v as Record<string, unknown>, fullKey, depth + 1);
        } else {
          out[fullKey] = describe(v, k);
        }
      }
    };

    if (payload !== null && typeof payload === 'object' && !Array.isArray(payload)) {
      walkDescribe(payload as Record<string, unknown>, '', 0);
    }

    return out;
  }
}
