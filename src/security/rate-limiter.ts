export interface RateLimitDecision {
  allowed: boolean;
  remaining: number;
  retryAfterSec: number;
}

export interface SlidingWindowRateLimiterOptions {
  maxRequests: number;
  windowMs: number;
  maxKeys?: number;
}

/**
 * Bounded in-memory sliding-window rate limiter (zero dependencies).
 * Caps tracked keys to prevent memory exhaustion under spoofed client IP floods.
 * Note: For multi-instance horizontal deployments, replace with a shared Redis limiter.
 */
export class SlidingWindowRateLimiter {
  private readonly maxRequests: number;
  private readonly windowMs: number;
  private readonly maxKeys: number;
  private readonly hits = new Map<string, number[]>();

  constructor(options: SlidingWindowRateLimiterOptions) {
    this.maxRequests = Math.max(1, options.maxRequests);
    this.windowMs = Math.max(1000, options.windowMs);
    this.maxKeys = Math.max(10, options.maxKeys ?? 10_000);
  }

  check(key: string, nowMs = Date.now()): RateLimitDecision {
    const cutoff = nowMs - this.windowMs;
    const existing = (this.hits.get(key) ?? []).filter((ts) => ts > cutoff);

    if (existing.length >= this.maxRequests) {
      const oldest = existing[0]!;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000));
      this.hits.set(key, existing);
      return { allowed: false, remaining: 0, retryAfterSec };
    }

    if (!this.hits.has(key) && this.hits.size >= this.maxKeys) {
      const oldestKey = this.hits.keys().next().value;
      if (oldestKey !== undefined) this.hits.delete(oldestKey);
    }

    existing.push(nowMs);
    this.hits.set(key, existing);
    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - existing.length),
      retryAfterSec: 0,
    };
  }

  getTrackedKeyCount(): number {
    return this.hits.size;
  }

  reset(): void {
    this.hits.clear();
  }
}
