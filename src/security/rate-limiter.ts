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
 * Prunes expired keys first and refreshes LRU order so spoofed newcomers cannot
 * evict actively rate-limited offenders.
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

  private pruneExpired(cutoff: number): void {
    for (const [k, arr] of this.hits.entries()) {
      const alive = arr.filter((ts) => ts > cutoff);
      if (alive.length === 0) this.hits.delete(k);
      else if (alive.length !== arr.length) this.hits.set(k, alive);
    }
  }

  check(key: string, nowMs = Date.now()): RateLimitDecision {
    const cutoff = nowMs - this.windowMs;
    const existing = (this.hits.get(key) ?? []).filter((ts) => ts > cutoff);

    if (existing.length >= this.maxRequests) {
      const oldest = existing[0]!;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000));
      // Refresh LRU position so active blocked keys aren't evicted by spoofed newcomers.
      this.hits.delete(key);
      this.hits.set(key, existing);
      return { allowed: false, remaining: 0, retryAfterSec };
    }

    if (!this.hits.has(key) && this.hits.size >= this.maxKeys) {
      this.pruneExpired(cutoff);
      if (this.hits.size >= this.maxKeys) {
        const oldestKey = this.hits.keys().next().value;
        if (oldestKey !== undefined) this.hits.delete(oldestKey);
      }
    }

    existing.push(nowMs);
    this.hits.delete(key);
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
