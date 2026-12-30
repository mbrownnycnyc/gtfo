// X2 -- time integrity as a TCB input. Scope/fence TTLs and Ed25519 valid-until windows all assume a
// trustworthy clock; nothing else here treats NTP as part of the trusted base. This guard tracks the
// wall clock against a monotonic reference and reports "unhealthy" on a backward jump or excess skew,
// so the signer and TTL math can fail closed rather than trust a lie. ASCII-only (workspace rule).

export type ClockHealthOptions = {
  /** Largest tolerated drift between wall delta and monotonic delta per observation. */
  maxSkewMs?: number;
  /** Treat any backward wall-clock step larger than this as unhealthy. */
  maxBackstepMs?: number;
  now?: () => number; // wall clock, ms
  mono?: () => number; // monotonic clock, ms (performance.now by default)
};

export type ClockStatus = { healthy: boolean; reason?: string; skewMs: number; lastWall: number };

export class ClockHealth {
  private readonly maxSkewMs: number;
  private readonly maxBackstepMs: number;
  private readonly now: () => number;
  private readonly mono: () => number;
  private lastWall: number;
  private lastMono: number;
  private unhealthy: string | null = null;
  private skewMs = 0;

  constructor(o: ClockHealthOptions = {}) {
    this.maxSkewMs = o.maxSkewMs ?? 5000;
    this.maxBackstepMs = o.maxBackstepMs ?? 1000;
    this.now = o.now ?? Date.now;
    this.mono = o.mono ?? (() => performance.now());
    this.lastWall = this.now();
    this.lastMono = this.mono();
  }

  // Call before any time-sensitive decision. Latches unhealthy until reset() so a transient attack is
  // not papered over by the next good reading.
  check(): ClockStatus {
    const wall = this.now();
    const mono = this.mono();
    const wallDelta = wall - this.lastWall;
    const monoDelta = mono - this.lastMono;
    this.skewMs = Math.abs(wallDelta - monoDelta);
    if (wallDelta < -this.maxBackstepMs) {
      this.unhealthy = `clock stepped backward ${Math.round(-wallDelta)}ms`;
    } else if (monoDelta >= 0 && this.skewMs > this.maxSkewMs) {
      this.unhealthy = `wall/monotonic skew ${Math.round(this.skewMs)}ms exceeds ${this.maxSkewMs}ms`;
    }
    this.lastWall = wall;
    this.lastMono = mono;
    return { healthy: this.unhealthy === null, reason: this.unhealthy ?? undefined, skewMs: this.skewMs, lastWall: wall };
  }

  healthy(): boolean { return this.check().healthy; }

  // Clears a latched fault after an operator has confirmed time is trustworthy again.
  reset(): void {
    this.unhealthy = null;
    this.lastWall = this.now();
    this.lastMono = this.mono();
  }
}

// Shared process-wide guard, used by the signer/TTL paths when security.time.requireHealthy is set.
export const clockHealth = new ClockHealth();
