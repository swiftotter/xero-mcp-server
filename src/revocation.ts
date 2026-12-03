/**
 * Per-user token revocation: a "not before" time an operator writes to Secret
 * Manager as `<prefix><sub>` (README > Revoking a user). Every token we issued
 * before that time is refused, on `/token` refresh and on every `/mcp` request.
 *
 * Our tokens are stateless HS256 JWTs (1 h access, 30-day refresh), so without
 * this the only way to cut someone off was to rotate the signing key, which signs
 * everyone out. This cuts off one user and nobody else.
 *
 * Answers are cached for at most `ttlMs` (60 s), so a revocation takes effect
 * within a minute and Secret Manager sees at most one read per user per minute.
 *
 * Failure policy:
 *  - The secret does not exist (NOT_FOUND): not revoked. That is the normal case.
 *  - Any other error (permission, outage, a disabled version, a value that is
 *    not a time): we cannot tell, so the caller refuses. Not cached, so the next
 *    request asks again.
 */

/** The subset of SecretManagerServiceClient this needs, so tests can stub it. */
export type SecretVersionReader = {
  accessSecretVersion: (req: { name: string }) => Promise<
    [{ payload?: { data?: Buffer | Uint8Array | string | null } | null }, ...unknown[]]
  >;
};

export type RevocationCheckerConfig = {
  secretManager: SecretVersionReader;
  projectId: string;
  /** e.g. `mcp-revoke-xero-` or `mcp-revoke-xero-ro-`. */
  prefix: string;
  /** Cache lifetime; capped at 60 s. */
  ttlMs?: number;
  /** Injectable clock for tests. */
  now?: () => number;
};

export type RevocationVerdict = "ok" | "revoked";

/** Thrown when the revocation status cannot be determined. Callers fail closed. */
export class RevocationUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RevocationUnavailableError";
  }
}

const MAX_TTL_MS = 60_000;
const MAX_CACHE_ENTRIES = 2_000;
const GRPC_NOT_FOUND = 5;

type CacheEntry = { notBeforeSec: number | null; fetchedAt: number };

/**
 * Parse an operator-written "not before": an ISO 8601 time, or a Unix epoch in
 * seconds (or milliseconds, if it is too large to be seconds). Returns seconds.
 */
export function parseNotBefore(raw: string): number {
  const text = raw.trim();
  if (/^\d+(\.\d+)?$/.test(text)) {
    const n = Number(text);
    // 1e11 seconds is the year 5138; anything that large is milliseconds.
    return Math.floor(n > 1e11 ? n / 1000 : n);
  }
  // Require a date, so a stray word can't parse as something unexpected.
  if (/^\d{4}-\d{2}-\d{2}/.test(text)) {
    const ms = Date.parse(text);
    if (Number.isFinite(ms)) return Math.floor(ms / 1000);
  }
  throw new RevocationUnavailableError(
    "revocation secret does not hold an ISO time or a Unix epoch",
  );
}

function isNotFound(err: unknown): boolean {
  const e = err as { code?: unknown; message?: unknown };
  if (e?.code === GRPC_NOT_FOUND) return true;
  return typeof e?.message === "string" && /^5 NOT_FOUND/.test(e.message);
}

export class RevocationChecker {
  private readonly cache = new Map<string, CacheEntry>();
  private readonly inFlight = new Map<string, Promise<number | null>>();
  private readonly ttlMs: number;
  private readonly now: () => number;

  constructor(private readonly config: RevocationCheckerConfig) {
    this.ttlMs = Math.min(config.ttlMs ?? MAX_TTL_MS, MAX_TTL_MS);
    this.now = config.now ?? Date.now;
  }

  /** The user's "not before" in Unix seconds, or null when none is set. */
  async notBefore(sub: string): Promise<number | null> {
    const cached = this.cache.get(sub);
    if (cached && this.now() - cached.fetchedAt < this.ttlMs) {
      return cached.notBeforeSec;
    }
    const pending = this.inFlight.get(sub);
    if (pending) return pending;
    const lookup = this.fetch(sub).finally(() => this.inFlight.delete(sub));
    this.inFlight.set(sub, lookup);
    return lookup;
  }

  /**
   * "revoked" when the token was issued before the user's "not before" time.
   * Throws RevocationUnavailableError when that cannot be determined.
   */
  async check(sub: string, iatSec: unknown): Promise<RevocationVerdict> {
    if (typeof iatSec !== "number" || !Number.isFinite(iatSec)) {
      // We always issue iat; a token without one is not ours to trust.
      return "revoked";
    }
    const nb = await this.notBefore(sub);
    if (nb === null) return "ok";
    return iatSec < nb ? "revoked" : "ok";
  }

  private async fetch(sub: string): Promise<number | null> {
    const name = `projects/${this.config.projectId}/secrets/${this.config.prefix}${sub}/versions/latest`;
    let notBeforeSec: number | null;
    try {
      const [version] = await this.config.secretManager.accessSecretVersion({ name });
      const data = version?.payload?.data;
      if (data === undefined || data === null) {
        throw new RevocationUnavailableError("revocation secret version has no payload");
      }
      const text =
        typeof data === "string" ? data : Buffer.from(data as Uint8Array).toString("utf8");
      notBeforeSec = parseNotBefore(text);
    } catch (err) {
      if (isNotFound(err)) {
        notBeforeSec = null;
      } else if (err instanceof RevocationUnavailableError) {
        throw err;
      } else {
        // Status only; the client library's message can carry request details.
        const code = (err as { code?: unknown })?.code;
        throw new RevocationUnavailableError(
          `could not read the revocation secret (code ${String(code ?? "unknown")})`,
        );
      }
    }
    this.remember(sub, notBeforeSec);
    return notBeforeSec;
  }

  private remember(sub: string, notBeforeSec: number | null): void {
    if (this.cache.size >= MAX_CACHE_ENTRIES && !this.cache.has(sub)) {
      // Drop the oldest insertion. Map iteration is insertion order.
      const oldest = this.cache.keys().next().value;
      if (oldest !== undefined) this.cache.delete(oldest);
    }
    this.cache.delete(sub);
    this.cache.set(sub, { notBeforeSec, fetchedAt: this.now() });
  }
}
