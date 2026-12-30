// X3 -- signing-key lifecycle. Two-person signing protects the drafting act, not the key itself. This
// keyring lets verifiers reject a signature from a key that is revoked or past its valid-until, so a
// stolen signer key can be burned without redeploying every verifier. The key id is the SHA-256
// fingerprint already carried on signed artifacts. ASCII-only (workspace rule).
//
// The keyring file (<data dir>/keyring.json) is itself an operator-governed, access-controlled file;
// a future HSM/TPM backend plugs in behind isKeyValid without changing callers.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export type KeyringFile = {
  /** Fingerprints that must be rejected outright, with a reason for the audit trail. */
  revoked?: Record<string, string>;
  /** Per-fingerprint valid-until (ISO8601); a signature dated after this is rejected. */
  not_after?: Record<string, string>;
};

export type KeyVerdict = { valid: boolean; reason?: string };

export class Keyring {
  private revoked: Record<string, string>;
  private notAfter: Record<string, string>;

  constructor(file: KeyringFile = {}) {
    this.revoked = file.revoked ?? {};
    this.notAfter = file.not_after ?? {};
  }

  static load(dataDir: string): Keyring {
    const f = join(dataDir, "keyring.json");
    if (!existsSync(f)) return new Keyring();
    try {
      return new Keyring(JSON.parse(readFileSync(f, "utf8")) as KeyringFile);
    } catch {
      // A malformed keyring fails closed: every key is treated as revoked until it is fixed.
      const k = new Keyring();
      k.revoked = { "*": "keyring.json is unreadable: treating all keys as revoked" };
      return k;
    }
  }

  // signedAt: the ISO timestamp the artifact claims it was signed at (checked against not_after).
  isKeyValid(fingerprint: string, signedAt?: string): KeyVerdict {
    if (this.revoked["*"]) return { valid: false, reason: this.revoked["*"] };
    if (this.revoked[fingerprint]) return { valid: false, reason: `key revoked: ${this.revoked[fingerprint]}` };
    const until = this.notAfter[fingerprint];
    if (until && signedAt && signedAt > until) {
      return { valid: false, reason: `key past not_after (${until})` };
    }
    return { valid: true };
  }

  revoke(fingerprint: string, reason: string, dataDir: string): void {
    this.revoked[fingerprint] = reason;
    writeFileSync(join(dataDir, "keyring.json"), JSON.stringify({ revoked: this.revoked, not_after: this.notAfter }, null, 2), { mode: 0o600 });
  }
}
