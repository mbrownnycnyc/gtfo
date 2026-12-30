// Ed25519 signing for fence approvals and feed authentication (same scheme as ANTEX/ARTREKHA).
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export type FenceApproval = { fence_id: string; client: string; action: string; approver: string; signed_at: string };
export type SignedFenceApproval = FenceApproval & { signature: string; key_fingerprint: string };

function canonical(obj: Record<string, unknown>): string {
  return JSON.stringify(obj, Object.keys(obj).sort());
}

export class Signer {
  readonly publicKeyPem: string;
  readonly fingerprint: string;
  private readonly priv: KeyObject;
  /** X2: when set and it returns false, signing fails closed (clock is untrustworthy). */
  clockGuard?: () => boolean;
  /** X3: when set and it returns false, signing fails closed (this key is revoked/expired). */
  keyGuard?: () => boolean;

  constructor(keysDir?: string) {
    const privPath = keysDir ? join(keysDir, "gtfo-signing.pem") : "";
    if (keysDir && existsSync(privPath)) {
      this.priv = createPrivateKey(readFileSync(privPath, "utf8"));
    } else {
      this.priv = generateKeyPairSync("ed25519").privateKey;
      if (keysDir) {
        mkdirSync(keysDir, { recursive: true });
        writeFileSync(privPath, this.priv.export({ type: "pkcs8", format: "pem" }).toString(), { mode: 0o600 });
      }
    }
    this.publicKeyPem = createPublicKey(this.priv).export({ type: "spki", format: "pem" }).toString();
    if (keysDir) writeFileSync(join(keysDir, "gtfo-public.pem"), this.publicKeyPem);
    this.fingerprint = createHash("sha256").update(this.publicKeyPem).digest("hex").slice(0, 16);
  }

  private guard(): void {
    if (this.clockGuard && !this.clockGuard()) {
      throw new Error("refusing to sign: clock is unhealthy (X2 fail-closed)");
    }
    if (this.keyGuard && !this.keyGuard()) {
      throw new Error("refusing to sign: signing key is revoked or expired (X3 fail-closed)");
    }
  }

  sign(payload: Record<string, unknown>): string {
    this.guard();
    return sign(null, Buffer.from(canonical(payload)), this.priv).toString("base64");
  }

  signFeed(content: string): string {
    this.guard();
    return sign(null, Buffer.from(content), this.priv).toString("base64");
  }

  signBase64Url(payload: Record<string, unknown>): string {
    this.guard();
    return sign(null, Buffer.from(canonical(payload)), this.priv).toString("base64url");
  }
}

export function verifySignature(payload: Record<string, unknown>, signature: string, publicKeyPem: string): boolean {
  try {
    return verify(null, Buffer.from(canonical(payload)), createPublicKey(publicKeyPem), Buffer.from(signature, "base64"));
  } catch {
    return false;
  }
}

export function verifyBase64Url(payload: Record<string, unknown>, signature: string, publicKeyPem: string): boolean {
  try {
    return verify(null, Buffer.from(canonical(payload)), createPublicKey(publicKeyPem), Buffer.from(signature, "base64url"));
  } catch {
    return false;
  }
}

export function verifyFeedSignature(content: string, signature: string, publicKeyPem: string): boolean {
  try {
    return verify(null, Buffer.from(content), createPublicKey(publicKeyPem), Buffer.from(signature, "base64"));
  } catch {
    return false;
  }
}

export function sodOk(drafter: string, approver: string): boolean {
  return drafter.trim().toLowerCase() !== approver.trim().toLowerCase();
}

// X3: verify a signed fence approval against both the signature and the keyring (revocation +
// not_after). Keyring is optional so existing call sites keep their behavior.
export function verifyFenceApproval(
  approval: SignedFenceApproval,
  publicKeyPem: string,
  keyring?: { isKeyValid(fingerprint: string, signedAt?: string): { valid: boolean; reason?: string } },
): { ok: boolean; reason?: string } {
  if (keyring) {
    const v = keyring.isKeyValid(approval.key_fingerprint, approval.signed_at);
    if (!v.valid) return { ok: false, reason: v.reason };
  }
  const { signature, key_fingerprint, ...payload } = approval;
  return verifySignature(payload, signature, publicKeyPem)
    ? { ok: true }
    : { ok: false, reason: "signature does not verify" };
}
