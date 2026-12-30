// Local RBAC accounts & sessions for GTFO console (Obsidian Command contract shared with ANTEX).
// Roles: viewer < operator < approver < admin. Passwords hashed with scrypt.
import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

export type Role = "viewer" | "operator" | "approver" | "admin";
export type UserRecord = {
  username: string;
  role: Role;
  salt: string;
  hash: string;
  created_at: string;
  created_by?: string;
};
export type Session = { username: string; role: Role; expires: number };
export const RANK: Record<Role, number> = { viewer: 0, operator: 1, approver: 2, admin: 3 };

export class AuthError extends Error {
  readonly status: number;
  constructor(status: number, msg: string) {
    super(msg);
    this.status = status;
  }
}

const eq = (a: string, b: string): boolean => {
  const x = createHash("sha256").update(a).digest();
  const y = createHash("sha256").update(b).digest();
  return timingSafeEqual(x, y);
};

const hashPw = (pw: string, salt: string): string => scryptSync(pw, salt, 32).toString("hex");

function writeAtomic(path: string, data: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path + ".tmp", data, { mode: 0o600 });
  renameSync(path + ".tmp", path);
}

export class Accounts {
  private users: UserRecord[] = [];
  private readonly sessions = new Map<string, Session>();
  private readonly path: string;
  private readonly now: () => number;

  constructor(path: string, now: () => number = Date.now) {
    this.path = path;
    this.now = now;
    if (existsSync(path)) {
      const parsed = JSON.parse(readFileSync(path, "utf8"));
      if (!Array.isArray(parsed)) throw new Error(`${path} is not a JSON array`);
      this.users = parsed;
    }
  }

  get count(): number { return this.users.length; }

  list() {
    return this.users.map(({ username, role, created_at, created_by }) => ({
      username,
      role,
      created_at,
      created_by,
    }));
  }

  private persist(): void {
    writeAtomic(this.path, JSON.stringify(this.users, null, 1));
  }

  private endSessions(username: string): void {
    for (const [t, s] of this.sessions) {
      if (s.username === username) this.sessions.delete(t);
    }
  }

  private lastAdmin(u: UserRecord): boolean {
    return u.role === "admin" && this.users.filter((x) => x.role === "admin").length === 1;
  }

  create(username: string, password: string, role: Role, createdBy = "bootstrap"): void {
    if (!/^[a-z][a-z0-9._-]{1,31}$/.test(username)) {
      throw new AuthError(400, "username: lowercase letters, digits, . _ - (2-32)");
    }
    if (password.length < 12) {
      throw new AuthError(400, "password must be at least 12 characters");
    }
    if (!(role in RANK)) {
      throw new AuthError(400, "role must be viewer|operator|approver|admin");
    }
    if (this.users.some((u) => u.username === username)) {
      throw new AuthError(409, "user exists");
    }
    const salt = randomBytes(16).toString("hex");
    this.users.push({
      username,
      role,
      salt,
      hash: hashPw(password, salt),
      created_at: new Date(this.now()).toISOString(),
      created_by: createdBy,
    });
    this.persist();
  }

  setRole(username: string, role: Role): void {
    const u = this.users.find((x) => x.username === username);
    if (!u) throw new AuthError(404, "no such user");
    if (!(role in RANK)) throw new AuthError(400, "role must be viewer|operator|approver|admin");
    if (role !== "admin" && this.lastAdmin(u)) {
      throw new AuthError(409, "cannot demote the last admin");
    }
    u.role = role;
    this.persist();
    this.endSessions(username);
  }

  remove(username: string): void {
    const u = this.users.find((x) => x.username === username);
    if (!u) throw new AuthError(404, "no such user");
    if (this.lastAdmin(u)) {
      throw new AuthError(409, "cannot remove the last admin");
    }
    this.users = this.users.filter((x) => x.username !== username);
    this.persist();
    this.endSessions(username);
  }

  login(username: string, password: string): string | null {
    const u = this.users.find((x) => x.username === username);
    const ok = u ? eq(hashPw(password, u.salt), u.hash) : (hashPw(password, "x".repeat(32)), false);
    if (!u || !ok) return null;
    const tok = randomBytes(32).toString("base64url");
    const t = this.now();
    for (const [k, s] of this.sessions) {
      if (s.expires < t) this.sessions.delete(k);
    }
    if (this.sessions.size >= 2000) {
      const oldest = this.sessions.keys().next().value;
      if (oldest) this.sessions.delete(oldest);
    }
    this.sessions.set(tok, { username: u.username, role: u.role, expires: t + 12 * 3_600_000 });
    return tok;
  }

  session(tok: string | undefined): Session | null {
    if (!tok) return null;
    const s = this.sessions.get(tok);
    if (!s || s.expires < this.now()) {
      if (s) this.sessions.delete(tok);
      return null;
    }
    return s;
  }

  logout(tok: string): void {
    this.sessions.delete(tok);
  }
}
