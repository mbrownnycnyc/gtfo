// GitLab MR orchestrator: creates fence, expiry, and profile MRs with verifiable Ed25519
// commit trailers, dual-gate labels, and auto-merge (MWPS) per spec 4.3 & 5.4.
import { createHash } from "node:crypto";
import { verifyBase64Url, type Signer } from "../shared/signing.ts";
import type { RenderedRule } from "./renderers.ts";

export type GitLabConfig = {
  url: string;
  projectId: string;
  token: string;
  targetBranch: string;
  /** Directory of the IaC repository the files go to (default: its root). */
  pathPrefix?: string;
};

export type MrResult = {
  iid: number;
  branch: string;
  url: string;
  labels: string[];
};

export type AutoMergeResult = { state: "set" | "wait" | "failed"; detail: string };

type Action = "fence" | "expire" | "profile";
type FileAction = { action: "create" | "update"; file_path: string; content: string } | { action: "delete"; file_path: string };

const SUBJECTS: Record<Action, string> = {
  fence: "gtfo: containment fence ",
  expire: "gtfo: TTL expiry cleanup ",
  profile: "gtfo: prevention profile export ",
};

// What the signature covers besides the id and the expiry: one line per file, sorted, "A <path> <sha256>"
// (M for a changed detection rule) or "D <path> -". deploy/gitlab/gtfo-fence-ci.yml recomputes it from the diff, so a signed trailer
// cannot be reused on a commit with other content.
export function contentDigest(files: FileAction[]): string {
  const sha = (s: string) => createHash("sha256").update(s).digest("hex");
  const lines = files.map((f) => (f.action === "delete" ? `D ${f.file_path} -` : `${f.action === "create" ? "A" : "M"} ${f.file_path} ${sha(f.content)}`)).sort();
  return sha(lines.join("\n"));
}

function commitMessage(signer: Signer, action: Action, id: string, expiresAt: string, files: FileAction[]): string {
  const content = contentDigest(files);
  const signature = signer.signBase64Url({ action, content_sha256: content, expires_at: expiresAt, fence_id: id });
  return `${SUBJECTS[action]}${id}

GTFO-Fence-Id: ${id}
GTFO-Expires-At: ${expiresAt}
GTFO-Content-SHA256: ${content}
GTFO-Signature: ed25519:${signer.fingerprint}:${signature}`;
}

export function verifyCommitTrailers(
  message: string,
  publicKeyPem: string,
  expectedFingerprint?: string,
): { valid: boolean; action?: Action; fenceId?: string; expiresAt?: string; contentSha256?: string; keyId?: string; reason?: string } {
  const lines = message.split(/\r?\n/);
  const head = lines[0]?.trim() ?? "";
  const action = (Object.keys(SUBJECTS) as Action[]).find((a) => head.startsWith(SUBJECTS[a]));
  if (!action) return { valid: false, reason: "unrecognized commit subject" };

  const trailer = (name: string) => lines.find((l) => l.startsWith(`${name}:`))?.slice(name.length + 1).trim();
  const fenceId = trailer("GTFO-Fence-Id");
  const expiresAt = trailer("GTFO-Expires-At");
  const contentSha256 = trailer("GTFO-Content-SHA256");
  const sigLine = trailer("GTFO-Signature");
  if (!fenceId || !expiresAt || !contentSha256 || !sigLine) {
    return { valid: false, reason: "missing required GTFO commit trailer" };
  }
  const m = /^ed25519:([a-f0-9]+):([A-Za-z0-9_-]+)$/.exec(sigLine);
  if (!m) return { valid: false, reason: "malformed GTFO-Signature trailer" };
  const [, keyId, sig] = m;
  if (expectedFingerprint && keyId !== expectedFingerprint) {
    return { valid: false, keyId, reason: `key fingerprint mismatch: expected ${expectedFingerprint}, got ${keyId}` };
  }
  const found = { action, fenceId, expiresAt, contentSha256, keyId };
  return verifyBase64Url({ action, content_sha256: contentSha256, expires_at: expiresAt, fence_id: fenceId }, sig, publicKeyPem)
    ? { valid: true, ...found }
    : { valid: false, ...found, reason: "Ed25519 signature verification failed" };
}

function ttlLabel(expiresAt: string): string {
  const ms = Date.parse(expiresAt) - Date.now();
  if (ms <= 0) return "fence-ttl-expired";
  const hours = ms / 3_600_000;
  if (hours <= 25) return "fence-ttl-24h";
  if (hours <= 169) return "fence-ttl-7d";
  return "fence-ttl-custom";
}

export class GitLabMrOrchestrator {
  private readonly config: GitLabConfig;
  private readonly signer: Signer;
  private readonly fetchFn: typeof fetch;

  constructor(config: GitLabConfig, signer: Signer, fetchFn: typeof fetch = fetch) {
    this.config = config;
    this.signer = signer;
    this.fetchFn = fetchFn;
  }

  private api(path: string, method = "GET", body?: unknown): Promise<Response> {
    const base = this.config.url.replace(/\/+$/, "");
    return this.fetchFn(`${base}/api/v4/projects/${encodeURIComponent(this.config.projectId)}${path}`, {
      method,
      signal: AbortSignal.timeout(20_000),
      headers: { "PRIVATE-TOKEN": this.config.token, "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  }

  repoPath(filename: string): string {
    const prefix = (this.config.pathPrefix ?? "").replace(/^\/+|\/+$/g, "");
    return prefix ? `${prefix}/${filename}` : filename;
  }

  // Branch, signed commit, MR. Safe to repeat after a failure half way: an existing branch that already
  // carries this commit is used as it is, and an MR that is already open is found.
  private async open(o: {
    action: Action; id: string; expiresAt: string; branch: string; title: string; labels: string[]; files: FileAction[];
  }): Promise<MrResult | null> {
    try {
      const br = await this.api("/repository/branches", "POST", { branch: o.branch, ref: this.config.targetBranch });
      if (!br.ok && br.status !== 400) return null;
      const message = commitMessage(this.signer, o.action, o.id, o.expiresAt, o.files);
      let committed = false;
      if (!br.ok) {
        const cur = await this.api(`/repository/branches/${encodeURIComponent(o.branch)}`);
        const tip = cur.ok ? await cur.json() as { commit?: { message?: string } } : {};
        committed = tip.commit?.message?.trim() === message.trim();
      }
      if (!committed) {
        const cm = await this.api("/repository/commits", "POST", { branch: o.branch, commit_message: message, actions: o.files });
        if (!cm.ok) return null;
      }
      const mr = await this.api("/merge_requests", "POST", {
        source_branch: o.branch,
        target_branch: this.config.targetBranch,
        title: o.title,
        labels: o.labels.join(","),
        squash: true,
        remove_source_branch: true,
      });
      let opened: { iid: number; web_url: string } | undefined;
      if (mr.ok) opened = await mr.json() as { iid: number; web_url: string };
      else if (mr.status === 409) {
        const list = await this.api(`/merge_requests?state=opened&source_branch=${encodeURIComponent(o.branch)}`);
        if (list.ok) opened = (await list.json() as { iid: number; web_url: string }[])[0];
      }
      return opened ? { iid: opened.iid, branch: o.branch, url: opened.web_url, labels: o.labels } : null;
    } catch { return null; }
  }

  createFenceMr(fenceId: string, expiresAt: string, rules: RenderedRule[], opts?: { dryRunPassed?: boolean }): Promise<MrResult | null> {
    const labels = opts?.dryRunPassed !== false
      ? ["gtfo-auto-merge", "gtfo-validated", ttlLabel(expiresAt)]
      : [ttlLabel(expiresAt)];
    return this.open({
      action: "fence", id: fenceId, expiresAt, labels,
      branch: `gtfo/fence-${fenceId.slice(0, 8)}`,
      title: `GTFO containment fence ${fenceId.slice(0, 8)}`,
      files: rules.map((r) => ({ action: "create", file_path: this.repoPath(r.filename), content: r.content })),
    });
  }

  /** `filesToRemove` are repository paths, as committed. */
  createExpiryMr(fenceId: string, expiresAt: string, filesToRemove: string[]): Promise<MrResult | null> {
    return this.open({
      action: "expire", id: fenceId, expiresAt,
      labels: ["gtfo-auto-merge", "gtfo-validated", "fence-expiry"],
      branch: `gtfo/expire-${fenceId.slice(0, 8)}`,
      title: `GTFO TTL expiry: fence ${fenceId.slice(0, 8)}`,
      files: filesToRemove.map((f) => ({ action: "delete", file_path: f })),
    });
  }

  createProfileMr(candidateId: string, files: { filename: string; content: string; action?: "create" | "update" }[], title = `GTFO synthesized rules ${candidateId}`): Promise<MrResult | null> {
    const slug = candidateId.replace(/[^A-Za-z0-9_-]/g, "-").slice(0, 40);
    return this.open({
      action: "profile", id: candidateId,
      expiresAt: new Date(Date.now() + 365 * 86_400_000).toISOString(),
      labels: ["gtfo-auto-merge", "gtfo-validated", "gtfo-profile-export"],
      branch: `gtfo/profile-${slug}`,
      title,
      files: files.map((f) => ({ action: f.action ?? "create", file_path: this.repoPath(f.filename), content: f.content })),
    });
  }

  /** opened | merged | closed | locked, or null when GitLab does not say. */
  async mrState(iid: number): Promise<string | null> {
    try {
      const r = await this.api(`/merge_requests/${iid}`);
      return r.ok ? String((await r.json() as { state?: string }).state ?? "") || null : null;
    } catch { return null; }
  }

  async closeMr(iid: number): Promise<boolean> {
    try { return (await this.api(`/merge_requests/${iid}`, "PUT", { state_event: "close" })).ok; } catch { return false; }
  }

  // One attempt to turn on auto-merge. The create call has no such parameter, and the merge call merges
  // AT ONCE when no pipeline exists yet, so it is only sent after the MR's pipeline does.
  async tryAutoMerge(iid: number): Promise<AutoMergeResult> {
    try {
      const r = await this.api(`/merge_requests/${iid}`);
      if (!r.ok) return { state: "wait", detail: `HTTP ${r.status}` };
      const mr = await r.json() as {
        state?: string; sha?: string; merge_when_pipeline_succeeds?: boolean; head_pipeline?: { status?: string; sha?: string } | null;
      };
      if (mr.state === "merged" || mr.merge_when_pipeline_succeeds) return { state: "set", detail: mr.state ?? "set" };
      if (mr.state && mr.state !== "opened") return { state: "failed", detail: `the MR is ${mr.state}` };
      const status = mr.head_pipeline?.status;
      if (!status || !mr.sha) return { state: "wait", detail: "no pipeline yet" };
      if (["failed", "canceled", "canceling", "skipped", "manual"].includes(status)) return { state: "failed", detail: `the pipeline is ${status}` };
      const put = await this.api(`/merge_requests/${iid}/merge`, "PUT", {
        auto_merge: true, sha: mr.sha, squash: true, should_remove_source_branch: true,
      });
      if (put.ok) return { state: "set", detail: status };
      // 405/406/422: GitLab is still checking whether the MR can be merged.
      return [405, 406, 422, 429].includes(put.status) || put.status >= 500
        ? { state: "wait", detail: `merge: HTTP ${put.status}` }
        : { state: "failed", detail: `merge: HTTP ${put.status}` };
    } catch (e) { return { state: "wait", detail: (e as Error).message }; }
  }
}
