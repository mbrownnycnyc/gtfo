import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

function appVersion(): string {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version?: string };
  let rev = (process.env.BUILD_REV ?? "").trim().toLowerCase();
  if (!/^[0-9a-f]{7,40}$/.test(rev)) {
    try { rev = execFileSync("git", ["rev-parse", "HEAD"], { stdio: ["ignore", "pipe", "ignore"] }).toString().trim(); } catch { rev = ""; }
  }
  return `v${pkg.version ?? "0.0.0"}${/^[0-9a-f]{7,40}$/.test(rev) ? `+${rev.slice(0, 8)}` : ""}`;
}

export default defineConfig({
  define: { __APP_VERSION__: JSON.stringify(appVersion()) },
  plugins: [react()],
  server: {
    port: 5177,
    proxy: { "/api": { target: "http://127.0.0.1:8960", changeOrigin: true } },
  },
  build: { outDir: "dist", emptyOutDir: true, assetsInlineLimit: 0 },
});
