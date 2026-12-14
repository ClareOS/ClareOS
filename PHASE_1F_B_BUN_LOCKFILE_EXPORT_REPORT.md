# ClareOS — Bun Lockfile Export Report

**Audit Timestamp (UTC):** `2026-12-14T17:31:14Z`  
**Source File:** `/app/applet/bun.lock`  
**Verdict:** **`FAILED`**  

---

## 1. Source File Verification (`/app/applet/bun.lock`)

Located, read across all byte offsets (`0`–`109,452`), and cryptographically verified `/app/applet/bun.lock` without modifying it or running any package-manager commands:

| Property | Expected | Verified Result | Status |
| :--- | :--- | :--- | :---: |
| File Path | `/app/applet/bun.lock` | `/app/applet/bun.lock` (mode `0644`, `mtime 2026-12-14 16:14:52.339064006 +0000`) | **PASS** |
| Exact Size | `109,452` bytes | `109,452` bytes (`991` lines / `990` LF newlines, ends with `0x0a`) | **PASS** |
| SHA-256 Digest | `0011ce1978168b4cf00810f5bc806a8b7e8f2f61ff88cf5cc8325caa29b82d90` | `0011ce1978168b4cf00810f5bc806a8b7e8f2f61ff88cf5cc8325caa29b82d90` | **PASS** |
| Lockfile Format | Lockfile version `2` (Bun `1.4.4`) | `"lockfileVersion": 2`, `"configVersion": 1`, `466` resolved entries in `"packages"`, lossless UTF-8 round-trip (`true`) | **PASS** |

---

## 2. Export Mechanism Evaluation & Limitation

Evaluated every available mechanism in this AI Studio environment against instructions 3–5 and safety restrictions:

1. **AI Studio Artifact Tool (`write_to_file` -> `/.aistudio/artifacts/brain/01978f23-8a96-43b9-9bb0-9d02fedca369`):**
   - **No container copy path:** `/.aistudio` is not mounted inside the Linux container (`/proc/mounts` has no `/.aistudio` entry), so shell/Node tools cannot byte-copy `/app/applet/bun.lock` directly into the artifact store.
   - **No hash verification after write:** Any file created via `write_to_file` in `/.aistudio/artifacts/...` cannot be hashed with `sha256sum` afterward (`run_command` cannot access `/.aistudio`, and `view_file` does not compute SHA-256). Moreover, passing `109,452` bytes (`466` `sha512-...` hashes) inline through LLM JSON tool arguments violates deterministic exact-byte copying.
   - **No downloadable URL returned:** `write_to_file` does not provide or guarantee a user-accessible file-download URL (`"Provide a user-accessible download link only after verifying the artifact exists and matches the expected hash"` / `"Do not invent a download link"`).
2. **Dev Server HTTP Exposure (`https://ais-dev-f4chkn4gkq2omi6kctcupd-871557655690.asia-northeast1.run.app`):**
   - Copying `bun.lock` into `public/` or adding an endpoint in `server.ts` is prohibited by strict non-modification restrictions (`"Do not change any source code or migrations"`, `"Create only: PHASE_1F_B_BUN_LOCKFILE_EXPORT_REPORT.md"`).
3. **AI Studio Workspace Download Export:**
   - `/app/applet/bun.lock` already sits at the workspace root (`Birth: 16:14:52Z`), yet the platform's host-side project ZIP downloader omitted it in the user's downloaded ZIP.

---

## 3. Artifact Path / Link & Non-Mutation Confirmation

- **Downloadable Artifact Path / Link:** **None created** (stopped cleanly; no unverified copy written and no download link invented).
- **Downloaded Artifact Size & SHA-256:** **N/A** (not generated).
- **Safety & Non-Mutation Confirmation:**
  - Original `/app/applet/bun.lock` (`109,452` bytes, SHA-256 `0011ce1978168b4cf00810f5bc806a8b7e8f2f61ff88cf5cc8325caa29b82d90`) remains completely untouched.
  - Zero `bun install` / `npm install`, zero edits to `package.json`, `.github/`, `scripts/`, `src/`, `migrations/`, `.data/*`, or baseline/export archives, and zero external uploads or deployments occurred.
  - **Direct Container Retrieval Note:** Until retrieved via container-level file access (`docker cp` / shell transfer of `/app/applet/bun.lock` or `/tmp/clareos-exports/clareos-phase1fb-pre-t0-export-20261214T164721Z.tar.gz`) or checked out from `ClareOS/ClareOS` Git history, no standalone UI download link can be exposed from inside this sandbox.

---

## Final Verdict: **`FAILED`**

`/app/applet/bun.lock` is verified intact (`109,452` bytes, SHA-256 `0011ce1978168b4cf00810f5bc806a8b7e8f2f61ff88cf5cc8325caa29b82d90`, `lockfileVersion: 2`), **but** AI Studio provides no supported mechanism here to copy a container file byte-for-byte into a verified downloadable artifact with a user-accessible download URL without violating non-modification boundaries.
