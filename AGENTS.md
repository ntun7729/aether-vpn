# AetherVPN agent guide

## Scope and autonomy

- Start from the requested outcome, current revision, and local changes. Preserve unrelated work. Read the relevant code and nearby instructions once. Follow the owner's latest explicit scope, including corrections to earlier briefs.
- Implement and verify routine edits directly. Choose reversible details yourself and continue through authorized phases without asking again. Ask only when a consequential decision or missing access blocks progress; finish independent work first.
- Default scope: `core/`, `cmd/aether-server/`, `mobile/`, and `android/` (add `tools/seekbench/` for benchmarks). Leave `desktop/`, `cmd/aether-client/`, `cf-worker/`, and infrastructure alone unless requested.
- **Mode boundaries:** **Review** is read-only. **Fix them all** covers agreed findings, tracking each as fixed, already resolved, unconfirmed, or blocked. **Build** produces the requested artifact. **Release** covers versioning, integration, publication, and download verification. Local fixes alone do not authorize pushing, publishing, Railway deployment, credential changes, or destructive actions.
- **Sources of truth:**
  - Live WSL2 testing, Railway/Cloudflare Tunnel ops, offline `mobile/` checks, release runbook, and `tc netem` benchmarks: `.agents/skills/aether-ops/SKILL.md`.
  - Release versions: `android/app/build.gradle.kts` (`versionCode`, `versionName`) and `android/app/src/main/java/com/aether/vpn/MainActivity.kt` (`appVersionInfo` fallback); bump `cmd/aether-server/dashboard.go` (`serverVersion`) only for server releases.
  - Android UI/config state (`android/app/src/main/java/com/aether/vpn/`): `ConfigStore.kt`, `BloomState.kt`, `HorizonState.kt`, `MainActivity.kt`.
  - CI triggers and gVisor pin: `.github/workflows/build-apk.yml`, `.github/workflows/publish-ghcr.yml`.

## Grounding and anti-slop discipline

- **Read before claiming:** Never cite files, lines, symbols, flags, versions, or behaviors you have not read in the current revision. Treat pasted reports as claims to verify.
- **Minimal diff:** Do not refactor, reformat, or clean up untouched code outside the requested change. Do not add speculative abstractions, placeholder stubs, or silent error-swallowing fallbacks just to pass a check.
- **Honest evidence:** Never fabricate metrics or report pass counts/outputs not run on the final diff. Reuse a prior check only when no file or input it reads has changed; otherwise re-run. If a toolchain, device, or check is unavailable, state it explicitly instead of hedging with "should work."

## Find the failure before changing behavior

For a bug, identify the failing user-visible outcome and trace one real value or event to its consumer. Run the cheapest check that could disprove your explanation. After fixing it, verify the original trigger and one nearby failure path; add a regression test when practical. Skip deep investigation only for pure copy or isolated visual polish that cannot alter state, navigation, or accessibility.

Use only the relevant domain lens:

- **Async work** — pause just before publishing the result; disable, cancel, roam, or replace the session, then release the old completion. Check what becomes visible and who releases the reservation. A race-detector pass can miss stale updates.
- **Settings** — trace an explicit `false` or empty value through save, restart, and effective runtime state. For shared settings check revision order across mobile, server, and dashboard. Keep device-only preferences local.
- **Transport** — distinguish requested policy, control path, and successful data path. Inspect fallback and split legs separately. Exclude probes from application counters. Never replay a user request to measure another path.
- **UI** — verify against actual user state: one saved “Primary” profile, disconnected, dark mode, and long labels. Keep **Bloom** default for new installs, honor saved interface choices, and keep **Horizon** and **Legacy** selectable. Preserve explicit artwork overrides, route identity, drafts, Back, accessibility, and reduced motion. Stop offscreen animation; never fabricate metrics or read the clipboard on launch.

## Verify in proportion to risk

Run focused checks while iterating, then inspect the final diff and run checks covering changed behavior. Honor requested commands, repetition counts, and required CI; avoid unrelated suites.

- **Docs** — inspect the final diff and verify any changed commands, paths, or links.
- **Android** — compile affected code and run relevant JVM unit tests (`gradle -p android testDebugUnitTest`) when available. The owner handles phone testing; skip emulator, screenshots, recordings, and extra CI uploads unless requested.
- **Go** — vet and race-test changed packages and consumers; build `./cmd/aether-server` for server changes. For cross-package core changes or broad Go release checks, run:

```sh
go vet ./core/... ./cmd/aether-server/... ./tools/seekbench
go test -race -count=1 ./core/... ./cmd/aether-server/... ./tools/seekbench
```

  For benchmark analyzer changes also run `python3 tools/seekbench/analyze_test.py`.
- **Mobile** — root tests skip `mobile/`. In a unique temporary copy preserving relative layout (`go.mod`, `go.sum`, `core/`, `mobile/`), apply the target revision's `build-apk.yml` gVisor pin and run `go vet ./... && go test -race -count=1 ./... && go build ./...` (see `.agents/skills/aether-ops/SKILL.md` for offline mode). Keep temporary module edits, bindings, and AARs out of Git. State clearly if a check used stubs; never treat stubbed checks as full runtime verification.
- **Performance** — explore with short paired runs matching seeds, workloads, and network conditions. Separate first transfer from warm reuse; include failures and a case favoring the other transport. Before promoting a new default, validate the current release plan, required profiles, and `0%`, `0.5%`, `1%`, and `2%` loss. Keep experiments independently switchable and off until validated. Preserve test thresholds and report regressions per profile.

## Hard boundaries (do not break)

- **Security & secrets:** Preserve wire compatibility, authentication, nonce uniqueness, replay checks, TLS verification, outbound `core/netguard` SSRF checks, and `GET /health`. Never commit, log, echo, or put in URLs/links any secrets from `.env`, `aether.local.json`, keys, or keystores.
- **Naming & infra:** Never use the word `vpn` in Railway project/service names, descriptions, or deploy messages (use neutral names like `edge-sync`). Preserve existing `cf-worker/` routes unless specifically requested.
- **Mobile ABI & TUN:** Keep `package aethermobile` exports `gomobile`-compatible (plain `go build` does not catch incompatible signatures). Keep FakeIP UDP replies on dedicated flows; write unsolicited real-IP replies outward through the synchronized TUN writer (`tunWriteMu`).
- **Transport & server:** Preserve Cloudflare full-duplex POST headers (`application/grpc`, `TE: trailers`, `Cache-Control: no-store, no-transform`), immediate nonempty response flush before upstream work, and bounded wait for the first client payload. On transport failure call `MarkBroken()` on failed pooled lanes, close the upload pipe, and close late response bodies. A missing EOF alone does not prove a bad H2 lane. Apply Quanta caps before padding (`PlanChunksWithFirstCap`). Keep listener-wide `TCP_NOTSENT_LOWAT` off by default.

## Deliver without duplicate runs

- **Before pushing or dispatching:** Check workflow triggers and existing runs for the exact commit. `.github/workflows/build-apk.yml` auto-publishes on `main`/`master` whenever `versionName` has no existing GitHub Release (a dangling bare tag without a Release will not skip publication) — for a build-only APK, dispatch on an authorized non-publishing branch. Shared Go (`go.mod`, `go.sum`, `core/**`, `cmd/aether-server/**`) and `Dockerfile` changes on `main`/`master` also publish a GHCR image via `publish-ghcr.yml`. Respect branch protections and avoid unintended publication.
- **Android releases:** Check existing tags, releases, and `versionCode` first. Preserve package ID (`com.aether.vpn`) and signing identity. Let `.github/workflows/build-apk.yml` publish once; monitor it, fix failures, and verify tag target SHA, signing check, downloadable ARM64 APK, and matching `SHA256SUMS.txt`. An existing release causes a green run to skip publication — never overwrite a release or delete artifacts to retry.
- **Reporting:** Lead with the outcome and fresh evidence. Separate `local`, `pushed`, `released`, and `deployed` states. For audits include severity, file and line, trigger, impact, fix, and whether reproduced or established by inspection. For releases include version, SHA, and direct links. Note material skipped checks or blockers. Keep routine replies short.
