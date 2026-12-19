# AetherVPN agent guide

## Work to the requested outcome

- Start with the requested result, current revision and local changes. Preserve unrelated work. Read the relevant code and nearby instructions once. Follow the owner's latest explicit scope, including corrections to earlier briefs. Treat pasted reports as evidence to check.
- For routine edits, implement and verify directly. Choose reversible details yourself. Continue through authorized phases without asking again. Ask only when a consequential decision or missing access blocks progress. Finish independent work first.
- Default product scope is `core/`, `cmd/aether-server/`, `mobile/` and `android/`. Include `tools/seekbench/` for benchmarks. Leave desktop, Worker and infrastructure alone unless requested.
- **Review** is read-only. **Fix them all** covers the agreed findings. Track each as fixed, already resolved, unconfirmed or blocked. **Build** produces the requested artifact. **Release** includes the necessary versioning, integration, publication and download verification. Honor narrower limits. Local fixes alone do not authorize publishing. Railway deployment, credential changes and destructive actions require explicit scope.

## Find the failure before changing behavior

For a bug, identify the failing user-visible outcome and trace one real value or event to its consumer. Choose the cheapest check that could disprove your explanation. After fixing it, check the original trigger and one nearby failure path. Use a regression test when practical. Skip this investigation for routine copy or styling work.

Use the relevant example only.

- **Async work** — pause just before publishing the result. Disable, cancel, roam or replace the session, then release the old completion. Check what becomes visible and who releases the reservation. A race-detector pass can miss stale updates.
- **Settings** — follow an explicit false or empty value through save, restart and effective runtime state. For shared settings check revision order, mobile, server and dashboard. Keep device-only preferences local.
- **Transport** — distinguish requested policy, control path and successful data path. Inspect fallback and split legs separately. Exclude probes from application counters. Never replay a user request to measure another path.
- **UI** — compare the approved design in the user's actual state. Keep Bloom as the default for new installs and honor saved interface choices. Check one saved “Primary” profile, disconnected, dark mode and long labels. Preserve explicit artwork choices, route identity, drafts, Back, accessibility and reduced motion. Stop offscreen animation. Keep Horizon and Legacy selectable. Never fabricate metrics or read the clipboard on launch.

## Verify in proportion to risk

Run focused checks while iterating. Reuse results when inputs are unchanged. Before finishing, inspect the final diff and run checks relevant to changed behavior. Honor requested commands, repetition counts and required CI. Avoid unrelated suites.

- **Docs** — check the diff and any changed commands or links. **Android** — compile affected code and run relevant JVM tests where available. The owner handles phone testing. Skip emulator, screenshots, recordings and extra CI uploads unless requested.
- **Go** — vet and race-test changed packages and consumers. For cross-package core changes or broad Go release checks, run the commands below. Build the server for server changes. For analyzer changes also run `python3 tools/seekbench/analyze_test.py`.

```sh
go vet ./core/... ./cmd/aether-server/... ./tools/seekbench
go test -race -count=1 ./core/... ./cmd/aether-server/... ./tools/seekbench
```

- **Mobile** — root tests skip this module. In a temporary copy preserving its relative layout, follow the target revision's `build-apk.yml` dependency setup, including the gVisor pin. From `mobile/` run `go vet ./... && go test -race ./... && go build ./...`. Keep temporary module edits, bindings and AARs out of Git. State when a check used stubs.
- **Performance** — explore with short paired runs. Match seeds, workloads and network conditions. Separate first transfer from warm reuse. Include failures and a case favoring the other transport. Before promoting a new default, validate the current release plan, required profiles and clean, 0.5%, 1% and 2% loss. Keep experiments independently switchable and off until validated. Preserve thresholds and report regressions per profile.

## Protect affected boundaries

- Preserve wire compatibility, authentication, nonce uniqueness, replay checks, TLS verification, outbound netguard checks, health checks and gomobile-compatible exports. Keep credentials and private config out of commits, logs and links. Keep Railway naming neutral. Preserve existing Worker routes unless specifically requested.
- Preserve Cloudflare full-duplex POST headers (`application/grpc`, `TE: trailers`, `Cache-Control: no-store, no-transform`) and the immediate nonempty response flush before upstream work. Preserve the bounded wait for the first client payload. On transport failure call `MarkBroken()` on failed pooled lanes, close the upload pipe and close late response bodies. A missing EOF alone does not prove a bad H2 lane.
- Keep FakeIP UDP replies on dedicated flows. Write unsolicited real-IP replies outward through the synchronized TUN writer. Apply Quanta caps before padding. Keep listener-wide TCP_NOTSENT_LOWAT off by default.

## Deliver without duplicate runs

- Before a push or dispatch, check workflow triggers and existing runs for the exact commit. The current Android workflow can publish on main/master when the version is unused. For a build-only APK, dispatch on an authorized non-publishing branch when needed. Shared Go changes can also publish a GHCR image. Respect branch protections and avoid unintended publication.
- For an Android release, check existing tags, releases and version codes. Preserve package ID and signing identity. Let `.github/workflows/build-apk.yml` publish once. Monitor it, address failures and verify the tag target, signing check, downloadable ARM64 APK and matching SHA256SUMS.txt. An existing release can cause a green run to skip publication. Do not overwrite a release or delete artifacts to retry.
- Lead with the outcome and relevant evidence. Distinguish local, pushed, released and deployed. For audits include severity, file and line, trigger, impact, fix and whether reproduced or established by inspection. For releases include the version, SHA and direct links. Mention material skipped checks or blockers. Keep routine replies short.
