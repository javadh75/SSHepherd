# SSHepherd

## What this project is for

SSHepherd is a tool for **managing SSH access across a fleet of servers**. The
goal is a single source of truth for SSH keys: define who should have access to
which machines in one place, and SSHepherd keeps every server's
`authorized_keys` in sync — adding new keys, revoking old ones, and rotating
credentials without hand-editing files or losing track of who can log in where.

## The problem it solves

Managing SSH keys by hand across many servers is error-prone and hard to audit.
You end up SSH-ing into each box to edit `authorized_keys`, you lose track of who
has access to what, and revoking a departed user's access reliably is painful.
SSHepherd centralizes and automates this.

## Core capabilities (intended)

- **Central source of truth** — declare users, keys, and which servers they may access.
- **Distribute** — push the correct `authorized_keys` to every server in the fleet.
- **Revoke** — remove keys everywhere in one command (e.g. offboarding).
- **Rotate** — replace/rotate keys on a schedule.
- **Audit** — check that every managed `authorized_keys` file holds exactly the
  manifest's keys (plus any lines a server's `preserve:` rule keeps, listed as externally
  managed); other accounts and sshd's other key sources are not seen (a
  deeper opt-in check is a later slice).

## Design intent

- Single-binary CLI, agentless where possible (manage the SSH keys that already exist;
  don't require installing a daemon on every box).
- **Language:** Go (decided — `go.mod` targets Go 1.27.4; moved from 1.26 on 2026-11-07 for the crypto/x509 CVE fix and the longer support window).
- **SSH transport:** native `golang.org/x/crypto/ssh` (decided 2026-07) — no dependency on a
  host `ssh` binary; host-key verification via `x/crypto/ssh/knownhosts`, strict (no TOFU).
- **Config format / CLI:** YAML source of truth (`gopkg.in/yaml.v3`); Cobra for subcommands.

## How to work (agents)

**Use workflows and subagents whenever the task fits them** — this is standing
opt-in from the owner; don't ask first. Fits: whole-repo reviews, research
across several packages, multi-package fixes/slices with disjoint file
ownership, and adversarial verification of findings or specs. Shape that has
worked here: scout inline → fan out by package (disjoint files, no commits
from agents) → one integrator runs `make check` + `make integration` and
updates README/spec/Status → an independent verifier → a repair pass. Stay
solo for conversational turns, single-file edits, and owner-decision points
(brainstorm questions, spec approval), which are never delegated.

## README (always keep it current)

`README.md` is the project's user-facing front door. **Always keep it updated** —
treat it like the test suite: a change that makes it stale is an incomplete change.
Update it *in the same commit* as the work, never as a follow-up.

Keep the README concise. Maintain the linked pages in `docs/guide/` as the detailed user reference. Update the relevant guide and any affected README examples whenever these change:

- **Commands and flags** — a new subcommand, a new/renamed/removed flag, or a changed
  default. The command tables list every flag with its default; they must match
  `--help` exactly.
- **Manifest schema** — new or changed fields in `internal/config` (users, servers,
  access), validation rules, or semantics like `operator:`, `servers: ["*"]`/`except:`,
  `authorized_keys_file`, and the comment policy.
- **Exit codes** and their meanings.
- **Behavior a user must be able to predict before running a write** — the full-file
  rewrite contract, refusal classes, the self-lockout guard, backup/atomicity/verify,
  the confirmation gate, connection posture (agent and/or `--identity` key-file auth, strict `known_hosts`).
- **Status** — the implemented-slice table, when a slice lands.
- **Make targets, install paths, container usage, repo layout.**

Rules for the content:

- **Sample output must be real.** Copy it from the golden fixtures
  (`internal/*/testdata/*.golden`) or actual command output — never hand-write or
  "tidy" a report, plan, or prompt string. When a renderer changes, its goldens
  change; re-copy them.
- Keep the README a *user* document. Design rationale belongs in
  `docs/superpowers/specs/`; link there rather than inlining it.
- Keep it in sync with the Status section below — the two must never disagree.

## Code quality & checks (Go)

Every check below must pass before commit and in CI. They apply once Go code lands
(`go.mod` + packages). Wire them into a single `make check` target so local and CI
run the exact same commands. Target **Go 1.27.4** (go.mod). Listed cheapest-to-run first.

### Formatting
- `gofmt -l ./...` — must print nothing (fail if it lists any file).
- `goimports -l ./...` (`golang.org/x/tools/cmd/goimports`) — formatting + import grouping.

### Vet / correctness (value check)
- `go vet ./...` and `go vet -tags=integration ./...` — catches printf mismatches, unreachable code, bad struct tags, etc., in the plain build and in the `//go:build integration` real-sshd/E2E test files.
- Bundles the `loopclosure` analyzer — flags loop variables captured by goroutines/closures.

### Loop safety
- Go 1.22+ makes loop variables per-iteration, removing the classic capture footgun; still
  lint for the remaining pitfalls.
- `golangci-lint` linters `copyloopvar` and `exportloopref` — range/loop-variable aliasing.
- `go test -race ./...` — race detector; surfaces loop/goroutine data races at test time.

### Static analysis / lint (code quality)
- `golangci-lint run` — aggregated meta-linter. Baseline enabled set:
  `staticcheck`, `govet`, `errcheck`, `ineffassign`, `unused`, `gosimple`, `revive`,
  `misspell`, `bodyclose`, `nilerr`, `gocritic`.
- Error & context correctness: `errorlint` (proper `%w` wrapping), `wrapcheck` (wrap errors
  at package boundaries), `contextcheck` + `noctx` (don't drop `context.Context`).
- Complexity & imports: `gocyclo`/`cyclop` (cap function complexity), `dupl` (copy-paste),
  `depguard` — pin crypto/SSH deps (e.g. force `golang.org/x/crypto/ssh`, ban risky packages).
- Layering: `make layering` (in `make check`) checks transitive imports with `go list -deps`;
  depguard's path-scoped rules (`domain`, `transport`, `fleet-leaf`) check direct ones.
- Dead code: `deadcode ./cmd/sshepherd` (`golang.org/x/tools/cmd/deadcode`) — whole-program
  reachability from `main`; fails `make check` on unreachable functions. Complements the
  per-package `unused` linter, which can't see cross-package dead exported identifiers.
- Optional but recommended: `gofumpt` (stricter gofmt) and `nilaway` (Uber's nil-panic
  static analysis — experimental, run as a separate step).
- Pin the `golangci-lint` version and commit `.golangci.yml` so results are reproducible.
- `.golangci.yml` sets `run.build-tags: [integration]`, so `golangci-lint run` also type-checks and lints the integration-tagged test files.

### Security (SAST + vulnerabilities)
- `gosec -tags=integration ./...` — SAST for insecure patterns in the non-test code (gosec skips `_test.go` files). `make gosec` also runs golangci-lint's gosec (`golangci-lint run --enable-only=gosec`) over the `//go:build integration` test files, which must be named `*integration_test.go` or `*e2e_test.go`. That run is scoped and triaged in `.golangci.yml`. The target fails if gosec cannot type-check the code (rebuild it with `make tools`). High-value here: this tool writes
  `authorized_keys`, sets file permissions, and shells out to SSH — gosec flags weak file
  perms (G302/G306), command injection (G204), and weak crypto.
- `govulncheck ./...` — official Go vulnerability scanner. Reachability-aware: only reports
  CVEs in deps/std-lib that your code actually calls, so few false positives. Run in CI.
- `gitleaks dir --redact .` (working tree, `make secrets`, in `make check`) + `gitleaks git`
  over the pushed range (`make secrets-history BASE=<sha>`: CI's `go` job scans the pushed
  commits, release.yml's `check` job the full history) + `--staged` pre-commit — this
  repo handles SSH keys; block private keys, tokens, or secrets from ever being committed.

### Dependency & supply chain
- `go mod tidy` then fail CI if it dirties the tree: `git diff --exit-code go.mod go.sum`.
- `go mod verify` — module contents match recorded checksums.
- `go-licenses check --disallowed_types=forbidden,restricted,unknown ./cmd/sshepherd`
  (`make licenses`, in `make check`; pinned `GOLICENSES_VERSION` v2.0.1) — dependency
  licenses stay compatible with Apache-2.0.
- SBOM per release: `cyclonedx-gomod mod` (or `syft`) — archive the artifact for provenance.
- Automate updates with Dependabot/Renovate, and run `govulncheck` on a daily CI schedule
  (not just on PRs) to catch newly disclosed CVEs in pinned deps.

### Build & tests
- `go build ./...`, plus a reproducible static single binary for releases:
  `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w"`. `make build`/`make dist` stamp
  `-X main.version=$(VERSION)`; `resolveVersion` (cmd/sshepherd/run.go) falls back to
  `debug.ReadBuildInfo().Main.Version`, so `go install …@vX` reports vX.
- Tool pins: the Makefile pins every Go dev tool (`make tools` installs them), including
  `GOLICENSES_VERSION` v2.0.1 and `ACTIONLINT_VERSION` v1.7.12; `BENCHSTAT_VERSION` is used
  with `go run` in CI. `make -s print-<VAR>` reads a pin back. `make actionlint`
  (`-shellcheck=""`) lints the workflows; it is not part of `make check`.
- Tests and coverage are mandatory and have their own policy — see **Testing** below.
- **Toolchain lockstep** — go.mod's `go` line, the Dockerfile build stage tag, the Makefile's
  `GO_PIN` and CI's `setup-go` (`go-version-file: go.mod`) name the same Go patch release; CI
  and release fail otherwise (the "Go toolchain matches the image build stage" step in ci.yml
  `go` and release.yml `check`). Go bump procedure: bump go.mod, the Dockerfile and `GO_PIN`
  together in one commit (on the Dependabot `golang` PR's branch, or by hand).

### CI
- One `make check` (or `Taskfile`) target running all of the above; CI invokes the same target.
  Install tool versions via `go install ...@<pinned>` or a `tools.go`.
- Local hooks run the fast subset before code leaves the machine (see `lefthook.yml`, installed
  via `make hooks`): pre-commit runs `gofmt` + `gitleaks --staged`; pre-push runs `go vet`,
  `golangci-lint`, and `go test -race`. The full suite still runs in CI.
- master's ruleset requires `ci-ok` (it needs `go`, `docker` and `integration`) on the pushed commit, so a
  commit reaches master only after a green run on that SHA (push it as `preflight/<name>`, which runs
  ci.yml on the push, then push master; a `workflow_dispatch` run does not satisfy the rule).
- release.yml publishes only a `vX.Y.Z` tag on master after `check`, `integration`, `image` and
  `gate` pass. Dependabot has a 7-day cooldown (security updates are immediate); its docker
  groups are `golang` (red until go.mod and `GO_PIN` are bumped on the same PR) and
  `runtime-and-ci-images`.

## Testing

Every package ships with tests and the suite must stay green. The project maintains
**all kinds of tests** — not just unit tests — and **always produces a coverage report**.
New features and bugfixes land with the tests that cover them; a fix for a bug includes a
test that fails before the fix and passes after.

### Test kinds (all required, kept current)
- **Unit** — table-driven, fast, hermetic; the default for every package. No real network/disk.
- **Integration** — exercise real `authorized_keys` files and a real `sshd` (dockerized or a
  throwaway container); guard behind a build tag (e.g. `//go:build integration`) so the unit
  path stays fast.
  `scripts/integration.sh [alpine|debian|rocky]` (`make integration IT_DISTRO=…`) builds
  `ci/images/sshd-<distro>.Dockerfile` and starts four sshd containers (A: every fixture user, and the bastion;
  B: a custom `AuthorizedKeysFile`; C: reachable only through A on an `--internal` network; D: the distro's default `PerSourcePenalties`, used only by `TestE2EPerSourcePenalties`, its host key recorded from inside the container because ssh-keyscan's unauthenticated connections are penalized too) on dynamic ports with unique names. The CI and release
  `integration` jobs are an alpine/debian/rocky matrix.
- **End-to-end (E2E)** — drive the actual CLI binary through full flows
  (distribute → audit → revoke → rotate) against a small fleet of test containers.
  `TestE2EFleetFanOut` drives apply and audit across both containers. It checks that
  `known_hosts` is per host:port. B's entry recording A's keys exits 2 with
  `host_key_changed` for fleet-b alone, while fleet-a stays compliant. A cross swap must
  flag both, which catches a lookup that pools keys across ports. It also checks B's
  `authorized_keys_file` override. The revocation-memory tests are
  `TestE2ERevokeNoResurrect` (adopt → apply → a revoke with one server unreachable →
  `adopt --merge` skips the revoked key → audit exit 2 → `apply --server` → audit 0),
  `TestE2EStaleManifestRefused` (an old copy refused on every affected server, including
  a header-only one) and `TestE2EStaleManifestAfterHandEdit` (D4b).
  `TestE2ERevokeRollbackRestoresRevokedKey` drives a refused login check to a rollback that puts a revoked key back (exit 2).
  `TestE2EGrantRestrictions` applies per-grant restrictions against real sshd (an operator key
  restricted by its own "*" grant still passes the post-write login check; one key restricted on
  one server and plain on another), checks the re-apply is a no-op and audit is clean, then adds a
  clashing grant: audit exits 2 and apply refuses only that server (exit 1).
  `TestE2ESSHDGrammar` installs each line of one table as the only line for fixture account `rootvictim`
  (root rewrites the file in place; the original bytes are restored at the end) and logs in with that key
  against real sshd: the F002 NUL/VT/FF/CR lines, the F003 bad and good option values, and both polarities
  of `touch-required`/`verify-required`. The login result must equal the table, `sshdmodel.Read` and the
  production parser (`authkeys.ParseFile` + `IgnoredBySSHD`).
  `TestE2EPreserve` keeps a Gitea-style `command=` line and its mark through apply against real
  sshd, checks a re-apply is a no-op and audit is clean, that dropping the rule plans its removal,
  and that a key tombstone beats `preserve:` (audit 2, apply removes the line).
  `TestE2EBastion` drives apply and audit through A as a bastion to C, a `jump_only` bastion with a nologin shell, a changed bastion key (audit 2, apply 1), a refused forward and the forwarding guard.
- **Fuzz** — native `go test -fuzz` on all parsers (`authorized_keys`, SSH public keys); keep a
  seed corpus in the repo and run fuzzing in CI on a schedule (prime crash/injection surface).
  `make fuzz` discovers every `Fuzz*` target (`make fuzz-list`, via `go test -list '^Fuzz'`),
  anchors each `-fuzz=^Target$`, fails (instead of skipping a package) when `go list` or a
  package's `go test -list` fails or the listed count differs from its `func Fuzz…`
  declarations, runs all of them even after a failure, and fails if any
  failed; `FUZZTIME` defaults to 15s. The scheduled CI job runs `make fuzz FUZZTIME=2m`
  (90-minute timeout) and restores/saves `$(go env GOCACHE)/fuzz` through actions/cache
  restore/save, keyed per run, so the corpus survives even a crash.
  Every fuzz target has a committed seed corpus under `<pkg>/testdata/fuzz/<Target>/`
  (at most 16 entries of 4 KiB or less per target), and those entries run as ordinary
  test cases on every `go test`. `FuzzWriteCmds` never executes a write script: it
  checks that the target path enters each script only through its leading
  `sshconn.PathAssign` token (the rest is byte-identical to the script built for a
  reference path), and that `PathAssign` evaluated by `/bin/sh` with `HOME=/h` prints
  exactly that path.
- **Benchmarks** — `go test -bench=. -benchmem` for hot paths (fan-out to many servers); watch
  for regressions. An informational `bench` job on push/PR posts benchstat base->head to the
  job summary; it fails only if the head benchmarks fail, and it is not in `ci-ok`.
- **Race** — run the suite with `-race`.
- **Goroutine leaks** — `go.uber.org/goleak` via a `TestMain` in every test package;
  a package's tests fail if any goroutine outlives the run.
- **Golden** — snapshot the generated `authorized_keys` output so format changes are explicit.

### Coverage report (always produced)
- Generate a profile every run:
  `go test -race -covermode=atomic -coverprofile=coverage.out ./...`.
- Human-readable views: `go tool cover -func=coverage.out` (per-func summary) and
  `go tool cover -html=coverage.out -o coverage.html` (annotated source).
- CI **uploads `coverage.out` / `coverage.html` as an artifact** and **fails below the `COVERAGE_MIN`
  line-coverage minimum** (currently 93%, production packages only — `internal/sshconn/sshtest` and
  `internal/testkeys` are excluded; `make coverage` filters them out of `coverage.out` in place) (best-practice
  gate, enforced by `make coverage`; ratchet: floor(measured) − 1, raise it, never lower it). Never let coverage silently drop.

## Container image

Ship a first-class Docker image: **minimal — the static binary on a distroless base**, nothing
else. Multi-stage build, non-root, no shell. (Decided 2026-11-07: the native
`golang.org/x/crypto/ssh` transport needs no `ssh`/`ssh-keygen`/`ssh-keyscan` in the image, so
the earlier Alpine + openssh-client + tini image was replaced.)

### Build
- **Multi-stage**: a `golang:<ver>-alpine` build stage **on `$BUILDPLATFORM`** (pinned by digest,
  `GOTOOLCHAIN=local`) cross-compiles the static binary with `GOOS=$TARGETOS GOARCH=$TARGETARCH`
  (`CGO_ENABLED=0 go build -trimpath -ldflags="-s -w"`; no QEMU at build time — keep the runtime
  stage free of `RUN`); the runtime stage copies only the binary.
- **Base**: `gcr.io/distroless/static-debian13:nonroot`, pinned by its multi-arch index digest —
  TLS roots, tzdata and a passwd entry for uid 65532 (`nonroot`, HOME `/home/nonroot`); no
  shell, no package manager, no ssh tools (users run `ssh-keygen`/`ssh-keyscan` on the host).
- **No init**: sshepherd is PID 1 and handles SIGINT/SIGTERM itself — the first signal cancels,
  a second exits explicitly with 128+signo (`watchSignals`), because the kernel ignores default
  signal actions for PID 1. `scripts/docker-gates.sh` proves it against the built image.
- **Hardening**: run as a **non-root** user (e.g. UID 65532), compatible with a read-only
  rootfs, no secrets baked into layers, `ENTRYPOINT` = the binary. Pin every base image by digest.
  The smoke enforces it: `--version`/`--help`/PID-1 runs use `--read-only --cap-drop ALL
  --security-opt no-new-privileges`.
- **Pins**: every container image is pinned by digest in a Dockerfile (the release image in
  `Dockerfile`, the scanners and sshd test images in `ci/images/`); Dependabot's docker
  ecosystem covers `directories: ["/", "/ci/images"]` (the sshd test images: alpine 3.24.3,
  debian 13.6-slim, rocky 10.2). Go tools are pinned in the Makefile and bumped by hand.
- **Multi-arch**: build `linux/amd64` + `linux/arm64` once with `docker buildx`; gate each variant
  with `scripts/docker-gates.sh --platform OS/ARCH`.

### Docker checks (CI on both arches, and on every release's pushed digest before it is tagged and signed)
- **hadolint** — lint the `Dockerfile` for best-practice violations.
- **Trivy** — `trivy image` scans the built image for OS + Go-dependency CVEs (fail on
  HIGH/CRITICAL); `trivy config` lints the `Dockerfile` for misconfiguration.
- **dockle** — image linter / CIS checks (non-root, no setuid surprises, no leaked secrets).
- **Architecture gate** — the binary's ELF machine must match the image platform (`docker-gates.sh`).
- **Smoke test** — `docker run --rm <image> --version` (and `--help`) must succeed, hardened
  (read-only rootfs, no capabilities, no-new-privileges).
- **Size & user gates** — assert the final image stays under a budget (e.g. < 30 MB) and does
  not run as root.
- **PID-1 signal gate** — two SIGTERMs to a blocked container must stop it with exit 143.
- **Provenance** — generate an image SBOM (`syft <image>` or `buildx --sbom`), attach build
  provenance/attestations, and sign the image with `cosign`; the verify identity is pinned to
  `release.yml@refs/tags/vX.Y.Z` with trigger `push`. Keep base images fresh via
  Dependabot/Renovate.
- **Release binaries** — the `binaries` matrix (linux/darwin x amd64/arm64, `make dist`,
  `--version` check, `govulncheck -mode=binary` on linux) and `binaries-arm64-run` (native arm64
  execution) feed `release-binaries` (after publish, tag push only; the only job with
  `contents: write`), which writes `SHA256SUMS`, runs cosign `sign-blob` keyless and
  `verify-blob`, then `gh release create` (`docs/release-notes/vX.Y.Z.md`, if present, above the
  generated notes). Upgrade notes wait in `docs/release-notes/next.md`; the release commit renames it
  to the version, and `verify-ref` refuses a tag push whose commit still has `next.md`. Exactly two jobs hold `id-token: write`: `publish`
  and `release-binaries`, and both run in the `release` environment
  (the owner approves each release; only `v*` tags may deploy).

## License

Apache License 2.0 (permissive + explicit patent grant — chosen for broad adoption,
including corporate use, while protecting contributors and users).

## Status

SSHepherd uses released x/crypto v0.60.0 for hybrid host verification and private-file signing. Host CA pins authorize certificates only. Audit accepts trusted per-host OpenSSH patch inventory and supports an audit-only strict hybrid key exchange pilot. Audit reports the initial negotiated SSH key exchange and its protection for each hop of a destination route in text and JSON, including authenticated hops of a failed read. See `docs/guide/audit.md`. Servers can require hybrid KEX on their complete route and opt in to managing OpenSSH composite authorized keys. Inventory-only remains the default. Rotate supports a fresh replacement-only login proof to finish a staged overlap.

Early development. In place: a user-facing `README.md` covering install, the manifest
schema, every command and flag, exit codes, and the write-path safety model (keep it
current — see the README section above); full quality/security/container scaffold
(Makefile, golangci, CI, lefthook, Dockerfile), a CLI skeleton, and
`internal/authkeys` (single-line
`authorized_keys` parser). Four vertical slices are implemented: read-only drift
**`audit`** (specced in `docs/superpowers/specs/2026-07-06-audit-slice-design.md`) and
**`import`** — an OpenSSH client config → manifest converter built on `internal/sshcfg`
(specced in `docs/superpowers/specs/2026-07-09-import-ssh-config-design.md`), which also
derives `users:`/`access:` from `IdentityFile` `.pub` files via `internal/identity`
(specced in `docs/superpowers/specs/2026-07-09-import-identityfile-users-design.md`).
The manifest supports **operator users** (`operator: true` — fleet-wide,
protected management keys) and **wildcard access** (`servers: ["*"]` with
`except:`); audit renders missing operator keys as CRITICAL, and
`import --operator-key <key>` marks them at import time (specced in
`docs/superpowers/specs/2026-07-10-operator-users-wildcard-access-design.md`).
The third, **`adopt`**, reads every server's actual `authorized_keys`
through the audit pipeline and generates a complete manifest — unknown keys
become users, known users' keys found beyond their grants extend access
(specced in `docs/superpowers/specs/2026-07-10-adopt-fleet-discovery-design.md`).
CLI-wide leveled logging is in place: `-v/--verbose`, `-q/--quiet`, and
`--color auto|always|never` on the root command, phase-level progress at
normal verbosity, per-SSH-stage detail at debug, and a colorized audit
report — all degrading to plain text on non-TTY/`NO_COLOR`/`TERM=dumb`
(specced in `docs/superpowers/specs/2026-07-10-logging-verbosity-color-design.md`).
Audit is scriptable: `--json` emits a machine-readable report (schema 1)
and exit codes are monitoring-style — 0 compliant, 1 drift/unreachable,
2 critical drift, 3 tool error (specced in
`docs/superpowers/specs/2026-07-16-audit-json-exit-codes-design.md`).
Servers may set `authorized_keys_file` to override the audited path
(absolute or `~/`-relative; injection-safe via validation + POSIX
single-quote escaping; specced in
`docs/superpowers/specs/2026-07-16-authorized-keys-file-override-design.md`),
and fleet-scale fan-out benchmarks (`make bench`) back the
`--parallel`/timeout tuning question with data.
The write-time comment policy is decided (`comment` → inline → `name`;
`config.DesiredComment`), manifests warn on multi-key `comment:`, and
`audit --comments` opt-in reports comment drift, informational only
(decided in `docs/superpowers/specs/2026-07-16-comment-policy-memo.md`).
`adopt --merge` appends discoveries to an existing manifest while
preserving its comments via the new `internal/manifest` package
(specced in `docs/superpowers/specs/2026-07-16-adopt-merge-design.md`).
`import --merge FILE` (merge slice 2) reconciles a fresh ssh-config
conversion against an existing manifest via the new pure
`internal/reconcile` package — strictly additive, manifest-wins conflicts
with loud warnings, fingerprint-first user identity, adopt-style access
extensions for known keys, byte-identical no-op re-runs (specced in
`docs/superpowers/specs/2026-07-19-import-merge-design.md`; exposes
`config.Covers`/`config.ExceptCarveOut` and a servers append on
`internal/manifest`). The `--parallel` default is 32, tuned from the
fan-out benchmarks (Tuning resolution in the audit spec, 2026-07-19).
The fourth slice, **`apply`**, is the first write path: full-file render
of each server's `authorized_keys` from the manifest (comment policy via
`config.DesiredComment`, managed header, operators first), two-phase
plan → confirm (TTY prompt / `--yes` / `--dry-run`) → write, byte-exact
convergence, and a self-lockout guard that refuses any write leaving no
held key (agent or `--identity`) on a server. Writes are atomic (remote temp + rename,
`umask 077`, noclobber), preceded by a `.sshepherd.bak` backup and
followed by an in-session verify re-read; symlinked targets and
unparseable files are refused. Built on the extracted `internal/sshconn`
(shared connection glue + session-key recorder), `internal/sshwrite`
(remote write protocol), and `internal/apply` (plan/guard and the phase-2 fan-out behind a
writer seam; it imports no transport; it still holds the revoke/rotate presentation, which
follow-up F-ARC-4b would move out),
with a dockerized integration matrix and the first full E2E loop
(adopt → apply → audit) — specced in
`docs/superpowers/specs/2026-07-19-apply-slice-design.md`, planned in
`docs/superpowers/plans/2026-07-19-apply-slice.md`. `revoke`/`rotate`
then landed as their own commands on top of it (below).
A whole-repo **review-hardening pass** (53 findings, specced in
`docs/superpowers/specs/2026-10-16-review-hardening-design.md`) then landed:
apply's write is one guarded remote script per server (symlink/ownership
refusal plus a StrictModes-style ancestor walk, `mkdir` lock, compare-and-swap
against the plan snapshot via length + POSIX `cksum`, `.bak` + one-time `.orig`
backups, length-checked upload before `mv`), followed by verify, moving a
non-empty `~/.ssh/authorized_keys2` aside, and a fresh login probe offering only
the surviving held keys that must run a probe command (catching forced
`command=`) — a REJECTED login check restores the previous file under a fresh lock and
compare-and-swap (a login that never finished authentication keeps the new file, UNPROVEN); the guard ignores `cert-authority`/`principals=` lines and
re-runs after the prompt; option loosening is highlighted; Ctrl-C stops new
writes while started ones finish, and an interrupt before any write (or during
audit/adopt) exits 3 with nothing rendered or written.
Audit gains options-drift, duplicate-entry and unmanaged `authorized_keys2`
drift classes, classified `error_kind`s, and exit 2 for changed/`@revoked`
host keys. Transport: context cancellation, `exec /bin/sh -c` for any login
shell, host-key algorithms ordered from `known_hosts`, granted keys offered
first, `known_hosts` parsed once, and the hermetic `internal/sshconn/sshtest`
server. The manifest is stricter (single document, OpenSSH option allow-list,
type/blob match, no whitespace/control runes in server fields, one entry per
remote target, no empty grants, no `%`/trailing `/` in
`authorized_keys_file`); import matches `ssh -G` more closely (Include context,
trailing `#`, HostName/IdentityFile tokens, `.pub` identities, same-target
collapse, proxy warnings) with shared naming in `internal/naming`. Tooling is
pinned (tools, actions by SHA, images by digest), `make check` ends in the
coverage gate, CI runs daily vuln/fuzz, and tagged releases publish a signed
multi-arch image.
**Key-file authentication** (specced in
`docs/superpowers/specs/2026-10-16-identity-keyfile-auth-design.md`, planned in
`docs/superpowers/plans/2026-10-16-identity-keyfile-auth.md`): `audit`,
`adopt` and `apply` take repeatable `--identity PATH` plus
`--identity-passphrase-file FILE` / `--identity-passphrase PATH=FILE`
(TTY prompt as the last resort; no passphrase env var or flag value), in union
with the agent (agent optional once a key file is given). The new
`internal/keyfile` does the OpenSSH permission rule on the opened descriptor
(pipes exempt), container classification before any prompt, read-once
passphrase files and a foreground-only `/dev/tty` prompter; `sshconn.Credentials`
is the run's one credential source (`Signers` before the dial, `Held` with
sources, certificates offered but never held); `sshread.CheckCredentials`
replaces the agent preflight. apply's guard and probe (production offer order)
reason over every held key, refusals list each key with
its source, and an agent-only-survivor warning flags a stray agent satisfying
the guard for a headless run. Headless rotation (old + new `--identity`) is
covered end to end by the integration suite.
**`revoke` and `rotate`** (specced in
`docs/superpowers/specs/2026-10-23-revoke-rotate-design.md`, planned in
`docs/superpowers/plans/2026-10-23-revoke-rotate.md`): `revoke USER...`,
`revoke --key KEY...` and `rotate USER --old KEY --new KEY` edit the manifest
comment-preservingly (`internal/manifest` gains `RemoveUser`/`RemoveKey`/
`ReplaceKey`/`SetOperator`) and push the edit through apply's pipeline over the
affected servers only (`apply.Affected`, a rendered-bytes diff; sole-grantee
servers are warned, never emptied). KEY is a SHA256 fingerprint, a key line or a
`.pub` path (MD5, certificates and private keys refused; errors never quote file
contents). Operator targets need `--operator`. The edit is always confirmed and
saved once — after the prompt, before the first write — under a flock sidecar
with a compare-and-swap and an atomic rename keeping mode and owner; `--dry-run`
saves nothing, `--no-apply` saves without connecting. apply, revoke and rotate
share one run body (then `runApply(applyRun)`; since P14 S4 `runWorkflow(applySpec)`
over `internal/workflow.Apply`), and plain `apply` re-checks the manifest before
writing (skipped for a piped `--config`, which edits refuse).
Count strings in CLI messages are pluralized (three report strings still are not:
audit's `HOST KEY ALERT`, apply's `option(s)` and the guard's `none of the %d keys`);
follow-up hints carry the run's own flags and are paste-ready (double quotes inside
the `'…'`); usage errors print plain `error:` even under `-v`; every command's
`--help` has examples and exit codes; audit, adopt and apply share
one fleet-read setup (`cmd/sshepherd/fleet.go`); a missing manifest points to
`import --servers-only`. The E2E loop is adopt → apply → revoke
--key → audit → rotate → audit, plus a headless `rotate`.
Review remediation W1: authorized_keys option meaning lives in one table
(`internal/authkeys/options.go`) used by manifest validation (a malformed
`expiry-time` now fails the load), apply's loosening highlight (`verify-required`
restricts; added relaxations flagged via `RewriteRow.Widens`), the lockout-guard
warning and rotate's expiry check; it follows sshd's line semantics (a repeated
`command=`/`from=`/`principals=` is rejected; adopt takes each key from its first
line sshd honors and reports a key as a strict/`--partial` issue only when sshd
ignores every one of its lines; a rewrite of a line sshd ignores, or a further
`permitopen=`/`permitlisten=`, is flagged as loosening). sshcfg `Include` skips cycles and caps reads (1024 files,
1 MiB each), and a `ssh -G` differential test checks sshcfg.
Reports name unowned keys by on-server comment/options, connection errors carry
their remediation as a separate `hint` (text: once per distinct hint; JSON:
additive `hint`; adopt's unreadable-server gate likewise prints each distinct
hint once after the per-server lines), a write-phase failure keeps its transport `error_kind`
(a started server cut by the per-server timeout reports `timeout`; `canceled` is
reserved for `pending` servers), apply
JSON's rewrites gain `widens`, and Ctrl-C stops audit's fan-out without dialing
queued servers.
Write-failure semantics (P08, specced in `docs/superpowers/specs/2026-11-08-write-failure-semantics-design.md`): the post-write login check is sorted by the stage it reached (`classifyProbe`); a login that never got past authentication is retried and then reported UNPROVEN with the file kept, a refused login or anything after a successful one restores it. Exit 2 now also covers an unrestored lockout, a rollback that puts back a key on the `revoked:` list and a post-write changed or `@revoked` host key. Locks record owner and age and print their removal command (never removed automatically); a dropped connection reconnects once and re-checks under the lock; moved-aside `authorized_keys2` copies are never overwritten and a keys2-only write leaves `authorized_keys` and `.bak` alone; a mixed-source run proves an unrestricted `--identity` key on its own, warn-only; a serial bump that would overflow the read limit withholds the run. A failed `authorized_keys2` move-back after a rejected login check is `lockout_unrestored` and exit 2, whether `authorized_keys` was restored or never written (keys2 can hold the only key this client can use).
W5 follow-up: all 178 write-failure mutants were run (177 killed, one equivalent), and new tests pin
the dangling-symlink keys2 name, the keys2 fallback refusal, anchored keys2 and lock parsing, the
MaxAuthTries signal on a canceled dial, the lockout messages and the serial-bump oversize check's
scope.
**Audit trust and connection posture** (P09, specced in
`docs/superpowers/specs/2026-11-08-audit-trust-posture-design.md`, planned in
`docs/superpowers/plans/2026-11-08-audit-trust-posture.md`): every read runs a
fail-closed posture probe in its own session (`sshconn.PostureCmdFor`, sharing
`AncestorWalk` with the write scripts); audit grades group-writable, foreign-owned
and symlinked paths as drift and world-writable as critical. Operator keys are
graded over every line sshd honours (`cert_only`, `expired`, `ignored` are critical),
`host_key_type_changed` exits 2, each server is offered only its granted keys
(`--offer-all-keys`, one preflight warning, no automatic retry after an `auth`
failure), and DSA/RSA<2048 keys are policy conflicts through D29 (the save rule
refuses only a save that adds one; a removal-only write proceeds). `critical_reasons`
lists all six classes. JSON stays schema 1.
W6 follow-up: all 150 audit-trust mutants were run (148 killed, two equivalent), and new tests pin
posture output of exactly the capture limit, a root-owned managed file, the keys2 check with the
managed file absent, a posture session that dies, the sanitized JSON posture path, the first
dead-line reason, `--offer-all-keys` on the write dial and a held weak key through `adopt` and
`import --merge`.
The access-model roadmap spec
(P10, `docs/superpowers/specs/2026-11-08-access-model-fleet-reach-design.md`) is approved.
S1, S2, S8, S3a, S3b, S4, S5, S6 and S7 are built;
the other slices are not, and each gets its own plan and the owner's go-ahead. Audit's claim is narrowed to the managed `authorized_keys` files (D18).
`apply`, `revoke` and `rotate` take `--json` (needs `--dry-run` or `--yes`): one
schema-1 document with plan, per-server outcome and the manifest edit, written
exactly when the run exits 0, 1 or 2 (specced in
`docs/superpowers/specs/2026-11-07-apply-json-design.md`); remote text in both JSON
reports passes through the new `internal/sanitize` leaf.
**`revoke --from-server` and `rotate --keep-old`** (specced in
`docs/superpowers/specs/2026-11-07-revoke-server-keep-old-design.md`, planned in
`docs/superpowers/plans/2026-11-07-revoke-server-keep-old.md`): `revoke USER... --from-server NAME...`
trims per-server access through the new comment-preserving `manifest.RemoveAccess`
(explicit items removed, wildcards gain `except:`, emptied entries and wildcards left
covering no server deleted with a warning; operators, `--key`, `'*'`, unknown servers
and ungranted pairs refused, all problems listed at once), and `rotate --keep-old`
overlaps the old and new keys via `manifest.AddKeyAfter` (options and `expiry-time=`
carried) and prints the `revoke --key OLD` that finishes the overlap. The save
reminder's tail is per edit kind; JSON gains the `remove-access` edit kind and
`keep_old` on rotate entries (schema stays 1). The E2E suite adds a `revoke --from-server`
run and a keep-old overlap → finish loop.
The gates also cover the `//go:build integration` files: `make vet` runs `go vet`
plain and with `-tags=integration`, `.golangci.yml` sets `run.build-tags: [integration]`,
and `make gosec` runs golangci-lint's gosec over those test files (standalone gosec,
pinned at v2.30.0 so it can type-check Go 1.27, skips every `_test.go`; triaged false
positives are `#nosec` lines or source-pinned exclusions) (review remediation P13-0,
OPS-7; plan in `docs/superpowers/plans/2026-11-07-review-remediation.md`).
The write script's owner checks are pinned by real-sshd ownership fixtures
(root-owned `~/.ssh` and `authorized_keys`, a `nobody`-owned override ancestor, root
writing into another user's file), and the login probe is proven against real sshd
(forced `command=`, unmatched `from=`, and a `restrict` negative control); the
sshwrite integration package runs shuffled and twice with each test reseeding its own
user, and the throwaway sshd sets `PerSourcePenalties no` because those tests fail
logins on purpose (review remediation P03 lane B, TST-1). Below that, a unit
matrix pins each of the write script's exit-48 owner checks with one row, run under
sh/dash/bash --posix/busybox through a PATH-stubbed `ls`, plus a committed mutation
self-test (`TestOwnerChecksBite`; a script rewrite updates its `ownerMutants` table,
never deletes the test); `sshtest.ServerConfig.AuthorizedKeysFile` makes the hermetic
server authorize from the written file (re-read per login, honoring `command=` and
`from=`), so the post-write login probe is proven against the bytes a write
installed (review remediation P03 lane A, TST-1/TST-3).
`--help` is snapshot-tested (`cmd/sshepherd/testdata/help/*.golden`); bool flags
render without pflag v1.1.0's `[=true|false]` via `cmd/sshepherd/usage.go`, and the
README flag tables (global flags included) are checked against `--help`, defaults
included (review remediation P01).
The image build cross-compiles on `$BUILDPLATFORM` (no QEMU at build time), and
`scripts/docker-gates.sh [--platform OS/ARCH] [--pull] [IMAGE]` gates one variant of
any local or registry image, starting with an ELF-architecture check (review
remediation P02 lane A, OPS-4).
Releases are gated (tag on master, `make check`, `make integration`, one
cross-compiled multi-arch build gated per arch by digest, then tag/sign/verify, with
signed build provenance), CI checks the shipped Go, gates the image natively on amd64
and arm64 and scans the published image daily, and Dependabot waits 7 days (review
remediation P02 lane B, SEC-6/OPS-1/OPS-2/OPS-3/OPS-4/OPS-6). Every release tag must
point at a commit at or after the release-gating commit `ca50409` (the W0 repair; at
`38c92c0` the publish digest pre-check fails every tag); older commits carry an ungated
or never-publishing release.yml.
**Revocation memory (W4, P04-impl)** (specced in
`docs/superpowers/specs/2026-11-08-revocation-memory-design.md`, planned in
`docs/superpowers/plans/2026-11-08-revocation-memory.md`): the manifest gains `revoked:`
(key and access tombstones; shape errors load-fail, an unknown server in an access entry
is a D1e warning, policy conflicts — a revoked key still listed, a grant over an access
tombstone — load and are reported: audit exit 2, apply refuses those servers, saving
commands exit 3) and `serial:`; the managed header carries `(serial N)`
(`authkeys.Header`/`ParseHeader`, `.orig` decided by `Snapshot.Managed`); apply plans by
the §3 table (newer serial refused unless removal-only, which keeps S; equal-body newer
converged with a note; forged > M+1000 rewritten; header-only writes on a revoke/rotate's
affected servers — the PRD-2 fix); revoke/rotate write tombstones, bump the serial, take
`--reason` and opt-in `--sweep` (exit 2 on a revoked key still installed), `revoke --key`
of an unowned key records it (D1b), a repeated revoke exits 0 (D1c); a confirmed apply
that removes keys bumps the serial (D4b); audit adds REVOKED (critical), access-revoked
(drift), serial-ahead (drift), forged-header and policy-conflict (critical) classes and
JSON fields; adopt never writes `["*"]` and, like `import --merge`, skips tombstoned keys
and access. Exit 2 now also means revoke/rotate `--sweep` found a revoked key (one shared
table, D28).
W4 repair: apply never bumps from a copy a newer server serial proves stale; a repeated
`revoke --sweep` sweeps for the recorded keys; an interrupted sweep keeps its report
(exit 1); unparseable `authorized_keys` lines are unprovable; the save-only sweep's
preflight runs before the save; a deleted wildcard's `except:` becomes access tombstones;
generated user names avoid access-tombstone names; a fresh `import -o --force` warns when
it drops revocation memory.
W4 follow-up: mutation-killing tests pin the unmanaged-first-line full write
(`TestPlanPlantedFirstLineIsAFullWrite`), the header's `^` anchor, the sanitized
`manifest_warnings`, the save-only `--sweep --json` exit 2 and the no-target and
access-tombstone sweeps, and a row-3 write whose kept higher serial pushes the bytes
over the read cap is refused (`TestPlanRemovalOnlySizeCheckSeesWrittenBytes`).
Review remediation W2. Write-path correctness pass (P11): CAS on a snapshot copy
after the upload with `.bak` = validated bytes, per-file flush of the temp and `.bak`
(never a global `sync`), refusals create nothing (even through `..`), one
`OfferOrder` for every connection and the probe, keys2 on equivalent default
spellings, no-grant + keys2 refused, `sanitize.RemoteSnippet` bounds remote stderr
and handshake/disconnect text. A refused or failed write removes only the directories it
created; `.orig` is flushed too; a rejected session channel's text is bounded like
stderr; the keys2 probe also follows a symlinked managed file. One offer order (`OfferOrder`/`OfferRank`, now in `internal/authkeys`:
plain, then from=/expiry-time=/restrict, then command=, then cert-only; stable in
manifest order) now feeds `GrantedFingerprints` and the post-write probe, so the
probe proves the key the next run logs in with (no `--identity` preference, D31,
WP-5); a no-grant server whose `authorized_keys2` holds keys is refused (exit 1),
agreeing with audit (D30, COR-2).
Manifest store and revoke names (P12): every manifest write goes through
`internal/manifest`'s store (`Store.Save` for revoke/rotate and in-place
`adopt`/`import -o FILE --force`: lock with a no-follow, owner-checked sidecar,
changed-since-read refusal, mode and owner kept; `WriteFile` for new files); fresh
and merged manifests share one encoder from the config types, guarded by a
reflection round-trip test; `revoke NAME` resolves manifest users first;
`adopt --partial` refuses a zero-read fleet (exit 3), exits 1 when some servers
went unread, and reports `read X of N`; a server with only unusable lines is marked
partly read, not unreadable.
CI and gate hygiene (P13, round 1): `make fuzz` discovers every `Fuzz*` target and the
daily CI fuzz keeps its corpus; `make check` adds `go-licenses`, and CI scans each push's
commits with `gitleaks git` (`make secrets-history`); `make build`/`dist` and
`go install …@vX` report a real version; FuzzRemote checks the safety property;
scanner images are pinned in Dependabot-visible `ci/images/*.Dockerfile`; the smoke
runs hardened; an informational `bench` job reports benchstat deltas; and tagged
releases attach signed `linux`/`darwin` `amd64`/`arm64` binaries with `SHA256SUMS`
(D7 = 1).
Fuzz oracles and corpus (P13, round 2): every one of the 25 `Fuzz*` targets has a
committed seed corpus, and `FuzzWriteCmds` proves the target path cannot change its
write script outside the `PathAssign` token.
Distro matrix (P13, round 2): integration and E2E run against two sshd containers on
alpine, debian and rocky (a CI and release matrix).
Layering refactor W3 (P14 S2, ARC-3): the error kinds (`ErrorKind` + constants,
`KindedError`, `ErrorKindOf`, `Hinted`/`HintOf`) and `ReadResult` live in the new
stdlib-only leaf `internal/fleet`; `sshconn` and `sshread` no longer import `audit`, and
cmd checks the seam implementations (`audit.KeyReader`, `apply.Writer`) at compile time.
P14 S3 (ARC-4): `internal/apply` imports no transport. The write vocabulary (`HeldKey`/
`SourceAgent`, `MaxRemoteOutput`, `Snapshot`/`SnapshotOf`/`Cksum`, `WriteRequest`,
`ErrWriteNotStarted`, `RefusalError`/`Refused`/`IsRefusal`, `Keys2DisabledSuffix`) lives in
the stdlib-only `internal/fleet`. sshwrite keeps the `Request`/`Snapshot` aliases and the
`SnapshotOf` wrapper, and wraps its four typed refusals in `fleet.Refused`.
`go list -deps ./internal/apply` names no sshconn/sshread/sshwrite/keyfile/x/term/agent/
knownhosts/x/sys/unix.
P14 S4 (ARC-2): the write workflow's ordering (read and plan → confirm → re-list held keys
when a server will be written → commit the manifest exactly once → write) lives in the new
`internal/workflow` (`Apply(ctx, Request)` → `Outcome{Stage, Saved, Plans}`, `Outcome.ExitCode()`;
seams `audit.KeyReader`, `apply.Writer`, `HeldLister`, `Confirmer`, `ManifestCommitter`,
`Reporter`; `ErrWithheld`/`ErrInterrupted`), unit-tested with fakes. cmd keeps preflight,
the confirm gate and `fleetSession`, builds the transport seams in `runWorkflow(applySpec)`
and prints the edit header before the preflight, as before. The plan predicates
(`CountChanges`, `NothingCanLand`, `AnySurvivor`, `AnyConverged`) are exported from
`internal/apply`. `go list -deps ./internal/workflow` names no transport, cobra or x/term.
Layering is machine-enforced (P14 S5, ARC-8): `.golangci.yml` depguard rules `domain`
(config/authkeys/manifest/reconcile/adopt/apply/audit/workflow never import
sshconn/sshread/sshwrite/keyfile, x/term, ssh/agent, ssh/knownhosts, x/sys/unix or
cobra; manifest's store lock uses the stdlib `syscall`), `transport`
(sshconn/sshread/sshwrite never import audit/apply/adopt/workflow or cobra) and
`fleet-leaf` (internal/fleet non-test code is stdlib only), plus the transitive
`make layering` check (in `make check`) over every domain package and the fleet leaf
(`LAYER_DOMAIN_PKGS`). The rules cover test files too, with no
exclusions: apply's and adopt's tests build classified, hinted errors from the fleet
vocabulary (apply's `testDialHint` mirror is pinned to `sshconn.DialHint` by sshconn's
`TestAuditGoldenCarriesDialHint`), the write-connect timeout contract test
(`TestJSONWriteConnectTimeoutIsTimeout`, real `FleetWriter` against `sshtest`) lives in
cmd, and `OfferRank`/`OfferOrder` moved from `audit` to `internal/authkeys`, so the
sshwrite integration test no longer imports audit.
Test hardening (P14 lane T): mutation-killing tests now cover apply's `applying N servers`
plural and its granted-key-first offer order on the read and write dials, every
manifestError call site (missing and invalid, per command), the ` · options:` suffix's
owner/former guards in the audit and apply reports, the canceled-dial hint suppression, the
REFUSED-row hint, audit's queued-server release on Ctrl-C (COR-7), and explicit z/UTC expiry
rows. The `ssh -G` differential compares alias sets both ways (deliberate skips are recorded
in `skippedOnPurpose`) and ProxyJump/ProxyCommand. `TestRootVersionUsesResolved` fails if
`--version` bypasses `resolveVersion`.
P14 S6 (TST-7): the layering pass also gates coverage on production packages (`COVERAGE_MIN` 93):
`make coverage` drops the test-support packages `internal/sshconn/sshtest` and `internal/testkeys`
from `coverage.out` in place (keeping the `mode:` header, so CI's artifact names are unchanged)
and fails if either path is still in the profile after the filter;
the measured production total was 94.8% at `2010589` (93.3% with the helpers), and the minimum
ratchets as floor(measured) − 1, raised and never lowered.
W3 follow-up: mutation-killing tests pin the workflow's verbatim Confirmer/Committer
errors and its "applying N servers" log before the held-key re-list (logs and seam calls
recorded in one sequence), the edit header printing before a failing preflight, and the
edit commit guard's converged escape (a vanished agent still saves when an affected
server already holds the edited render).
**`audit --server`** (P10 S1, OP4, PRD-11; specced in
`docs/superpowers/specs/2026-11-08-access-model-fleet-reach-design.md`, planned in
`docs/superpowers/plans/2026-11-09-p10-s1-validate-audit-server.md`): `audit --server NAME`
(repeatable) restricts the read, adds `summary.skipped`, and still exits 2 on a policy
conflict about another server (OP4). `Config.ManifestWarnings` replaces `TombstoneWarnings`
and carries every load warning in JSON, each with a kind (`Config.warn` records both
forms). `selectServers` moved to `cmd/sshepherd/fleet.go` and `readFleet` takes its targets.
**`validate`** (P10 S1, D25, D25a, PRD-11; same spec and plan as `audit --server` above):
an offline manifest check (`--known-hosts`, `--strict`, `--json`) that never dials. It
warns about a missing default known_hosts, each server with no recorded host key, and a
manifest the editor refuses, and exits 3 on a policy conflict, including a granted weak
key. `--json` writes a schema-1 document on every exit 3 except an unreadable manifest, a
bad flag or a bad explicit `--known-hosts`.
**Flag renames (P10 S2, D26, UX-7)** (specced in section S2 of
`docs/superpowers/specs/2026-11-08-access-model-fleet-reach-design.md`, planned in
`docs/superpowers/plans/2026-11-09-p10-s2-flag-renames.md`): `import --operator-key PATH`,
`revoke --from-server NAME` and the `--identity-passphrase PATH=FILE` varname replace
`--operator`, `--server` and `KEY=FILE`, with no aliases (no release has shipped, so the
old names are unknown flags, exit 3). `apply`'s `--server` keeps its name because it only
restricts a run, so `revoke`'s apply-phase hint still prints it; `revoke`/`rotate`'s bool
`--operator` keeps its name; `--merge` keeps both names with clearer help. No exit code or
JSON field changed.
**`import --json` and `adopt --json`** (P10 S8, owner rule, OP3; specced in section S8 of
`docs/superpowers/specs/2026-11-08-access-model-fleet-reach-design.md`, planned in
`docs/superpowers/plans/2026-11-09-p10-s8-import-adopt-json.md`): every command now offers
`--json`. Both write one schema-1 discovery and warnings report on stdout; the manifest goes to
`-o` (`output.written`) or into the `manifest` field, byte-identical to a plain run, and logs
stay on stderr. A manifest that is not UTF-8 (a no-op `--merge` of a UTF-16 file) is refused
without `-o` (exit 3, no document), because a JSON string cannot hold its bytes. `adopt` writes a document on exit 0 and 1 (`emitted` says whether a manifest was
produced) and on exit 3 only for `--partial` with no server read; `import` only on exit 0.
`unreadable` (with `error_kind`) holds transport failures and `line_issues` the lines adopt
could not use. `adopt.Plan.Warnings` and `reconcile.Plan.Warnings` are structured
(`Warning{Kind, …, Message}`, stderr still prints `Message`), `internal/adopt/json.go` renders
adopt's document, and `cmd/sshepherd/import_json.go` renders import's and holds the one
collector that assigns kinds to its string warnings. Command bodies moved to `adoptRun` and
`importRun`.
**Server tags and `@tag` selectors** (P10 S3a, D20, D20a, PRD-5; section S3a of
`docs/superpowers/specs/2026-11-08-access-model-fleet-reach-design.md`, planned in
`docs/superpowers/plans/2026-11-09-p10-s3a-server-tags.md`): `tags:` on a server and `@tag` in
`access: servers:` (mixed with names, in manifest order, with `except:` on any selector) expand
inside `expandServers`, so `c.grants`, `DesiredFor` and `apply.Affected` keep their shape
(`TestTaggedManifestMatchesFlatTwin` is the equivalence test). `config.ServerNameIssue` reserves
`@…` server names, an unknown tag is a load error, and an `@tag` never covers a server not in
the manifest yet. `internal/config/selector.go` holds `entryApplies`, `entryCovers` and
`entryDirect`. A tombstone over a tag-only grant **blocks** it (`blockTombstoned`, `c.blocked`,
kind `tombstone_blocks_grant`) instead of conflicting, while a name or `*` in any of the user's
entries stays a D29 conflict. A non-operator `*` reaching a root account warns once per entry
(kind `wildcard_root`). `Covers`' `c.blocked` check is load-bearing only from S3b.
`manifest.RemoveAccess` handles selector entries: named items are removed, servers a selector
still reaches go to `except:`, and an entry left with no name and only excepted members is
deleted. `revoke --from-server` refuses `*` and `@tag`; `accessTombstones`' logic is unchanged,
because `ExceptCarveOut` now answers for any selector entry, and `no_grants_left` is now
`KeepsServers == 0`, so an entry a tombstone wholly blocks reports no access left.
`FuzzRemoveAccess` is the 23rd `Fuzz*` target.
`import` skips an alias that starts with `@` with an `unsafe_host` warning (`dropUnsafeHosts` uses
`config.ServerNameIssue`), so a generated manifest always loads.
**User groups** (P10 S3b, D20b, PRD-4; section S3b of
`docs/superpowers/specs/2026-11-08-access-model-fleet-reach-design.md`, planned in
`docs/superpowers/plans/2026-11-09-p10-s3b-user-groups.md`): `groups:` (name in tag shape, members
known users, listed once; an empty group warns, kind `empty_group`) and `access: - group: X`
(exactly one of `user:`/`group:`) expand to one grant per member inside `validateAccess`, so
`c.grants`, `DesiredFor` and `apply.Affected` keep their shape (`TestGroupManifestMatchesFlatTwin`
is the equivalence test). `entryApplies` answers for membership; `Covers` and `ExceptCarveOut` read
it, so a group's `except:` carves out for every member. A group entry is never direct:
`directlyGranted` and `accessConflicts` read `a.User`, so a tombstone over any group grant is
blocked for that member only (`blockEntry`, `tombstone_blocks_grant`), and `Covers`' `c.blocked`
check is load-bearing (a group `*` or literal matches its raw scan).
`groups:` flows through `manifest.Draft`/`GenerateWith` (omitted when empty, after `users:`), and
`requiredKeys["Access"]` no longer lists `user`, so a group entry regenerates without a junk key.
`RemoveUser` drops the name from every `groups[].members` (a group left empty stays and warns) and
reports `UserRemoval.Groups`, shown in the edit header and on `remove-user` JSON as `groups`.
`revoke USER --from-server S` is refused when `Config.GroupGrantsReaching` is non-empty, with or
without a direct grant (exit 3, nothing saved); a blocked member gets the D1c note. `NoGrantsLeft`
stays the S3a count, which already answers for groups through `Covers`, so `HasAccessEntry` was not
added. `accessTombstones` and `forgottenCarveOut` read `Config.OwnExceptCarveOut`, so a group's
`except:` is not memory for a personal trim (D1a); `ExceptCarveOut` stays group-aware for adopt and
reconcile. `TestE2EGroupGrant` is the E2E (fixture accounts `grpa`, `grpb`). `FuzzRemoveAccess` skips a
pair a group grant reaches, because `revoke` refuses it.
**`protected: true`** (P10 S4, D21, D21a, PRD-7; section S4 of
`docs/superpowers/specs/2026-11-08-access-model-fleet-reach-design.md`, planned in
`docs/superpowers/plans/2026-11-09-p10-s4-protected.md`): `User.IsProtected()` (`operator:` or
`protected:`) decides the critical tier, the `--operator` gate and written-first order;
`Config.FleetWide(name)` (an operator with no `user:` entry holding `*`) decides the implicit
grant. An operator's own `*` entry and its `except:` replace the implicit grant; a group's `*` does
not. `DesiredFor` emits protected-and-granted keys first in users order, then the rest in access
order. `GrantCount`, `blockEntry`, `serversRendering` read `FleetWide`. An `@tag` or literal `user:`
entry for a fleet-wide operator warns (`operator_grant_redundant`, exit 0, `validate --strict` 1).
`render_operator_unchanged.golden` was taken from pre-S4 code and is never `-update`d.
Audit grades every protected key: `criticalReasons` and the `CANNOT LOG IN` row read
`IsProtected()` (a protected non-operator's rows say `protected key`, an operator's, however
scoped, `operator key`), `critical_reasons` gains `protected_missing` and
`protected_cannot_log_in`, and JSON key objects carry `protected: true` (additive, set only for a
non-operator) beside `operator: true`, so a report with no protected user is byte-identical.
`operatorGate` gates every protected target (`revoke`, `revoke --key`, `revoke --from-server`,
`rotate`, a group membership change through `revoke USER`); `gateRefusal` keeps the fleet-wide
wording only when every name is a fleet-wide operator. `editPlan.acknowledge` splits acknowledged
targets into `EditSummary.Operators` and `Protected` (JSON `edit.protected`, additive), which print
`OPERATOR:` / `PROTECTED:` and the `PROTECTED A, B: ` prompt prefix. `revoke --from-server` may
trim a protected non-operator with `--operator` (D21a, `accessGate`); an operator stays refused, a
D1c no-op needs no acknowledgement, and `--operator` still needs a protected target among the named
users. The gate is per target, whether or not the user holds a grant, and a header note's `sshepherd
revoke` hint carries `--operator` while the user stays protected (`Edit.StillProtected`).
`clearEmptiedOperators` reads `u.Operator`: a protected user keeps its flag with no keys. `planWrite` adds `ProtectedRemovals` (`notes.protected_removals`), the warning
when an `except:` removes a protected key, because the guard judges only this run's keys; a hand
edit that deletes the user cannot be gated. Reconcile's coverage branch and `--operator-key` early
return read `FleetWide`, so a scoped operator's excepted server warns. `TestE2EProtected` is the E2E (fixture accounts `prota`,
`protb`).
**Bastions** (P10 S5, D23, OP2, OP7, OP8; specced in
`docs/superpowers/specs/2026-11-08-access-model-fleet-reach-design.md`, planned in
`docs/superpowers/plans/2026-11-10-p10-s5-bastions.md`): `servers:` entries gain `via:` (a known
server, never itself, no loop, at most `config.MaxViaDepth` = 3 bastions; `Config.Chain` root first,
`Config.Dependents`, `Config.ServerNamed`) and `jump_only: true` (a tunnel only: `config.SelectorMatches`,
`Covers`, `DesiredFor`'s implicit operator grant, `GrantCount` and `serversRendering` skip it;
`access:` cannot name it in `servers:` or `except:`; a tag only it carries is refused; no
`authorized_keys_file`; `jump_only_unused` warns when no `via` names it). One address is one entry
and one route (OP7, `claimAddress`): a repeated target through different hops and two routes to one
`host:port` are load errors until a future `host_key_alias:`.
`sshconn.ConnectWith` stays the one choke point: `dialTarget` reaches a via server over a
`direct-tcpip` channel through a fresh connection to its bastion (`Dialer.Server` =
`cfg.ServerNamed`; no lookup fails closed), one hop per target, never pooled; `Conn` keeps its hop
and raw transport, `Close` always closes the hop, cancellation closes tunnel and hop, and
`setDeadline` moves the hop's socket with `SessionTimeout`. A hop failure is
`sshconn.Error.HopStage` (`fleet.FailedHopOf`, JSON `via_failed`); a `Prohibited` forward is kind
`dial` with `ForwardHint`; a target the bastion cannot reach is the target's own `dial` with
`HopDialHint`. A
`jump_only` hop is offered every held key with no warning. The via host-key hint scans on the bastion.
`fleet.HopLimiter` (`HopCap` 8) is taken in `audit.Run` before the per-server budget; a
`jump_only` row is never read; `host_key_alerts` counts one per failing bastion. The login probe
treats a hop failure as "could not check" (UNPROVEN, never a restore) and, on a bastion, opens
`fleet.WriteRequest.ProbeForward` (a `Prohibited` forward restores). `scripts/integration.sh` adds an
`--internal` network, container C (`hopped`, `hopw`, `hope2e`) and bastion accounts `jump`, `jumpnl`
(nologin), `jumpw`, `jumpnofwd` (AllowTcpForwarding no) on A, which sets `AllowTcpForwarding yes`
globally (alpine's stock config says no).
`import` maps `ProxyJump` onto `via:` through `sshcfg.ParseJump` (fuzzed: `FuzzParseJump`) and
`reconcile.MapRoutes` (hop by alias or host/port/user, explicit `user@`/`:port` must match, at most 3
deep, no hop with two parents, the first hop keeps its own route, no alias the manifest and the ssh
config name for different machines; anything else warns `proxy_not_mapped`). `CollapseTargets` and merge compare routes: one target or one address reached two
ways drops the later host without moving its grants (OP7). Merge adds no grant on a `jump_only`
server (a note), and the fleet set behind `*` compaction leaves it out; `import --json`'s
`new_servers` gain `via`. `FuzzParseJump` is the 24th `Fuzz*` target.
The bastion forwarding guard follows sshd's option order (`authkeys.Forwards`: the last of
`restrict`/`no-port-forwarding`/`port-forwarding` wins); a write's one reconnect that fails at a
bastion (`fleet.FailedHopOf`) is an unknown state, never `lockout_unrestored`; the through-bastion
keyscan hint falls back to `on bastion "NAME": ssh-keyscan …` when a hop user or host is not a
plain word, and puts `--` before a target host with a leading `-`; `TestConnectThroughTwoBastions`
covers a two-bastion chain.
`apply.Execute` writes in levels (`writeLevels` from `ExecOptions.Chain` = `cfg.Chain`, wired in
`workflow`): dependents first, deepest bastion last; a write takes two `fleet.HopLimiter` slots per
bastion before its pool slot and budget. `ClassJumpOnly` is listed, never written, guarded or probed,
and never changes an exit code; `forwardRefusal` (`authkeys.Forwards`: `no-port-forwarding`,
`restrict` without `port-forwarding`, `permitopen=`) refuses a managed bastion write whose first
surviving held key in offer order may not forward to every dependent (F007); `ServerPlan.ProbeForward` feeds the post-write forward probe.
`needsHuman` excludes a bastion's host-key alarm (exit 1). `adopt` reads only non-`jump_only`
servers; `--sweep` prints `not swept: NAME (jump only)` (`sweep.jump_only`). `TestE2EBastion` is the
E2E (container C behind A; accounts `jump`, `jumpnl`, `jumpnofwd`, `hope2e`, `hopped`).
**Co-managed accounts through `preserve:`** (P10 S6, D24, D24a, PRD-8; section S6 of
`docs/superpowers/specs/2026-11-08-access-model-fleet-reach-design.md`, planned in
`docs/superpowers/plans/2026-11-10-p10-s6-preserve.md`): servers gain `preserve:` rules
(`config.PreserveRule`, exactly one of `command:`/`comment:`, an RE2 full match of at most 512
bytes with a literal prefix of at least 4 bytes that matches none of nine probe strings; refused on a
`jump_only` server), compiled at load into `Config.preserve`; the round-trip sample carries both kinds.
`Config.PreserveRuleFor` matches one line (a command rule the dequoted `command="…"` value through
`authkeys.CommandOf`, a comment rule the comment); `authkeys.ScanFile` returns each key with the
comment lines directly above it (header and `authkeys.PreserveMarker` never captured, trailing CRs
trimmed) and `authkeys.RenderKept` writes the kept section; `audit.auditOne` fills
`ServerResult.External` (a fingerprint is kept only when every line holding it matches, never an
owned, revoked or cert-only key) and drops those fingerprints from `Diff.Unauthorized` and
`Duplicates`, so adopt skips them, a no-grant server holding only kept lines converges and P04's
serial rows never count them as removals; audit lists them (`~ … externally managed (preserve:
command)`, JSON `keys.external` with `rule`, additive); apply renders them back (`ServerPlan.Kept`,
`Normalize.EmptyExternalSection`) at both render sites (a §3 row-3 removal-only write keeps them
too), and the session-key note skips a kept key. A bad rule is a load error, exit 3 on every
command. `FuzzScanFile` is the 25th `Fuzz*` target.
Apply prints `note: N externally managed lines kept` on a write and on a converged server
(`keptNote`) and `remove the empty externally-managed section` as its own row; JSON gains
`external_kept` (converged and change only) and `normalize.empty_external_section`, both additive.
`TestPreserveHermetic` drives apply, audit and adopt in-process against `sshtest` (authorizing
from the written file); `TestE2EPreserve` is the E2E (fixture account `presv`).
S6 follow-up: `TestExternalWeakKey` pins the `WEAK` note on an externally managed row (after the
` · options:` suffix) and `key_issues` on JSON `keys.external` (mutants U11/U15), and `TestExternalKeyJSONIsSanitized` the sanitized comment and options there (U13/U14).
**Per-grant restrictions** (P10 S7, D22 = B, OP5, OP6, PRD-6; section S7 of
`docs/superpowers/specs/2026-11-08-access-model-fleet-reach-design.md`, planned in
`docs/superpowers/plans/2026-11-10-p10-s7-restrictions.md`): `access:` entries take `options:`
(restricting options only, `authkeys.IsRestriction`; no name already on a reached key line,
compared through `FindOption`), appended after the key line's options on the servers the entry
grants (`config.keysOn` over `grantSources`: a fleet-wide operator's implicit grant first, then
entries in order; none for a blocked pair or a `jump_only` server), so `DesiredFor` returns
per-server copies and audit drift, `apply.Affected`, `Survivors`, `OfferOrder`, the `Loosens`
highlight and S5's forwarding guard follow with no code. Two grant sources giving one key
different sets on one server (`authkeys.SameOptions`: order, repeats and name case ignored) are a
D29 policy conflict, kind `restriction_conflict`, one per user and pair of sources naming every
server where that pair is the first disagreement (a server appears in one conflict per user); a
blocked grant and a keyless user never clash. Each grant option is one clause: `authkeys.CheckOption`
reads a quoted value as sshd's opt_dequote does, so a value that closes before the option's last
byte is refused (`has an unescaped '"' inside its quoted value`). Otherwise one YAML item could
add re-enablers, `cert-authority` or a second key to the rendered line. IgnoredBySSHD applies the
same rule, and FuzzCheckOption checks that an accepted option parses back as one clause on the
same key (W16 repair). A grant's passed
`expiry-time=` warns (`key_expired`). `FuzzLoad`'s `checkGrantOptions` oracle pins the prefix,
restrictions-only and sources-equal-render rules. Lane `grants` (round 1) was the fail-closed
intermediate (plan gap 14): until lane `write` landed, revoke and rotate refused to save over a
clash, so no release tag may point at its commit (nor at lane `audit`'s).
Audit fills `ServerResult.Clashed` from `Config.ClashedKeys` and `optionsDrift` skips those keys
(text, JSON, Compliant); the conflict itself rides the existing `policy_conflicts` path (critical,
exit 2, OP4 under `--server`).
Apply refuses a clashed server through `restrictionRefusal` with the save-neutral
`ServerPlan.ClashRefused` (`NothingCanLand` skips it like `WeakRefused`, so revoke and rotate still
save, OP6; a revoked-kind conflict on the same server outranks it). cmd's save rule splits:
`editConflictRefusal` (revoke, rotate) never refuses a clash; `conflictRefusal` (adopt,
import --merge) refuses only a clash on a (user, server) pair the loaded manifest did not have
(`addedClashes`). The apply, revoke, rotate, adopt and import `--help` footers name the conflict
kinds a kept manifest refuses on (revoked-key, revoked-access) and the ones a save may not add (a
weak key; for adopt and import, a restriction conflict). With lane `write` in, the fail-closed
intermediate of lanes `grants`/`audit` is over.
`TestE2EGrantRestrictions` is the E2E (fixture accounts `rsta`, `rstb`).
**Owner follow-ups F1** (decided 2026-11-10; planned in
`docs/superpowers/plans/2026-11-10-p10-f1-owner-followups.md`): a fresh `import -o FILE --force`
also warns (kind `manifest_settings_dropped`, one line per kind, each ending with `--merge FILE`)
when FILE holds `operator:`/`protected:` marks the fresh output does not carry (matched by key;
a user stays marked only when every one of its keys has a marked fresh owner),
`groups:`, server `authorized_keys_file:` overrides (owner-approved gap 4), `tags:`, `via:` routes it
does not reproduce, `jump_only:` or `preserve:` rules (`cmd/sshepherd/import_settings.go`,
`freshDrops`). The drop warnings, the revocation-memory line included, are logged only after the
manifest is written (text) or placed (`--json`), so a refused write (no `--force`, a symlinked
`-o`) prints none of them (F1 repair).
apply's plan shows a write that adds the `preserve:` marker as its own row, `(preserve:) add the
externally-managed section marker` (`Normalize.ExternalSection`, JSON
`normalize.external_section`, additive), instead of `(formatting) normalize: whitespace/format`.
`sshconn.Exec` opens its session through `openSession`: it stops waiting when ctx ends or after
`SessionOpenTimeout` (10 s; callers with `context.WithoutCancel` are bounded too), closes the
client and returns the `ErrSessionNotOpened`-marked error with kind `timeout` (or ctx's kind),
so x/crypto's dying-connection race can no longer hang a run (its goroutine may stay blocked
until exit); `sshtest.ServerConfig.SilentSessions` makes it testable. sshread and sshwrite keep
their meaning (the stage-1 "never started" rule, the login check's REJECTED verdict).
Merge fix: `handshakeKind` counts a failure once ctx's deadline has passed as `timeout` even
before `ctx.Err` is set (`pastDeadline`), because a via target's hop socket shares the deadline
and can end the tunnel first (`TestConnectThroughHopDeadlineAndCancel` failed 3-6% under `-race`).
**Review wave 1** (planned in `docs/superpowers/plans/2026-11-11-review-wave-1.md`).
Parser: F002/F009: `authkeys.ParseLine` reads a line as sshd does (`internal/authkeys/sshdread.go`:
C-string cut, space/tab fields, b64_pton whitespace skip and strict padding, exact type tokens
including rsa-sha2-*); `TestParseLineReadsLikeSSHD`, audit's
`TestRevokedKeyInAnSSHDOnlyLineIsCritical`. F003/F025: value validators in
`internal/authkeys/optionvalues.go` used by `CheckOption` and `IgnoredBySSHD`, `touch-required`
(restricts) and `no-verify-required` (neutral) in the table; `TestOptionValues`,
`TestOptionValuesRefusedAtLoad`, `TestOperatorLineWithABadValueCannotLogIn`. F008: invalid UTF-8 is
unsafe (`RenderTextIssue`, `CheckOption`, `ServerFieldIssue`, `authorized_keys_file`, new
`LineTextIssue`), any manifest string field holding it is a load error (`config.invalidUTF8`),
`audit.ServerHead` sanitizes; `TestParseRefusesInvalidUTF8`, `TestBuildRefusesUnreadableRemoteText`.
F009: `internal/authkeys/sshdmodel` is a separate port of sshd's line acceptance, the oracle of
`FuzzParseLine` and `FuzzCheckOption` (test support, imported by no production code).
Transport (F001, F011, F012, G016): a host certificate whose signing CA or certified key is
`@revoked` is `host_key_revoked` (exit 2), read from the known_hosts snapshot
(`KnownHosts.revokedCertPart`) and never from x/crypto's text, including a revoked CA whose
`@cert-authority` line is gone (rows in `TestConnectHostKeyFailures`). `sshread` ties the whole
connection and its hop to ctx with an `AfterFunc` until the read returns, so Ctrl-C ends a read on a
silent peer at once (`TestCancelEndsAReadOnASilentPeer`, direct and through a bastion); the write
path keeps its detached ctx. `forwardFailure` counts a failure past ctx's deadline as `timeout`
(`TestForwardFailurePastDeadlineIsTimeout`, `TestConnectForwardNeverAnswersIsTimeout`). A handshake
that ends before the server's banner (`bannerWatch`, `droppedBeforeBanner`: EOF, reset or broken
pipe) carries `sshconn.PenaltyHint`. Integration container D keeps the default `PerSourcePenalties`
and `TestE2EPerSourcePenalties` pins audit's report (handshake, the hint, exit 1);
`TestProbePenaltyDropStaysTransient` pins the login check's reading of the same error (retried, then
UNPROVEN). `sshconn.RouteCmd` is the exported route builder behind `keyscanCompareCmd`, for lane
`write`'s G017.
Editor (G001, G009, G020): `manifest.Load` refuses YAML merge keys (`<<:`, tagged `!!merge` or
spelled `<<`) as `UnsupportedError`, like anchors (`checkMappingKey`; `TestLoadRefusesMergeKeys`,
`TestMergeKeyRevokeFromServerRepro`, merge-key seeds in `FuzzManifestEdit` and `FuzzRemoveAccess`,
and a `TestRevokeUsage` row: revoke --from-server exits 3 and saves nothing). G020: KEY step 2
accepts only the `ssh-keygen -l` shape (`keygenOutput`), so a key line whose comment holds `
SHA256:…` is that key line (`TestClassifyKeyArg` rows; `FuzzKeyArg`'s oracle: a parseable key line
never gets another key's fingerprint). G009 (repaired): the /dev/tty prompt never catches SIGTSTP/SIGTTIN/SIGTTOU (once os/signal
catches one, Go keeps its handler and drops the signal, so Ctrl-Z stopped nothing and echo came back
on); the process stops as any program does, and on SIGCONT, from the foreground only, the prompt
turns echo off again over the current termios and rewrites itself. `TestTTYJobControlRealProcess`
re-executes the test binary as a job-control shell on a pty and checks a real stop, no echo after
fg, a working Ctrl-Z after the prompt and an inherited-ignored SIGTSTP (`TestTTYResumeTurnsEchoOffAgain`,
`TestTTYBackgroundResumeLeavesTerminalAlone`, `TestTTYPromptForcesCanonicalAndSignals`).
Write path (F004, F010, F014, G017, G018): a first-contact write removes a stale `.sshepherd.bak`
after the absent check and its lockout and unknown-state messages say there was no previous file
(`LockoutError.Created`, `TestCreateClearsAnOlderBackup`, `TestFirstContactMessagesNeverPointAtABackup`);
a keys2 move whose reply was lost is an unknown state, recovered after a rejected login by
`listKeys2Cmd` and moved back only when one copy exists, otherwise `RestoreKeys2` is set and the run
exits 2 (`keys2_recover.go`, `TestApplyKeys2LostReply`), and `restoreKeys2Cmd` exits 44 on a missing
copy; `TestRefusalsThroughRealSh` pins by behaviour the refusals only the script golden covered
(symlinked or directory `.bak`, symlink at the temp, CAS-time symlink, size-only CAS through a
stubbed `cksum`); `lockRemoveCmd` routes through the server's bastions via `sshconn.RouteCmd`
(`FleetWriter.routeOf` over the now-exported `Dialer.Route`, `TestLockRemoveCmdRoutes`); the
StrictModes walks take paths through a sentinel (`dirnameTo`, `resolvedTo` in
`internal/sshconn/posture.go`) and the posture record prints a path's newlines as `?`, so a directory
named with a trailing newline is graded and refused rather than swapped for a decoy
(`TestNewlineNamedAncestorRefused`, a `TestPostureCmdFindings` row, an `ownerCases` row).
`TestE2ESSHDGrammar` (cmd/sshepherd, 26 rows, alpine/debian/rocky) pins F002, F003 and F025 to real sshd.
Apply (F007, owner answer a; F004 apply side): `forwardRefusal` judges the first surviving key in
`OfferOrder` (`firstOffered`, the head of `probeOrderFor`), and `OfferOrder` is unchanged. It refuses
when that key cannot forward to every dependent, naming only the dependents it would cut off; when
no survivor forwards to every dependent the old text stands. `ServerPlan.ProbeForward` and
`fleet.WriteRequest.ProbeForward` are lists of every dependent's host:port, and `probeForwards`
opens them concurrently under the one `probeExecDeadline`, so a hung dependent cannot hide a later
prohibited one (`TestForwardGuardJudgesFirstOfferedKey`, `TestForwardProbeChecksEveryDependent`,
`TestProbeForwardsAHungDependentHidesNothing`). F004 apply side: `TestApplyKeys2UnknownStateExit2`
pins an unrecovered keys2 move as `lockout_unrestored`, exit 2, through `workflow.Apply`.
W1 repair (transport): `sshconn.Exec` counts a Run failure past ctx's deadline as `timeout` even
before ctx.Err is set (`TestExecRunFailurePastDeadlineIsTimeout`; a read that timed out mid-session
was `remote` about 15% of the time); a certificate whose CA and certified key are both `@revoked`
names the CA; an IPv6 bastion's `-J` spec is quoted in `RouteCmd`; the pre-banner RST row reads the
client's version line first, so it no longer races connect() into a `dial` error.
W1 repair (parser): a permitopen=/permitlisten= port named by a service every services database
carries (`authkeys.IsServiceName`: ssh, http, https, postgresql, …) is a line sshd honors for
audit and adopt (a false CRITICAL before), while `CheckOption` still refuses every service name;
sshd's per-line clause limits are modeled in production and in sshdmodel (1025 distinct
environment= names, 4097 clauses of each permit kind; measured on OpenSSH 10.5p1); `Key.Raw` trims
only spaces and tabs at its start, so a kept line starting with VT/FF/CR stays dead; `identity`
skips (and `--operator-key` refuses) a .pub whose line holds a NUL tail or whitespace inside the
key field instead of failing import's self-check; `TestEveryKeyTypeToken` pins each of the 21
type tokens, and new rows kill the parser lane's surviving mutants.
W1 repair (write): every write-path script takes its parents through the exported
`sshconn.DirnameTo` (`parentOfP` in writeCmdFor, restoreCmdFor, lockedReadCmdFor,
unchangedReadCmdFor, disableKeys2Cmd; the pre-walk, `createDirs` and restoreKeys2Cmd too), so a
`~/NAME` override in a HOME whose name ends in a newline is graded, not a sibling without it
(`TestWriteScriptsWalkAHomeEndingInANewline`, `TestPostureOverrideInAHomeEndingInANewline`; the
script goldens changed). New rows pin a keys2 disable that fails before its mv (no listing,
untouched), a keys2-only unknown move-back that never reads as untouched, and a dangling-symlink
copy that is listed and moved back.
W1 repair (apply): the bastion guard keeps `none of the surviving keys you hold may forward
through …` for when no survivor may forward to any dependent; when some may, the first offered
key's refusal names only the dependents it cuts off (the old text named web-1 when op's
`permitopen=` still reached it). New tests pin a dependent's own port and an IPv6 host in
`ProbeForward`, every concurrent forward under the probe's exec deadline, and a headless proof
that opens no forwards.
Gate fix: `config.Parse` runs every yaml.v3 decode through `safeDecode`, so a decoder panic (a
merge key pulling a mapping whose key is a collection: "hash of unhashable type", found by
`FuzzRemoveAccess`, present since before the review) is a load error, exit 3, instead of a crash
with Go's exit 2 (`TestParseSurvivesDecoderPanic`; the crasher is a `FuzzRemoveAccess` seed).
