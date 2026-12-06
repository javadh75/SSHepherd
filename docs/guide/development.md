# Development

[SSHepherd](../../README.md) / [Documentation](../../README.md#documentation)

Everything below runs the same commands CI runs.

```console
$ make check        # the full gate: tidy, fmt, vet, lint, layering, deadcode, security, licenses, coverage (≥93%, production packages; test helpers excluded)
$ make test         # go test -race with an atomic coverage profile
$ make coverage     # coverage report; fails below 93% line coverage (production packages; test helpers excluded)
$ make integration  # four dockerized alpine sshd containers (one behind a bastion, one on sshd's default penalties) + build-tagged integration/E2E tests
$ make integration IT_DISTRO=debian  # or alpine | rocky
$ make fuzz         # every Fuzz* target, found automatically (FUZZTIME=15s each); fails if a package's tests do not build
$ make fuzz-list    # every Fuzz* target as 'importpath Target'
$ make layering     # fail when the import graph breaks the package layers (transitive go list -deps check; depguard covers direct imports)
$ make licenses     # dependency licenses of the shipped binary stay Apache-2.0-compatible (part of make check)
$ make actionlint   # lint .github/workflows (shellcheck disabled; not part of make check)
$ make secrets-history BASE=<sha>  # gitleaks over BASE..HEAD (whole history when BASE is empty, all-zero or unknown)
$ make dist GOOS=linux GOARCH=amd64 VERSION=vX.Y.Z  # release binary dist/sshepherd_<VERSION>_<GOOS>_<GOARCH>
$ make bench        # fan-out benchmarks
$ make hooks        # install the lefthook pre-commit/pre-push hooks
$ make tools        # install pinned dev tooling (exact versions, no @latest)
```

`make integration` also runs the revocation-memory end-to-end tests: the E2E loop adds `TestE2ERevokeNoResurrect` (adopt → apply → a revoke with one server unreachable → `adopt --merge` skips the revoked key → audit exit 2 → `apply --server` → audit 0), `TestE2EStaleManifestRefused` (an old copy refused on every affected server, including a header-only one) and `TestE2EStaleManifestAfterHandEdit` (D4b).

`make tidy` (part of the gate) uses `go mod tidy -diff`: it fails and prints the
needed change when `go.mod`/`go.sum` are not tidy, and never rewrites them. Re-run
`make tools` after upgrading Go — `make lint` refuses a `golangci-lint` built by a
different Go toolchain, and `make gosec` fails if gosec cannot type-check the code. The gate supports the Go 1.27 line (what CI runs): when the
`go` on your `PATH` is from another line (e.g. Homebrew's newest), every `make`
target — and the pre-push hook, which goes through `make` — runs under the pinned
`go1.27.4` instead, which the `go` command downloads once. Set `GOTOOLCHAIN`
yourself (`make GOTOOLCHAIN=local …`) to override.

The gate includes `gofmt`, `go vet`, `golangci-lint`, whole-program `deadcode`,
`gosec`, `govulncheck`, `gitleaks` and `go-licenses`; `go vet`, `golangci-lint` and `gosec` also
cover the `//go:build integration` test files (gosec through golangci-lint, since
standalone gosec skips test files; name them `*integration_test.go` or
`*e2e_test.go`). Container work has its own targets:
`make docker` (passes `--build-arg VERSION=$(git describe --tags --always --dirty)`,
overridable with `VERSION=`), `docker-lint` (hadolint + dockle), `docker-scan`
(Trivy), and `smoke` — `scripts/docker-gates.sh`: `--version` and `--help`, the
binary's ELF architecture matches the image platform, an image size budget under
30 MB (`SIZE_BUDGET_MB`), a non-root user check, and the PID-1 SIGTERM gate. The
`--version`, `--help` and PID-1 runs happen on a read-only rootfs with all
capabilities dropped (`--read-only --cap-drop ALL --security-opt no-new-privileges`;
gate line `ok: runs on a read-only rootfs with no capabilities and no-new-privileges`).
The Trivy and dockle scanner images are pinned by digest in `ci/images/trivy.Dockerfile`
and `ci/images/dockle.Dockerfile`, which Dependabot bumps; the workflows read the first
`FROM` line of each, and `trivy config` skips `ci/images`.
`scripts/docker-gates.sh [--platform OS/ARCH] [--pull] [IMAGE]` checks one variant of
any local or registry image. The Dockerfile cross-compiles on the build host's
platform, so a multi-arch `docker buildx` build never runs the compiler under QEMU. CI builds
and gates the image natively on amd64 and arm64. CI runs `govulncheck` and fuzzes every
target for 2 minutes daily, keeping the generated corpus between runs. Every push also
scans its new commits for secrets and reports benchmark deltas. CI also Trivy-scans the published `latest` image for both architectures (job
`published-image-scan`, "Published image CVEs"). Before the first `vX.Y.Z` tag there is
nothing to scan and the job passes. After that, a registry error fails it.

**Release calendar.** [December 8, 2026 — Go security patch review (.ics)](../release-notes/go-1.27.5-review.ics). The Go team plans to release Go 1.27.5 during US business hours. After publication, assess the six standard-library advisories against the CLI, update the Go module, Makefile and digest-pinned Docker builder together, rebuild the binary and image, and run the quality gate, vulnerability scan and integration suites. [Go security pre-announcement](https://www.openwall.com/lists/oss-security/2026/12/02/12)

**Releases.** Pushing a `vMAJOR.MINOR.PATCH` tag runs `.github/workflows/release.yml`.
It refuses a tag whose commit is not on `master`, then runs `make check` (including
`govulncheck` on the exact Go the image ships) and `make integration` on alpine,
debian and rocky. It builds the
`linux/amd64` + `linux/arm64` image once (arm64 is cross-compiled) and pushes it by
digest only. It lints the Dockerfile with hadolint and Trivy config before the build.
Then it gates that exact digest on native amd64 and arm64 runners with Trivy (fails on
HIGH/CRITICAL), dockle and `scripts/docker-gates.sh`. Only
when every job passes, and the owner approves the `release` environment (it admits only `v*` tags),
does it tag the digest with semver tags (`latest` last, and only
for the newest release), sign it keyless with cosign, attach signed build provenance,
and verify that signature with the command below. A manual `workflow_dispatch` run is
a dry run: every job except the two publishing ones (`publish` and `release-binaries`),
even one dispatched on a tag. On a tag push, after the image is published,
`release-binaries` attaches the signed `linux`/`darwin` `amd64`/`arm64` binaries,
`SHA256SUMS` and `SHA256SUMS.sigstore.json` to a GitHub release (see Install). The release text is
`docs/release-notes/vX.Y.Z.md`, when that file exists, above GitHub's generated notes. Upgrade notes wait
in `docs/release-notes/next.md`; the release commit renames it to the tag's version, and a tag push
whose commit still has `next.md` is refused. Verify an image before you run it
(requires cosign v3.1.4 or newer, the `COSIGN_VERSION` in release.yml; older cosign v2
may report "no signatures found"):

```console
$ cosign verify ghcr.io/javadh75/sshepherd@<digest> \
    --certificate-identity-regexp '^https://github\.com/javadh75/SSHepherd/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-github-workflow-trigger push \
    --certificate-github-workflow-repository javadh75/SSHepherd
```

This accepts only signatures made by `release.yml` running on a release tag. Use the
same identity in an admission policy. Check the provenance with
`gh attestation verify oci://ghcr.io/javadh75/sshepherd@<digest> --repo javadh75/SSHepherd`.
The latest release is scanned for CVEs daily and gets patch releases; older tags are
not re-scanned.

Release recovery:

1. **A gate or check flakes:** `gh run rerun <run-id> --failed`. Successful jobs keep
   their outputs, so the same digest is gated and published.
2. **release.yml itself is wrong:** fix it on master and tag `vX.Y.Z+1`. Never re-tag:
   the `v*` tag ruleset forbids moving or deleting a tag, and a re-run always uses the
   tagged commit's workflow.
3. **A published release is bad:** move `latest` back to the previous signed digest
   with `docker buildx imagetools create --tag ghcr.io/javadh75/sshepherd:latest ghcr.io/javadh75/sshepherd@<previous signed digest>`,
   then run the `cosign verify` above against it, then cut a fixed `vX.Y.Z+1`.
4. **A release run was cancelled while queued:** GitHub keeps only one pending run in
   the `release` concurrency group, so a third tag pushed while one release runs and
   another waits cancels the waiting one. Nothing was tagged or signed. Re-run it once
   the queue drains: `gh run rerun <run-id>`.
5. **The image published but the GitHub release has no binaries:** `release-binaries`
   runs only after `publish` and every `binaries` leg. Fix the failing leg, then
   `gh run rerun <run-id> --failed`. If the fix needs a release.yml change, cut
   `vX.Y.Z+1` (step 2).

Every release tag must point at a commit at or after `ca50409`, the commit that fixed
the gated release workflow; older commits run an ungated release workflow or one whose
publish step always fails.

Integration and E2E tests run against four throwaway sshd containers built from
`ci/images/sshd-<distro>.Dockerfile` (alpine: busybox; debian: dash, GNU coreutils,
PAM; rocky: bash as /bin/sh, RHEL sshd, PAM). Container A holds every fixture user
and is also the bastion (`AllowTcpForwarding yes`). Container B's sshd reads
`~/.ssh/fleet_keys`, so the two-host E2E proves real parallel fan-out, the
`authorized_keys_file` override and per-host `known_hosts`. Container C sits on an
`--internal` Docker network that only A also joins, so it is reachable only through A
as a `via:` bastion.
Container D keeps the distribution's default `PerSourcePenalties`, with accounts that fail
authentication and healthy ones, so the E2E suite pins how a penalty drop is reported; the other
three turn penalties off because their tests fail logins on purpose.
Host keys are generated when each container starts. Each run uses unique container
names and ports that Docker picks, so parallel runs never collide.
`SSHEPHERD_IT_PORT` pins container A's port, and `SSHEPHERD_IT_NAME` sets the
container name prefix. CI and the release workflow run all three distros as a
matrix, and a release waits for every leg.

Test kinds in the repo: unit (table-driven), integration (real `sshd` in Docker,
build-tagged), end-to-end (the CLI binary through adopt → apply → audit, and apply +
audit across two hosts), fuzz
(every `Fuzz*` target, each with a committed seed corpus under
`<pkg>/testdata/fuzz/<Target>/` that runs as ordinary test cases on every
`go test`), benchmarks, race, goroutine-leak
checks (`goleak` in every package), and golden snapshots of rendered output.

### Layout

```
cmd/sshepherd/       CLI: root command, audit, import, adopt, apply, revoke, rotate, validate, E2E tests
internal/config/     manifest load + strict validation, access resolution, revocation memory (revoked:, serial:, policy conflicts)
internal/authkeys/   authorized_keys parser and renderer, managed header grammar (Header/ParseHeader, serial), option semantics, key offer order (OfferOrder/OfferRank)
internal/audit/      fan-out, diffing, text/JSON reports, exit codes
internal/adopt/      pure fleet-discovery plan
internal/apply/      plan computation (serial rows, D4b bump, sweep report), self-lockout guard, phase-2 fan-out behind the Writer seam, plan/JSON reports — no transport imports
internal/fleet/      shared leaf vocabulary: error kinds, read result, held keys, write request, per-bastion hop limiter — stdlib only
internal/workflow/   the write workflow for apply/revoke/rotate: plan → confirm → commit manifest → write, behind seams
internal/sshconn/    shared connection glue (dial, bastion hops, credentials: key files + agent, host keys)
internal/sshconn/sshtest/  in-process SSH server + agent + key-file helpers for hermetic tests
internal/keyfile/    --identity key files: permission rule, format checks, passphrases, /dev/tty prompt
internal/sshread/    remote read protocol
internal/sshwrite/   remote write protocol (guarded script, CAS, lock, verify, probe)
internal/sshcfg/     OpenSSH client-config parser
internal/identity/   IdentityFile → .pub resolution
internal/manifest/   comment-preserving manifest edits (append, remove, replace, operator flag, tombstones via AddTombstones, serial bump via BumpSerial)
internal/reconcile/  pure import-merge reconciliation, same-target collapse
internal/naming/     collision-free user-name allocator (import, merge, adopt)
internal/clog/       leveled, colorized logging and output sanitization
scripts/             integration runner, Docker image gates
ci/images/           digest-pinned scanner and sshd test images (Dependabot-visible)
.github/             CI, release and Dependabot workflows
```

### Design docs

Each slice was specced and planned before it was built; the documents live in
`docs/superpowers/specs/` and `docs/superpowers/plans/` and remain the reference for
*why* things work the way they do — notably the audit slice, operator users and
wildcard access, JSON output and exit codes, the comment-policy memo, the merge
designs, and the apply slice. The review-hardening pass that added the guarded write,
login probe, new drift classes and stricter validation is described in
[`docs/superpowers/specs/2026-10-16-review-hardening-design.md`](../superpowers/specs/2026-10-16-review-hardening-design.md). Key-file
authentication (`--identity`, passphrase sources, certificates and the guard) is
specced in
[`docs/superpowers/specs/2026-10-16-identity-keyfile-auth-design.md`](../superpowers/specs/2026-10-16-identity-keyfile-auth-design.md);
`revoke` and `rotate` in
[`docs/superpowers/specs/2026-10-23-revoke-rotate-design.md`](../superpowers/specs/2026-10-23-revoke-rotate-design.md),
and `revoke --from-server` / `rotate --keep-old` in
[`docs/superpowers/specs/2026-11-07-revoke-server-keep-old-design.md`](../superpowers/specs/2026-11-07-revoke-server-keep-old-design.md);
revocation memory (tombstones, the manifest serial, the post-revoke sweep) in
[`docs/superpowers/specs/2026-11-08-revocation-memory-design.md`](../superpowers/specs/2026-11-08-revocation-memory-design.md).
