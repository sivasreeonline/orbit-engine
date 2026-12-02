# Editor Run/Submit Readiness and Engineering Diagnosis Ledger

- Updated: 2026-12-02
- Repository: `sivasreeonline/orbit-engine`
- Canonical repository: GitHub `main`; implementation work is performed on feature branches and reviewed through PRs.
- GitHub `main` inspected for this record: `c882693517f55f20d8d4fab314ed6f77bedc642c`.
- Local validation environment: Windows PowerShell, checkout path `C:\GitHub\orbit-engine`, PostgreSQL 17.12, Wrangler 4.158.0, Node/npm as installed locally.
- Local checkout SHA and `git status` were not captured during the validation session; do not assume local working tree equals the inspected GitHub SHA.

## 1. User-visible goal

A learner must be able to write Java 25 or Python 3.14 code in the Sky High editor, click **Run**, see real compile/runtime output and public sample results, then click **Submit** and see a trusted aggregate verdict. Execution must be isolated, authenticated, bounded, auditable, and never expose hidden test inputs or expected outputs.

## 2. Current verified status — not yet end-to-end execution

### Local API/database milestone (user-reported terminal output, 2026-12-02)

| Check | Result | Evidence/notes |
|---|---|---|
| PostgreSQL 17 service | Running | Local Windows service `postgresql-x64-17` |
| Migration `0001_problem_catalog` | Applied | Transaction committed; first-run missing-trigger NOTICEs were expected |
| Migration `0002_seed_two_sum` | Applied | Transaction committed |
| Migration registry | 2 rows | `0001_problem_catalog`, `0002_seed_two_sum` |
| Two Sum catalog row | `PUBLISHED` | Query by slug `two-sum` |
| Public fixture view | 2 rows | Hidden fixtures are not counted in the public view |
| `GET /healthz` | `ok` | Local Wrangler dev server |
| `GET /readyz` | `ready` | API can connect to local PostgreSQL |
| API Vitest | 102/102 passed | 3 files: protocol/result 80, repository 4, app 18 |
| API typecheck | Passed | `wrangler types` + `tsc --noEmit` |
| API build | Passed | Typecheck + tests + Wrangler deploy dry-run |
| Wrangler bundle | 208.49 KiB; 43.44 KiB gzip | Dry-run only; no deployment |

The `problem_catalog_list_failed` stderr line came from the passing test that verifies unexpected repository errors do not leak details. It was not a failing test.

The API protected catalog routes returning `AUTH_PROVIDER_NOT_CONFIGURED` (503) is expected while `UnconfiguredAuthenticator` remains active. Do not bypass this with mock headers or a hard-coded principal.

### Important limits of this milestone

- These are API/database checks; they do not prove the Go runner executes code.
- Wrangler `--dry-run` did not deploy the Worker.
- The local Hyperdrive binding uses a placeholder configuration ID in the repository; local readiness does not prove production Hyperdrive connectivity.
- The local editor is still wired to `MockExecutionAdapter`; its Run/Submit feedback explicitly says source was not executed.
- No Java or Python compiler/runtime output has yet been verified from the editor.

## 3. GitHub runner/editor audit

### Main branch

- `apps/web/src/lib/execution/ExecutionAdapter.ts` defines a feedback type with `mode: "MOCK"` and `state: "NOT_CONNECTED"`.
- `MockExecutionAdapter.ts` does not execute, evaluate, transmit, save, or log source code.
- `services/execution-runner/internal/runner/executor.go` contains `UnconfiguredExecutor`, which returns `ErrSandboxNotConfigured`.
- `services/execution-runner/README.md` states that the runner has no source-execution endpoint and does not invoke Docker/containerd/runsc.
- The authenticated API currently uses `UnconfiguredAuthenticator`.

### Draft PRs / tracked blockers observed

- PR #158 is an unmerged draft integration coordinator. Its description says the command entry point remains health-only, the unconfigured artifact executor remains not-ready, and no real OCI/gVisor executor is connected.
- PR #159 contains a Docker CLI runtime draft. It is not the canonical M0 implementation and must not be merged as the execution path; the project selected containerd and explicitly excludes Docker Engine.
- PR #217 is the draft canonical containerd + gVisor M0 proof plan. Its M0-A preflight was incomplete in the available Linux tool container: systemd, containerd, ctr, runsc and shim were absent; no sandbox was launched.
- Issue #162 remains the real-host qualification gate: dedicated Linux host, exact pinned Java/Python images, hostile workload execution, failure injection, cleanup evidence and independent review are required.
- Issue #13 tracks remaining runner protocol contract gaps.
- Issue #161 tracks identity-provider integration. API authentication must be real before student Run/Submit can be enabled.

A Go unit-test pass, a Go CI pass, `/healthz`, a compiled qualification suite, or a successful preflight script is not proof of Java/Python execution or isolation.

## 4. Run/Submit acceptance checklist

Do not replace the mock adapter or enable student execution until the approved M0 security gates and identity/API integration are complete.

### Run — public/sample path

- [ ] Authenticated editor request reaches the API and is authorized for the learner, problem and immutable problem version.
- [ ] API creates a durable execution/attempt identity and dispatches an immutable source artifact reference + SHA-256 (not raw source in runner control messages).
- [ ] Private Go runner verifies the source artifact and trusted runtime/test policy.
- [ ] Java 25 known-good fixture compiles and runs inside the approved containerd + runsc sandbox.
- [ ] Python 3.14 known-good fixture runs inside the same approved sandbox model.
- [ ] Editor Output displays compile status, bounded stdout/stderr, exit/runtime status, elapsed time and public sample results.
- [ ] Java compile error, Python syntax error, runtime exception, timeout, output limit and infrastructure failure are separately and accurately surfaced.
- [ ] Public sample inputs/expected outputs are clearly labelled as public; never claim a sample was evaluated if it was not.

### Submit — private assessment path

- [ ] Submit dispatch is separately authorized and uses trusted hidden-test bundle references.
- [ ] Hidden test data and expected outputs remain private to the runner; they never appear in student output, logs, browser responses or editor state.
- [ ] API receives only allowlisted aggregate verdicts and sanitized per-test status.
- [ ] Correct, incorrect, compile-error, timeout and infrastructure-failure cases are distinguishable.
- [ ] Retry/idempotency and duplicate dispatch do not create duplicate logical submissions.
- [ ] Submission result/history is persisted and rendered by the editor.
- [ ] Cleanup is independently verified on success and every failure path.

### Safety and release gates

- [ ] Dedicated Linux host and pinned containerd/runsc versions/images recorded.
- [ ] Non-root, network denial, filesystem isolation, CPU/memory/PID/wall/output/time limits proven with adversarial tests.
- [ ] Cancellation, runner restart, daemon outage, orphan discovery and cleanup failure tested.
- [ ] Real identity provider and private authenticated runner transport integrated.
- [ ] Independent security review approves the exact host/runtime/image/commit evidence.
- [ ] Qualification gate is enabled only by a separately reviewed release change.

## 5. Diagnosis register — do not repeat

| ID | Symptom / failed command | Root cause | Correct action | Prevention |
|---|---|---|---|---|
| D-LOCAL-001 | From repo root, `.\migrations\0001...` reported file not found | Migration files are under `apps/api/migrations`, not root `migrations` | From `C:\GitHub\orbit-engine`, use `.\apps\api\migrations\0001_problem_catalog.sql` and `0002_seed_two_sum.sql` | Check `Get-Location` and `Test-Path` before running file commands |
| D-LOCAL-002 | From `apps/api`, `npm --prefix apps/api test` searched `apps/api/apps/api/package.json` | Prefix was relative to current directory and duplicated the path | In `apps/api`, run `npm test`; from repo root, use `npm --prefix apps/api test` | Use the command matching the current working directory |
| D-LOCAL-003 | From `apps/api`, `Get-Content .\apps\api\package.json` failed | Same relative-path duplication | Run `Get-Content .\package.json` from `apps/api` | Verify path relative to current directory |
| D-LOCAL-004 | First migration emitted NOTICE that trigger did not exist before DROP TRIGGER | First-time idempotent trigger replacement | Continue when SQL completes and transaction commits; verify `schema_migrations` | Treat NOTICE separately from ERROR; verify committed migration row |
| D-LOCAL-005 | Protected API endpoint returns `AUTH_PROVIDER_NOT_CONFIGURED` | Identity provider intentionally unconfigured | Keep fail-closed; integrate real provider under issue #161 | Never add mock identity headers, hard-coded user/tenant, or bypass auth |
| D-LOCAL-006 | `problem_catalog_list_failed` appears on test stderr | Intentional error-path test logs a correlation ID while verifying no detail leakage | Test is passing when Vitest reports the test passed and exit code is 0 | Check test summary and exit code, not stderr alone |
| D-LOCAL-007 | Health/readiness succeeds but Run/Submit does not execute | Health checks test process/DB only; editor uses mock adapter; Go executor is unconfigured | Complete M0 runtime and authenticated integration; verify with known-good Java/Python fixtures | Never equate health, build, unit tests or compile-only qualification with code execution |

## 6. Command location quick reference

### From repository root: `C:\GitHub\orbit-engine`

```powershell
Get-Location
Test-Path .\apps\api\migrations\0001_problem_catalog.sql
psql "$env:DATABASE_URL" -v ON_ERROR_STOP=1 -f .\apps\api\migrations\0001_problem_catalog.sql
psql "$env:DATABASE_URL" -v ON_ERROR_STOP=1 -f .\apps\api\migrations\0002_seed_two_sum.sql
npm --prefix apps/api test
```

Before reapplying migrations, check `schema_migrations`. The two migrations are guarded/re-applicable in development, but do not rerun them as a reflex or assume a database reset is needed.

### From API directory: `C:\GitHub\orbit-engine\apps\api`

```powershell
Get-Location
npm test
npm run typecheck
npm run build
```

Run Wrangler separately with `npm run dev` when API runtime checks are needed. Keep its terminal open and use a second terminal for `Invoke-RestMethod http://127.0.0.1:8787/healthz` and `/readyz`.

Never paste database URLs, passwords, API tokens, runner keys or cloud credentials into chat or repository documentation.

## 7. Required record for every future engineering session

Before work:
1. Record repo, branch, commit SHA and `git status --short`.
2. Read this ledger and the relevant canonical specification/ADR.
3. Confirm the intended track is containerd + gVisor; reject Docker substitution.
4. State the exact acceptance criteria and safety boundary.

After each change:
1. Record the exact command, working directory, tool/runtime versions and exit code.
2. Capture both failures and successes. For each failure record symptom, root cause, correction and prevention.
3. Run targeted tests, then required full tests/build.
4. Review `git diff` and `git status`; ensure generated files/secrets are handled correctly.
5. Update this ledger in the same feature branch/PR, with evidence links or sanitized output.
6. Do not mark a gate passed until the real acceptance test—not a proxy—has passed.

## 8. Next work order

1. Review and reconcile the canonical containerd M0 plan and protocol gaps; do not use the Docker PR as implementation base.
2. Finish the approved containerd host/runtime compatibility proof on a dedicated disposable Linux host.
3. Build and pin Java 25 and Python 3.14 runtime images; prove known-good, compile-error, runtime-error and hostile workloads under runsc.
4. Complete runner protocol, private authenticated transport, artifact verification, execution lifecycle, bounded output and independently verified cleanup.
5. Integrate the real identity provider and authenticated API dispatch.
6. Replace `MockExecutionAdapter` only after gates pass; then run the editor Run/Submit acceptance matrix and record visible output evidence.

No production deployment, paid infrastructure or execution-gate enablement is authorized by this documentation change.


## 9. Continued engineering session — runner protocol v2 (2026-12-02)

### Contract change under review
- PR #221: https://github.com/sivasreeonline/orbit-engine/pull/221
- Branch: `feat/runner-protocol-v2-contract-dec2026`
- Scope: request protocol, validation tests and protocol/runner documentation only; executor remains unconfigured.
- Explicit v2 semantics: non-PII correlation ID; immutable `sha256:<64 lowercase hex>` image digest; `EXACT_BYTES` comparator only; writable filesystem byte and inode caps; absolute UTC Unix-millisecond deadline; opaque non-bearer cancellation reference.
- Tenant identity/ownership remains derived from authenticated service envelope and artifact authorization. No student-provided tenant field is introduced.
- Protocol v1 is rejected; main has no active executor/queue consumer. Any stacked feature branch must reconcile to v2 before integration.

### CI diagnosis record
| ID | Symptom | Root cause | Correction / follow-up | Prevention |
|---|---|---|---|---|
| D-LOCAL-008 | PR #221 Go Runner CI failed at “Check formatting” before vet/tests | GitHub `gofmt -l .` identified `internal/protocol/types.go` and `internal/protocol/validate_test.go` as unformatted | Applied gofmt-equivalent formatting and pushed follow-up commits; rerun Go CI on latest PR head before considering the gate passed | Run `gofmt -w` on every changed Go file before push; keep CI format gate |
| D-LOCAL-009 | API CI job passed typecheck, unit tests, migrations, immutability checks and Worker dry-run, then failed dependency audit | Existing API dependency tree resolves vulnerable `ws 8.0.0–8.22.2` via `miniflare` → `wrangler`; npm audit reports GHSA-37g9-w4hg-h9qr, high severity, and recommends a breaking `npm audit fix --force` downgrade | Tracked as a pre-existing dependency/security gate to investigate separately; do not force downgrade Wrangler or ignore audit. Confirm a compatible patched Wrangler/miniflare dependency path and run audit/tests before changing versions | Preserve full audit report and dependency chain; never use `npm audit fix --force` without reviewing its proposed version changes |

### Current validation interpretation
- Initial PR head: Go format gate failed; Go vet/tests were skipped. This was a formatting failure, not evidence of protocol logic failure.
- Initial PR head: web CI passed; API typecheck/tests/migrations/Worker dry-run passed; API dependency audit failed on the above transitive `ws` advisory.
- Latest formatted commit `504b127fe3d5961506658e42734bb4064da19ebc` passed Go Runner CI: gofmt, `go vet ./...`, and `go test -race -cover ./...`; protocol package coverage 89.7%. The subsequent API dependency-only change does not alter Go source.
- Go vulnerability scan, secret scan and Trivy scan passed on the initial PR head; latest-head reruns must be checked.

### Next action
1. Confirm latest PR #221 Go format/vet/race-test run.
2. Confirm latest PR #221 web/API CI; separately resolve or explicitly gate the existing Wrangler/miniflare/ws audit finding.
3. Review protocol v2 against all stacked runner PRs before merging.
4. Do not implement containerd executor until protocol contract is accepted and M0-A host proof is complete.

### Additional protocol policy-bound validation
PR #221 now also adds `ExecutionRequest.ValidateAgainstPolicy(maximum ResourceLimits)`. Structural validation rejects missing/non-positive limits; policy validation compares all seven resource dimensions against trusted server-owned maxima and rejects invalid maxima or any requested value above policy. Tests cover each over-limit dimension. The control-plane/runner integration must pass the trusted maximum—not derive it from student input.

| ID | Symptom | Root cause | Correction / prevention |
|---|---|---|---|
| D-LOCAL-010 | Go CI format gate failed again after adding trusted policy-bound tests | The new block in `validate_test.go` was inserted without applying gofmt to the complete file | Replaced the test file with gofmt-formatted content and pushed follow-up commit; latest-head Go CI must be checked. Always run gofmt on the full changed Go file after inserting test blocks, even if the previous version passed formatting. |

The latest protocol test set now includes 7 resource-policy exceedance cases and an invalid trusted maximum case. Latest head `8989975f65a0acfbff0c173a5d9276d26a4f3a91` passed Go Runner CI: gofmt, `go vet ./...`, and `go test -race -cover ./...`. Go vulnerability scan, secret scan and Trivy also passed on that head.

### Latest API dependency audit follow-up
- Wrangler pin updated from `4.158.0` to `4.170.0` in PR #221 after the CI audit reported GHSA-37g9-w4hg-h9qr in the older `ws` transitive dependency chain.
- On latest head `8989975f65a0acfbff0c173a5d9276d26a4f3a91`, npm dependency installation, API typecheck and API unit tests passed. PostgreSQL migration/immutability, Worker dry-run and final dependency audit were still running at this note.
- Do not mark the audit finding resolved until the final `npm audit --audit-level=high` step passes on the updated dependency tree.

### Audit remediation diagnosis — exact transitive patch
- Wrangler 4.170.0 alone did **not** fix the audit: CI still resolved `ws` 8.22.2 via Miniflare and reported GHSA-37g9-w4hg-h9qr. This disproved the initial upgrade-only hypothesis.
- Advisory research identified the patched 8.x release as `ws@8.23.0`. PR #221 now has a root npm override to exact `8.23.0`; no audit suppression or force downgrade was used.
- Latest-head audit and compatibility validation are pending. Keep the finding open until `npm audit --audit-level=high` passes on the exact branch head.

### Latest-head verification — protocol v2 + dependency audit (2026-12-02)
- PR #221 latest validated head: `4fd37f6261ec2cb4790f4e9ec9877ec8095be35d`.
- Go Runner CI: **passed** — gofmt, `go vet ./...`, and `go test -race -cover ./...`.
- API/web CI: **passed** — web typecheck, tests, production build and audit; API typecheck/tests, PostgreSQL migrations/re-application, fixture/immutability checks, Worker dry-run and API `npm audit --audit-level=high`.
- Go vulnerability scan: **passed**.
- Secret scan: **passed**.
- Trivy dependency/container scan: **passed**.
- The exact `ws@8.23.0` npm override resolved the audit finding after Wrangler 4.170.0 alone failed to update the vulnerable transitive `ws` copy. No audit suppression, forced downgrade or unsafe runtime fallback was used.
- PR #221 remains draft for contract review and cross-branch compatibility; CI success does not enable execution or qualify containerd/runsc.

Update diagnosis statuses:
- D-LOCAL-008: resolved by gofmt; latest Go CI passes.
- D-LOCAL-009: resolved for this dependency tree by exact `ws@8.23.0` override; latest API audit passes. Recheck after any Wrangler/Miniflare upgrade.
- D-LOCAL-010: resolved by formatting the full test file; latest Go CI passes.

### Cross-branch protocol compatibility diagnosis
- Main has no active executor/queue consumer, but the stacked Docker-based PR #159 contains a legacy v1 `executionRequestFromArtifact` adapter in `internal/runner/artifact_executor.go`.
- PR #159 is explicitly marked blocked/noncanonical because it uses Docker Engine. Do not merge it as the execution path or silently preserve its v1 adapter.
- Follow-up issue #222 tracks mapping trusted dispatch/artifact/policy data into protocol v2 on the canonical containerd + gVisor path. Required fields must come from trusted API/runner context; student input must not set runtime digest, comparison policy, limits, deadline or cancellation.
- PR #221 remains draft. Its CI is green, but the protocol must be reconciled into the canonical stacked branch before any executor integration or merge sequence is approved.

### M0-A decision update
Issue #162 was updated with the owner-confirmed runtime decision: containerd 2.x + gVisor runsc; Docker Engine/Desktop excluded (D-002 resolved for canonical M0). The initial dedicated host candidate is Ubuntu Server 24.04 LTS x86_64, systemd/cgroup v2, 4 vCPU/8 GiB/40 GiB disposable disk. Provider/architecture selection and any spend approval remain outstanding; no host was provisioned.


### WSL / local gVisor compatibility evidence — 2026-12-02
- Existing local WSL result (recorded in PR #218): ARM64 BusyBox task launched under gVisor; host CPU/memory cgroup propagation was observed.
- The test encountered host `pids.max=64`; the sandbox stopped and a host PID-limit event was generated.
- This is compatibility/development evidence only. It is not the dedicated Ubuntu Server 24.04 x86_64 M0-A host proof, does not establish guest PID enforcement, and does not prove Java 25/Python 3.14 compile/run behavior or hostile-workload isolation.
- Do not repeat the basic BusyBox launch as though it were new evidence. The next useful local diagnostic is to separate host PID pressure from guest PID enforcement, capture the exact WSL kernel/architecture/cgroup/runtime versions, and verify cleanup after the stopped task.
- Issue #162 was updated to preserve these boundaries and list the remaining dedicated-host qualification steps. No host was provisioned and no spend was authorized.

| ID | Symptom / result | Interpretation | Correct next action | Prevention |
|---|---|---|---|---|
| D-LOCAL-011 | WSL gVisor sandbox stopped with host `pids.max=64`; host PID-limit event observed | Host PID ceiling was reached; this does not by itself prove the guest PID limit is enforced or that runsc isolation failed | Capture host and guest PID limit values separately; verify host process/task count and cleanup; run a bounded guest PID-limit test only after host has safe headroom | Always distinguish host PID exhaustion from guest PID enforcement; record both limits and event counters |

### Current next action after WSL compatibility
1. Do not repeat the ARM64 BusyBox smoke test.
2. If continuing locally, collect read-only WSL/kernel/architecture/cgroup/containerd/runsc versions and inspect task/workspace cleanup; label all results compatibility-only.
3. Do not treat WSL as the M0 host qualification or 150/500-concurrency proof.
4. M0-A remains blocked on selection/approval of a dedicated disposable Ubuntu Server 24.04 LTS x86_64 host. After approval, run the canonical branch's `scripts/m0/check-host.sh` and preserve raw output.
5. Keep the executor, qualification gate and student Run/Submit disabled until the dedicated-host evidence and independent review pass.
