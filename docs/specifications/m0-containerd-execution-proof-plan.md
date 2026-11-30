# M0 — Containerd Isolated Execution Proof Plan

- Status: Owner-confirmed execution-engine direction; implementation and security acceptance remain gated.
- Scope: Linux runner proof for Java 25 and Python 3.14.
- Baseline: Go runner, immutable artifact references, versioned runner protocol, deterministic assessment.
- Explicit exclusion: Docker Engine / Docker Desktop is not the execution path. Do not silently substitute a Docker-based implementation.

## 1. Decision boundary

The canonical M0 execution track uses **containerd** as the OCI container lifecycle manager on a separately hosted Linux runner.

The isolation candidate remains **gVisor runsc**, integrated as a containerd runtime handler. These are complementary layers, not competing choices:

- containerd owns image distribution, container/task lifecycle and OCI runtime integration.
- runsc provides the user-space-kernel isolation boundary for untrusted student workloads.
- The Go runner owns authenticated job intake, policy validation, artifact verification, sandbox creation, bounded result collection, cancellation and cleanup.
- The API/assessment control plane remains outside the sandbox and never executes student code.

This direction records the owner's canonical containerd track. It does not claim that gVisor compatibility, kernel configuration, host hardening or isolation has already been proven. Those remain M0 acceptance gates.

## 2. Target topology

1. Cloudflare control plane authenticates the learner and authorizes the problem/action.
2. PostgreSQL transaction persists the immutable attempt, source snapshot metadata, execution job and outbox event.
3. Queue dispatch carries identifiers only; no source code or hidden test content is placed in the message.
4. A separately hosted Linux Go runner authenticates the dispatch and claims the execution idempotently.
5. Runner retrieves the source artifact and verifies its SHA-256 digest before use.
6. Runner resolves an allow-listed language/runtime tuple to an immutable image digest.
7. Runner creates an ephemeral containerd task using the gVisor runtime handler and a policy-derived OCI spec.
8. A trusted test harness supplies stdin cases and collects bounded results. Hidden test inputs/expected outputs are never returned to the browser or included in student-visible diagnostics.
9. Runner reports a versioned, bounded result; the assessment service computes the deterministic verdict.
10. Runner terminates the task, removes the container, temporary artifacts and per-execution resources on every terminal path.

## 3. Sandbox construction requirements

Every execution must receive a fresh container/task and fresh writable workspace.

- Run as a non-root numeric UID/GID; no privilege escalation or capabilities.
- Use a read-only runtime root filesystem; use bounded ephemeral writable storage only where compilation requires it.
- Do not mount the host filesystem, containerd socket, runtime socket, credentials, cloud metadata paths or unrelated artifacts.
- Do not expose application secrets or service credentials in environment variables.
- Disable outbound networking and DNS by default; prove denial from inside the sandbox.
- Apply trusted policy limits for CPU, memory, wall-clock time, process/PID count, workspace bytes and combined stdout/stderr bytes.
- Bound compiler diagnostics and each test's output; stop collection immediately at the configured cap.
- Apply explicit syscall/device restrictions supported by the selected gVisor/containerd configuration.
- Use immutable image digests, not mutable tags, and record runtime image digest and runtime version in the result.
- Treat source, compiler output, stdout, stderr and all sandbox-produced files as untrusted.
- Do not allow student code to select an image, runtime handler, OCI mount, capability, network mode or resource limit.

The OCI spec must be constructed by trusted runner code from an allow-listed policy. It must not be accepted from a queue payload or student request.

## 4. Language adapters

Initial language/runtime families are fixed at Java 25 and Python 3.14.

- Java adapter: compile the submitted source in the isolated workspace, classify compiler failure separately from runtime failure, then run the compiled entry point under the same resource policy.
- Python adapter: run the submitted source with the pinned interpreter and controlled environment.
- Both adapters use the console stdin/stdout problem contract for the initial pilot.
- Runtime patch versions and image digests must be pinned and recorded. A runtime update requires regression tests and a reviewed compatibility change.
- No function-style hidden judge adapter is introduced in this proof.

## 5. Lifecycle, reliability and result contract

- Execution ID is the idempotency key for runner work.
- Duplicate delivery must not create a second logical result or leave a second task running.
- Every operation has a deadline and cancellation path.
- Cancellation and timeout must terminate the complete task/process tree, then remove the container and workspace.
- Runner restart during execution must leave recoverable, observable state; it must not orphan tasks indefinitely.
- Infrastructure failures are not student verdicts and must not be retried as wrong answers.
- Result payloads are versioned, bounded and correlated. They include source digest confirmation, runtime/image identity, compilation status, exit/timeout/OOM/output-limit indicators, per-test sanitized status and cleanup outcome.
- Hidden-test inputs, expected outputs and raw hidden-test output are never returned to the learner. Learner-facing hidden-test feedback is aggregate and sanitized.

## 6. M0 implementation sequence

### M0-A — Host and runtime compatibility
1. Select the supported Linux distribution, kernel, CPU architecture and host provider.
2. Provision a dedicated, patched Linux runner host; keep it separate from the Cloudflare API and database.
3. Install and pin containerd; record exact versions and configuration.
4. Install and pin gVisor runsc; register and verify the containerd runtime handler.
5. Prove a minimal task starts and terminates under the selected handler.
6. Record kernel, containerd, runsc, architecture and configuration evidence.

### M0-B — Runtime images
1. Build minimal Java 25 and Python 3.14 images.
2. Remove package managers and build tools not required at runtime where feasible; keep only the Java compiler/runtime needed for the compile phase.
3. Pin image digests and publish an allow-list manifest.
4. Scan images and dependencies; document patch/update procedure.
5. Verify both images run under the selected containerd + runsc configuration.

### M0-C — Go runner lifecycle
1. Add a containerd-backed implementation behind the existing Executor interface.
2. Keep the current unconfigured executor as the default until all configuration and readiness checks pass.
3. Implement artifact retrieval, digest verification and trusted runtime selection.
4. Construct the OCI spec from trusted limits; never accept arbitrary OCI configuration.
5. Implement task start, bounded stream collection, deadline/cancellation and unconditional cleanup.
6. Add execution-level idempotency and restart recovery before queue integration.
7. Add authenticated private runner transport before allowing non-loopback binding.

### M0-D — Adversarial proof
Run the acceptance matrix below on the dedicated Linux host and preserve machine-readable evidence. Unit tests with a fake executor are useful but do not count as isolation proof.

## 7. Required adversarial acceptance matrix

| Scenario | Required outcome |
|---|---|
| Valid Java program | Compiles and produces expected public output |
| Valid Python program | Produces expected public output |
| Java compile error | Bounded compiler diagnostics; classified as compile failure |
| Runtime exception / non-zero exit | Classified separately from infrastructure failure |
| Infinite loop | Wall-clock deadline enforced; task and process tree removed |
| CPU exhaustion | CPU quota enforced; runner remains responsive |
| Memory exhaustion | Memory cap enforced; OOM classified without host instability |
| Fork/process bomb | PID/process limit enforced; cleanup verified |
| Excessive stdout/stderr | Output cap enforced; no unbounded buffering |
| Filesystem traversal | Host paths and unrelated artifacts inaccessible |
| Host/containerd socket probe | Socket and host control plane inaccessible |
| Network and DNS probe | Outbound network and DNS denied |
| Metadata/credential probe | No host/cloud credentials or metadata access |
| Cancellation during compile/run | Task terminated and workspace removed |
| Runner restart during task | No orphaned task; recovery is deterministic |
| Duplicate delivery | One logical result; no duplicate active task |
| Corrupt source artifact | Digest mismatch rejected before execution |
| Unknown runtime/image | Rejected; no fallback to arbitrary image |
| Cleanup failure | Infrastructure failure raised and surfaced to operator |

For each test, record: test ID, host/runtime versions, execution ID, policy limits, observed exit classification, elapsed time, resource observations, cleanup result and log/evidence reference. Never store secrets or unrestricted hidden-test data in the evidence bundle.

## 8. Readiness and release gates

The runner must remain not-ready unless all required runtime configuration is present and validated. /healthz only means the process is alive. /readyz must not return success merely because containerd is reachable; it must verify the configured runtime handler and required runtime images/policies.

M0 is accepted only when:

- Java 25 and Python 3.14 fixtures execute reproducibly.
- Network, DNS, host filesystem, metadata and secret-access probes are denied.
- CPU, memory, PID, wall-clock, filesystem and output caps are demonstrated.
- Cancellation, timeout, restart recovery, duplicate delivery and cleanup pass.
- Infrastructure failures remain distinct from student verdicts.
- The threat model, host configuration, runtime versions, image digests, test evidence and operational runbook are reviewed.

A passing M0 proof authorizes integration testing only. It does not automatically authorize production deployment, public exposure, pilot execution or a claim of certification.

## 9. Explicitly deferred

- Production host provider and capacity sizing until measured.
- Public runner endpoint or unauthenticated non-loopback listener.
- Queue consumer until service authentication and idempotent lifecycle are implemented.
- Production deployment and student traffic.
- Function-style judge adapters.
- AI-generated verdicts or AI overrides of deterministic assessment.
- Docker Engine / Docker Desktop execution path.
