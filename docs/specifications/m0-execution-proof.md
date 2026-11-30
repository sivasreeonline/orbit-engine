# M0 — Isolated Execution Proof

## Goal
Prove that the Go runner can execute Java 25 and Python 3.14 programs on separate Linux infrastructure with strict resource limits and reliable cleanup. M0 is a security and operability proof, not a student-facing product release.

The capacity requirements are defined in ADR-0018 and ADR-0019: 150 simultaneous active isolated executions is an intermediate milestone; the final-year acceptance target is 500 simultaneously active isolated student executions, including a synchronized request burst and no capacity-wait queue. M0 local development validates sandbox correctness and isolation; final 500-way capacity proof requires a separately approved, appropriately sized Linux test environment.

## Deliverables
1. Linux host decision and reproducible provisioning.
2. OCI runtime and gVisor/runsc compatibility proof.
3. Go runner process with authenticated job intake.
4. Java and Python runtime images pinned by digest.
5. Per-execution ephemeral sandbox lifecycle.
6. Resource controls and bounded output capture.
7. Structured execution result and correlation ID.
8. Automated security, correctness, reliability and performance tests.
9. Runbook for deploy, upgrade, stop, drain and incident response.
10. Immediate slot reservation and dispatch path that does not queue accepted executions behind capacity.
11. Capacity model for at least 150 ready execution slots, including measured sandbox budgets, host/runtime overhead and operational headroom.
12. Fail-fast capacity-exhaustion response; no silent capacity backlog.

## Minimum test programs
- Normal output and exit code.
- Compile error (Java).
- Runtime exception.
- Infinite loop.
- Memory allocation beyond configured limit.
- Excessive process creation.
- Large stdout and stderr.
- Attempted outbound network connection and DNS.
- Attempted filesystem traversal and host access.
- Timeout and cancellation.
- Duplicate job delivery.
- Runner restart during execution.
- Cleanup after success and every failure path.

## M0 acceptance gates
- Both languages execute known-good fixtures with reproducible results.
- No outbound network from the sandbox.
- CPU, memory, PID, wall-clock, filesystem and output caps are enforced.
- No host secret or mounted host path is visible to student code.
- Timeout/cancel kills the full process tree and removes temporary resources.
- Duplicate delivery produces one logical result.
- Infrastructure failure is distinct from student verdict.
- Logs are structured and correlated; no hidden test content or secrets are logged.
- Performance and concurrency limits are measured on chosen host; no capacity is assumed in advance.
- A target-capacity test proves 150 distinct students' sandboxes reach RUNNING in the same test window without waiting for earlier executions to finish.
- The test includes both Java 25 and Python 3.14, and records request-to-start latency, active sandboxes, CPU/memory, throttling, failures and cleanup.
- If immediate capacity is unavailable, the request fails fast with a typed capacity-unavailable response; it is not left waiting in an execution-capacity queue.
- Exact dispatch-start latency SLO, host sizing, headroom and cost are recorded from evidence before any production infrastructure decision.

## M0 exclusions
No public API, trainer analytics, AI feedback, multi-region scaling or production certification. A passing proof permits integration testing, not automatic production approval. No paid infrastructure is authorized by this specification.
