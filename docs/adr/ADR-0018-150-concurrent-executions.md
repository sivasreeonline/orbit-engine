# ADR-0018: Minimum 150 Concurrent Executions With No Capacity Queue

- Status: Proposed implementation architecture; the 150-student acceptance requirement is owner-confirmed (2026-11-30).
- Decision owner: Product owner.
- Scope: Coding assessment Run and Submit execution admission and Linux runner capacity.
- Supersedes: Any interpretation of ADR-0006 that allows students' accepted executions to wait in a capacity backlog.

## Context

The minimum assessment acceptance criterion is that 150 students can each have a program executing at the same time. An execution must not wait behind other student executions for a runner slot. This is stricter than 150 authenticated sessions, 150 accepted requests, or 150 jobs stored in a queue.

The current development host (Windows/WSL2, 8 visible CPUs and approximately 7.5 GiB WSL memory) is for functional/security development only. It is not a capacity proof for 150 concurrent Java/Python sandboxes.

## Decision

1. The minimum capacity target is **150 simultaneously active, isolated student executions** during one assessment.
2. Runner capacity must be provisioned and ready before the assessment opens. At least 150 execution slots must be immediately available for the assessment's expected concurrency; capacity planning must include measured per-sandbox CPU, memory, process, disk, and output budgets plus host/runtime overhead and operational headroom.
3. An admitted Run/Submit request reserves a slot and starts its sandbox without waiting for another execution to finish. The execution path must not place accepted student work into a capacity-wait queue.
4. If the system cannot reserve an immediately available slot, it must fail fast with a typed capacity-unavailable response. It must not silently enqueue the student's execution and imply that it has started.
5. Durable persistence, idempotency, audit evidence, and reliable dispatch remain required. A transport/outbox mechanism may be retained only if it does not create a capacity backlog or delay an admitted execution behind other student work. The precise direct-dispatch/outbox integration must be proven before implementation.
6. Each execution remains isolated and independently bounded. CPU, memory, PID, wall-clock, filesystem, network, and output limits must be enforced per sandbox. Host-level limits must not be mistaken for guest-level limits.
7. Capacity is measured as active sandboxes, not merely runner processes, API requests, online sessions, or queued jobs. Java and Python must both be represented in the acceptance workload.
8. The default abuse-control proposal is at most one active execution per student per assessment at a time; duplicate retries use stable idempotency and must not consume a second slot. Any different concurrency policy requires an explicit product decision.

## Acceptance criteria

- A load test drives 150 distinct authenticated student identities to submit valid Run/Submit executions within the same test window.
- All 150 sandboxes reach the running state without waiting for a previous execution to release a slot.
- The test includes both approved runtime families (Java 25 and Python 3.14) and realistic compile/run/test workloads.
- The test records request-to-admission, admission-to-sandbox-start, total execution latency, active sandbox count, per-host CPU/memory, throttling, failures, and cleanup.
- No accepted execution is hidden in a capacity backlog. Capacity exhaustion is an explicit fail-fast outcome and is counted separately from student verdicts.
- Duplicate delivery/retry creates one logical execution and one immutable attempt result.
- Isolation and per-sandbox limits pass independently of the 150-concurrency load test.
- The exact dispatch-start latency SLO, host sizing, headroom percentage, and cost envelope are set from measured workloads before selecting/provisioning production infrastructure. They are not guessed in this ADR.

## Consequences

- The previous generic queue-first execution design must be reviewed. A durable outbox can remain for reliable intent/evidence, but an execution cannot be considered admitted until an immediately available runner slot is reserved.
- Runner fleet sizing, warm capacity, health/drain behavior, slot reservation, and fail-fast overload semantics become first-class design requirements.
- A single local WSL host cannot establish the 150-execution target. Local tests validate correctness and isolation; a separately approved, cost-reviewed Linux capacity environment is required for final proof.
- No paid infrastructure is authorized by this ADR. Provider, instance sizes, architecture, and cost remain separate decisions.
- This ADR does not claim that the current containerd/gVisor setup has passed guest PID enforcement, adversarial isolation, Java/Python runtime validation, or concurrency testing.

## Evidence at proposal time

- Local gVisor systrap successfully launched an ARM64 BusyBox workload under containerd.
- Host CPU quota and memory limit were observed on the gVisor Sentry cgroup.
- A deliberately restrictive host pids.max=64 caused the test sandbox to stop and recorded one host PID-limit event. This is evidence of host cgroup enforcement under that test, not proof of guest-level PID enforcement.
- No Java/Python sandbox or 150-way execution load test has yet passed.

## Required follow-up

1. Revise the dispatch architecture and ADR-0006 interaction so the capacity path has no waiting execution backlog.
2. Define atomic slot reservation and release, idempotency, cancellation, timeout, runner loss, host drain, and crash-recovery semantics.
3. Implement a bounded runner fleet with at least 150 warm execution slots for the target assessment profile.
4. Add deterministic 150-way integration/load tests with mixed Java/Python fixtures.
5. Run isolation, resource-enforcement, overload, runner-restart, and cleanup tests at target concurrency.
6. Record measured sizing, SLOs, and cost; obtain explicit approval before paid provisioning.
