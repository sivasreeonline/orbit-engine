# ADR-0019: 500 Simultaneous Student Executions for Final-Year Assessments

- Status: Owner-confirmed capacity requirement; implementation architecture proposed (2026-11-30).
- Decision owner: Product owner.
- Scope: Coding assessment Run and Submit execution admission, runner fleet capacity, burst handling, and capacity validation.
- Builds on: ADR-0018 (150 simultaneous executions as an intermediate milestone).

## Context

A final-year cohort may contain 500 students. During an assessment, especially near the deadline, a large fraction of students may click Run within the same few seconds. Capacity must therefore be designed for a synchronized burst, not only average traffic or the number of authenticated sessions.

The 150-execution target in ADR-0018 remains an intermediate engineering milestone. It is not sufficient as the final-year assessment acceptance target.

## Decision

1. The final-year assessment capacity target is **500 simultaneously active, isolated student executions**.
2. The system must be tested against a synchronized burst in which 500 distinct students submit Run/Submit requests within a short, controlled arrival window. The burst test must verify actual sandbox starts, not merely API acceptance or queued jobs.
3. No accepted student execution may wait in a capacity queue for a runner slot. A request is admitted only after an immediately available slot has been atomically reserved and dispatch can begin. If no slot is immediately available, return a typed capacity-unavailable response.
4. Runner capacity must be prepared before the assessment begins. Reactive autoscaling may add resilience or replenish capacity, but cannot be the only mechanism expected to absorb the deadline burst.
5. Capacity must support mixed Java 25 and Python 3.14 workloads. Do not assume a 250/250 split or a fixed language distribution; test representative mixes and worst-case resource profiles for each runtime.
6. Capacity is measured as simultaneously active isolated sandboxes. Authenticated sessions, accepted HTTP requests, runner processes, queued intents, and warm-but-unusable slots do not count as active executions.
7. Use atomic slot reservation and release, per-student concurrency limits, stable idempotency, cancellation, execution timeouts, runner health/drain semantics, and crash recovery. Duplicate retries must not consume additional slots or create duplicate logical attempts.
8. Keep execution dispatch independent from slow evidence persistence. Preserve durable intent and immutable evidence, but do not let database or object-storage latency create a capacity wait queue or delay a sandbox that has already been admitted.
9. Measure request-to-admission and admission-to-sandbox-start separately. Set dispatch-start SLO, host sizing, headroom, and the cost envelope from measured workloads; do not invent a fixed SLO or assume one host can handle 500.
10. No paid infrastructure, provider account, or resource provisioning is authorized by this ADR. Any paid capacity test or deployment requires a separate cost estimate and explicit owner approval.

## Capacity milestones

| Milestone | Simultaneously active sandboxes | Purpose |
|---|---:|---|
| M0 functional baseline | 50 | Validate execution correctness, isolation and cleanup under concurrent load |
| Intermediate | 150 | Prove the previously confirmed minimum concurrency target |
| Scale checkpoint | 300 | Measure contention, saturation, failure modes and operational behavior |
| Final-year acceptance | **500** | Prove mixed-language burst capacity with no capacity-wait queue |

These are test milestones, not claims about current runtime capability.

## Acceptance criteria

- A load test uses 500 distinct authenticated student identities and sends their execution requests within a documented short burst window.
- All 500 executions reserve slots and reach the sandbox RUNNING state without waiting for earlier executions to finish.
- The test includes Java 25 and Python 3.14, with the language mix explicitly recorded and additional skewed mixes tested.
- Report actual active sandbox count over time; do not substitute accepted requests or runner count.
- Record arrival distribution, request-to-admission latency, admission-to-sandbox-start latency, compile time, execution time, total latency, CPU, memory, PID usage, throttling, failures, cleanup time, and evidence-persistence latency.
- Exercise deadline-style bursts, repeated Run clicks, duplicate delivery, cancellation, long-running programs, compile-heavy Java workloads, memory pressure, runner loss, host drain, and recovery.
- No accepted execution is hidden in a capacity backlog. Capacity exhaustion is an explicit infrastructure outcome, not a student verdict.
- Per-sandbox isolation and resource limits pass independently of the concurrency test.
- Test results include host/runtime headroom and a documented cost model before any paid infrastructure decision.
- No production-readiness claim is made until the 500-way test and required security gates pass.

## Consequences

- ADR-0018's 150-way test remains necessary but is no longer the final capacity gate.
- Runner architecture must support pre-warmed capacity, deterministic admission, safe slot accounting, bounded per-host load, and fast failover or explicit capacity rejection.
- A single local WSL development host cannot prove 500-way capacity. Local tests validate correctness and security; final scale proof requires a separately approved Linux capacity environment.
- Queue/outbox design must distinguish durable execution intent from runner-capacity waiting. A durable queue must not be used to conceal insufficient execution slots.
- Language image startup, sandbox warm-up, compilation overhead, evidence writes, and cleanup all contribute to real capacity and must be measured.
- Cost is a first-class constraint. The implementation must optimize for zero-cost local development and use paid capacity only after explicit approval.

## Evidence at decision time

- Local containerd + gVisor systrap successfully launched an ARM64 BusyBox workload.
- Host CPU quota and memory limit propagation to the gVisor Sentry cgroup were observed.
- Guest-level PID enforcement remains unproven.
- Java 25/Python 3.14 sandbox execution and 50/150/300/500-way load tests have not yet passed.
- The current WSL host is a functional development environment, not a 500-execution capacity environment.

## Required follow-up

1. Reconcile ADR-0006 queue/outbox semantics with immediate slot reservation and no capacity-wait queue.
2. Specify the runner-pool admission protocol, atomic slot lifecycle, idempotency, cancellation, timeout, runner loss, drain, and recovery.
3. Build repeatable Java/Python runtime images and measure cold and warm sandbox startup.
4. Implement deterministic load generation for 50, 150, 300, and 500 distinct student identities, including synchronized burst profiles.
5. Add observability for active sandboxes, admission latency, start latency, resource pressure, rejections, failures, and cleanup.
6. Complete M0 security/resource-enforcement proof before scale testing.
7. Produce measured sizing and cost scenarios; request explicit approval before paid provisioning.
