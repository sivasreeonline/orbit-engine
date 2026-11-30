# M1 Execution Persistence — Owner Decision Proposal

**Status:** Proposed for owner review; not approved  
**Date:** 2026-11-30  
**Related:** PR #216 — M1 Execution Persistence  
**Companion review:** [Blueprint alignment review](./m1-execution-persistence-blueprint-alignment.md)

## Purpose

Convert the five P0 governance gaps identified by the Blueprint alignment review into concrete decision proposals. This document is a decision aid only. It does not amend the approved Sky High Blueprint, accept an ADR, authorize a migration, or authorize production implementation.

The current approved Blueprint remains authoritative. In particular:
- College Model data must be scoped through trusted college membership.
- Student-Only/global entities require an explicit ownership model, not a fake college identifier.
- Authentication and authorization must be server-side.
- Supporting infrastructure such as a message broker must be justified by workload and operational constraints.

## Decision 1 — Resolve the M1 naming collision

### Problem
The Sky High Blueprint uses **Milestone 1** for the login experience. Orbit Engine uses **M1** for the coding-judge execution-persistence slice. Treating both as the same milestone would create misleading roadmap and release status.

### Proposed default
Keep the Blueprint's product milestone numbering unchanged. Rename the Orbit Engine workstream in product-facing planning to **Execution Engine — Acceptance Persistence (EAP-1)**, or another separately namespaced capability identifier approved by the owner. Retain historical PR and ADR references where needed, but stop presenting Orbit's M1 as Sky High product Milestone 1.

### Alternatives
- Renumber the Blueprint login milestone: not recommended; it is already the approved product roadmap.
- Keep both called M1 without qualification: reject; it creates ambiguity in release gates and reporting.

### Approval required
Confirm the separate capability/workstream namespace and its canonical label.

## Decision 2 — Define College Model and Student-Only execution ownership

### Problem
The current six-table design requires a non-null `tenant_id`. The Blueprint requires college-scoped data for the College Model and explicit ownership for Student-Only data. The mapping between `tenant_id`, `college_id`, and a personal learner scope has not been approved.

### Proposed default
Model an **execution scope** as a first-class, server-resolved authorization boundary:
- College scope: backed by a real college record and a verified active membership/role for the authenticated principal.
- Personal scope: backed by an explicitly owned personal learner/workspace record, with ownership tied to the authenticated user.
- Global catalog content: visibility is a property of the problem/catalog record; it does not make a student's execution evidence globally readable.
- Every execution, snapshot, submission, and evidence read/write is authorized against the resolved scope and student owner.

Do not equate `tenant_id` with `college_id` until the canonical identity model is defined. If the existing tenant abstraction is retained, document and constrain its mapping to both college and personal scopes, including lifecycle, uniqueness, and ownership. Otherwise, use an explicit scope key/type in a future schema revision.

### Alternatives
- Require every learner to belong to a college: reject; contradicts Student-Only.
- Use a sentinel or fabricated college ID for personal learners: reject; violates the Blueprint's explicit modeling rule.
- Allow a client to submit an arbitrary tenant/scope ID as authority: reject; violates the security baseline.

### Approval required
Confirm whether the platform will introduce a first-class execution-scope entity or extend a shared tenant entity with explicit scope types. Also confirm who can access evidence in each model (learner, trainer, TPO, support/admin) and under what conditions.

## Decision 3 — Approve execution infrastructure only after a bounded workload proof

### Problem
Orbit Engine's historical architecture baseline and ADRs describe Cloudflare Queues, a Go runner, and gVisor. The current Blueprint describes an initial Cloudflare Workers + Neon + R2 architecture and says a broker is not a default prerequisite. The Blueprint has not yet approved the complete coding-judge execution topology.

### Proposed default
Treat the six-table acceptance transaction and transactional outbox as a persistence design candidate, not proof that the full queue/runner topology is approved. Before production implementation, require a short architecture decision package covering:
1. expected peak and sustained run/submit rates, concurrency, queue depth, and latency objectives;
2. trust boundaries and threat model for untrusted student code;
3. runner isolation, resource limits, network policy, language toolchains, and termination guarantees;
4. queue delivery semantics, retry/backoff, poison jobs, idempotent consumption, and operational ownership;
5. provider compatibility, cost envelope, local development, observability, and recovery;
6. an evidence-backed reason for each additional service.

Keep the queue/outbox/runner/gVisor choice proposed until that review is accepted. Do not weaken the untrusted-code isolation requirement merely to fit the edge runtime.

### Alternatives
- Approve all historical Orbit infrastructure by inheritance: reject; it has not been reconciled with the current Blueprint.
- Add a broker/runner before workload and threat-model validation: reject; premature operational commitment.
- Execute untrusted code inside the API request handler: reject; unsafe coupling and resource exhaustion risk.

### Approval required
Approve the target execution topology and the evidence required to move from acceptance persistence to dispatch and execution.

## Decision 4 — Establish retention, deletion, and backup-expiry policy

### Problem
The persistence design makes five tables append-only, but append-only behavior is not a retention policy. It must not imply indefinite retention. Student source code, submissions, test outcomes, and integrity-related evidence can be sensitive.

### Proposed default
Adopt a documented, purpose-limited retention schedule before production use. The policy must define:
- retention periods by data class (source snapshots, attempts, submissions, execution metadata, logs, and derived evidence);
- learner deletion/account closure and college contract termination behavior;
- legal holds and narrowly authorized exceptions;
- deletion or cryptographic-erasure behavior for primary storage, object storage, replicas, exports, and backups;
- backup expiry and restoration behavior so deleted data is not silently reintroduced;
- access/audit controls for exceptional retention;
- notice and contractual responsibilities for College Model and Student-Only learners.

Keep immutable event identity separate from the mechanism that enforces retention. Any purge/anonymization design must preserve required referential and audit invariants without exposing source content after its permitted lifetime.

Do not choose arbitrary retention durations in this engineering PR. Product, legal, and operational owners must set them based on purpose, jurisdiction, contracts, and user expectations.

### Alternatives
- Retain all code/evidence forever because rows are append-only: reject.
- Add ad hoc deletion to individual tables without a lifecycle policy: reject.
- Claim deletion is complete while backups and exports remain unaddressed: reject.

### Approval required
Approve the policy owner, data classes, retention schedule, deletion semantics, and backup expiry requirements.

## Decision 5 — Define authenticated principal to learner/scope authorization

### Problem
The current acceptance design discusses problem visibility and tenant ownership but does not define the complete authorization contract for creating, replaying, and reading execution evidence.

### Proposed default
Resolve identity and authorization entirely on the server for every request:
1. authenticate the session/token and derive a stable principal ID;
2. resolve the learner account linked to that principal;
3. resolve the active personal scope or verified college membership from trusted records;
4. verify the learner is permitted to execute the requested published problem/version in that scope;
5. derive all persisted owner/scope identifiers server-side; never trust client-supplied student or tenant IDs;
6. on replay, re-authorize before returning any prior result or evidence;
7. enforce the same owner/scope checks on reads, exports, trainer views, TPO views, and background processing.

Define explicit role rules for trainer/TPO access, including whether cohort membership, assignment, or institutional role grants access to source code and detailed execution evidence. Do not infer broad evidence access from the ability to view aggregate progress.

### Alternatives
- Trust client-supplied `student_id` or `tenant_id`: reject.
- Treat problem visibility as sufficient authorization to read evidence: reject.
- Give every trainer/TPO in a college unrestricted source-code access by default: reject pending a documented least-privilege rule.

### Approval required
Confirm principal-to-learner linking, personal ownership, college membership rules, and role-based evidence access.

## Cross-cutting implementation gate

No schema migration, API handler, queue publisher/consumer, runner, or production deployment should begin until:
- the five owner decisions above are approved and recorded in the canonical Blueprint/ADRs;
- the execution-scope mapping is reflected consistently in the identity model and persistence design;
- retention/deletion is designed across database, object storage, logs, exports, and backups;
- the execution topology passes threat-model, capacity, cost, and operational review;
- application-level tests are specified for authorization, idempotency replay/conflict, fingerprint vectors, exact source-byte hashing, isolation, and bounded retry behavior.

## What this proposal does not claim

- It does not claim that the current six-table schema is invalid.
- It does not claim that PostgreSQL primitive tests prove an application transaction.
- It does not approve a permanent evidence-retention model.
- It does not approve Cloudflare Queues, a Go runner, or gVisor as the final deployed topology.
- It does not authorize implementation.

## Owner response

Please approve, reject, or amend each of the five proposed defaults. Once approved, promote the decisions into the canonical Blueprint and relevant ADRs first; then revise PR #216 against that approved contract.


## Owner clarifications received (2026-11-30)

The owner has explicitly confirmed:
1. One canonical learner account can use both College Model and Student-Only.
2. A learner may belong to only one college (membership cardinality/lifecycle details remain to be specified).
3. For learner identity, staff access, and adaptive Student-Only content, consult the historical `flagship-2-decision-log` and the `sky-high-research` staging archive; the resulting reconciliation is documented in `college-student-only-execution-scope-analysis.md`.

### Decisions clarified by historical archive review

- **Canonical learner:** F2D-0508 freezes one canonical learner identity across the product family, separate product profiles and organizational memberships, verified account linking, and governed evidence sharing. F2D-0507 freezes Student 360 as current derived learner state, separate from detailed raw/history stores.
- **Personal ownership:** Student-Only should be a separate product profile/context owned by the same canonical learner, not a duplicate learner identity and not a pseudo-college. A specific relational execution-scope representation is still open.
- **Staff access:** F2D-0012, F2D-0018, F2D-0069, F2D-0435, F2D-0534 and F2D-0535 provide role/resource/batch-scoped access and authorized evidence drill-down principles. They do not grant unrestricted raw code or private evidence access. The detailed field-level permission matrix remains open.
- **Student-Only content:** F2D-0005, F2D-0006, F2D-0017 and F2D-0507–F2D-0514 support progression-driven content and problem recommendations based on learner evidence, needs, retention and transfer. F2D-0509 restricts automatic portability of raw code and confidential institutional evidence. Private college assessment/content entitlement remains separately governed.

### Proposed interpretation — not promoted as approved Blueprint policy

Evaluate a data model with:
- one canonical `learner_id`;
- separate College Model and Student-Only product profiles;
- at most one active college membership per learner according to the owner's clarification;
- execution evidence keyed to canonical learner plus explicit product/evidence context, with college membership association for institutional activity;
- server-side authorization separating learner-owned Student-Only access from assigned-batch/training/institutional views;
- adaptive Student-Only delivery of validated content/problem variants according to progression and entitlement.

Do not change the six-table DDL by simply renaming `tenant_id`. Reconcile the product identity schema, catalog ownership, entitlement, evidence ownership, authorization and idempotency scope together after the canonical Blueprint is updated.

### Still unresolved

- Whether college membership is historically retained and whether a learner may transfer to another college over time.
- Whether a personal profile can link multiple login identities and exact account recovery/link/unlink rules.
- Exact trainer/TPO field-level permissions for source code, compiler/runtime output, test outcomes, exports and integrity evidence.
- Access/entitlement rules for private problem pools and college-originated materials in Student-Only.
- Execution-scope relational implementation, retention/deletion and product-context authorization.
