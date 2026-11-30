# M1 Execution Persistence — Blueprint Alignment Review

- **Status:** Review artifact; not a product approval or implementation authorization.
- **Reviewed:** 2026-11-30
- **Target:** PR #216, branch `design/m1-execution-persistence`
- **Review basis:** Current approved `sky-high-blueprint` repository plus the proposed M1 execution-persistence specification and its validation artifacts.
- **Historical context:** `sky-high-research` explicitly identifies itself as unapproved staging material. Its records are not promoted or treated as binding requirements by this review.

## 1. Executive finding

The six-table design is a coherent **durable execution-acceptance boundary** for a future coding-judge subsystem. The PostgreSQL DDL, relational invariants, authorization predicate fixtures, and independent-connection primitive tests provide useful database-level evidence.

However, PR #216 is **not yet demonstrably aligned to an approved end-to-end Sky High execution-engine plan**. The current approved Blueprint is an initial product foundation whose roadmap covers foundation, login, authentication integration, and the protected application shell. It does not yet approve the coding-judge milestone, the queue/runner execution architecture, the Student-Only persistence scope, or the evidence dimensions and lifecycle needed by the broader learning journey.

This is a requirements-governance gap, not evidence that the six-table schema is invalid. Keep this PR design-only and draft until the owner resolves the P0 questions below in the Blueprint (or explicitly confirms the authoritative product scope and milestone mapping).

## 2. Authoritative sources and boundaries

### Approved Blueprint reviewed

- `README.md`: Sky High product principles, College Model and Student-Only Model, repository responsibilities, current milestone.
- `docs/product/PRODUCT_VISION.md`: audiences, learning-journey differentiator, release models.
- `docs/architecture/SYSTEM_ARCHITECTURE.md`: target frontend/backend/data architecture and college-isolation invariant.
- `docs/security/SECURITY_BASELINE.md`: authentication, authorization, tenant isolation, abuse controls and release checklist.
- `docs/roadmap/ROADMAP.md`: current milestone sequence (M0 foundation, M1 login, M2 authentication, M3 protected shell).

### PR #216 reviewed

- `docs/specifications/m1-execution-persistence-design.md`
- `apps/api/tests/db/m1-execution-persistence-validation.sql`
- `apps/api/tests/db/m1-execution-persistence-concurrency.sh`
- `.github/workflows/m1-postgres-validation.yml`

### Historical material not promoted

The `sky-high-research` README states that it is a staging workspace and that requirements become approved only after coverage/traceability audits and owner review/promotion into `sky-high-blueprint`. Therefore, historical Flagship 2 decision records—including detailed Student 360, RPG, evidence-dimension, reward, and accepted-result policies—are not treated here as approved requirements. If any of those are intended to govern this subsystem, they must first be explicitly reconciled into the Blueprint.

## 3. Alignment matrix

| Area | Approved Blueprint position | PR #216 position | Assessment |
|---|---|---|---|
| Learning journey | Preserve attempts, snapshots/diffs, compiler/runtime feedback, test outcomes and progression | Persists one exact source snapshot and immutable Run/Submit attempt per accepted request | **Partial alignment.** Correct first persistence slice; not the complete learning-evidence model |
| College Model tenancy | College-scoped data; validate membership and authorization server-side | Requires non-null `tenant_id`; uses tenant ownership for problem visibility | **Unresolved mapping.** Blueprint names `college_id`; no approved mapping to `tenant_id` |
| Student-Only Model | Core experience without institution-managed control; global entities need an explicit model, not a fake college ID | Requires non-null `tenant_id` and `student_id` for every snapshot, attempt and idempotency record | **P0 design question.** No approved representation for Student-Only ownership/scope |
| Identity and authorization | Trusted server-side identity and membership; client tenant ID is not proof | IDs are supplied from authenticated principal; API must fail closed; auth integration unresolved | **Conditional alignment.** Safe only after approved principal-to-student/scope mapping and membership checks exist |
| Product milestone | Current roadmap M1 means Login Experience | Orbit Engine calls Core Coding Judge “M1” | **P0 governance ambiguity.** Two different M1 milestones exist; establish a shared milestone namespace or rename one |
| Execution architecture | Workers, Neon and R2 are in the initial target architecture; broker/extra infrastructure only when justified | Adds Cloudflare Queues, transactional outbox, separate Go runner and gVisor candidate | **Not yet Blueprint-approved.** These choices exist in the Orbit Engine legacy architecture records but are not explicit in the current approved Blueprint |
| Result lifecycle | Product vision expects test outcomes and progression | M1 stops at durable acceptance; no result, test-case or evaluation-report tables | **Intentional deferral.** Needs a traceable next milestone and stable extension boundary |
| Evidence dimensions / Student 360 | Blueprint commits to a learning journey but does not define dimensions or scoring | M1 stores raw attempt/source metadata only | **Not specified at this layer.** Do not add inferred capability scores to this schema |
| Technical verdict vs learning interpretation | Blueprint says learning journey over final verdicts; no detailed state-separation policy | M1 stores no verdict or learning interpretation | **Safe deferral.** Any separate mastery/reward/integrity policy needs explicit Blueprint approval |
| Privacy and retention | Security baseline requires safe data handling; no detailed source-retention schedule | Retention/deletion and legal basis are explicitly open | **P0 before pilot.** Append-only triggers cannot be interpreted as permanent retention |
| Artifact storage | R2 for larger artifacts when needed | Source bytes in PostgreSQL up to 200,000 bytes; R2 threshold deferred | **Compatible in principle.** Define threshold, object lifecycle and deletion semantics before production scale |
| Queue delivery | Not specified in the approved Blueprint | Outbox is authoritative; queue is at-least-once downstream | **Needs ADR promotion.** Publisher/consumer/lease/dead-letter lifecycle remains out of scope |
| Runner security | Security baseline requires isolation, no egress by default, resource limits, private runner and no secrets in sandbox | No execution occurs in this PR | **Correct exclusion.** Real execution remains gated by independent security proof and approval |
| Observability and audit | Blueprint requires observable behavior without logging secrets | No application audit-event or operational telemetry model in this schema | **Deferred.** Define before end-to-end pilot, with source redaction and access auditing |

## 4. P0 decisions required before implementation approval

### P0-1 — Resolve milestone identity and product scope

The approved Blueprint's M1 is Login Experience. The Orbit Engine documents use M1 for Core Coding Judge. This naming collision makes roadmap and approval references ambiguous.

**Required outcome:** Add the coding-judge/execution-persistence work to the approved Blueprint roadmap under an unambiguous milestone identifier, with its dependencies and exclusions. Confirm whether Orbit Engine is the implementation subsystem of the Sky High Platform or a separately governed engineering track.

### P0-2 — Define College Model and Student-Only data scope

The Blueprint requires college-scoped authorization but also a Student-Only model without fake college IDs. PR #216 currently requires `tenant_id NOT NULL` on all evidence and idempotency rows.

**Required outcome:** Define the canonical ownership/scope identity for each product model and how it maps to the execution records. Decide whether Student-Only learners receive a real personal scope/tenant or whether the schema needs a different explicit scope representation. Do not silently equate `tenant_id` with `college_id`.

### P0-3 — Approve the execution architecture

The approved Blueprint does not yet specify Cloudflare Queues, transactional outbox lifecycle, Go runner deployment, or gVisor. Those may be sensible choices, but the current Blueprint says infrastructure must be justified and validated.

**Required outcome:** Promote the required architecture and its operational assumptions into Blueprint ADRs, including queue delivery semantics, runner trust boundary, network isolation, result persistence, connectivity, capacity and failure handling. Keep M0 security proof separate from M1 product acceptance.

### P0-4 — Set retention, deletion and privacy rules

The source snapshots contain sensitive student code. Five tables are append-only in the proposed DDL, while the spec itself says retention/deletion and legal basis are unresolved.

**Required outcome:** Approve retention periods, deletion/anonymization/legal-hold rules, student access/export/correction rights, auditability, backup expiry and object-storage lifecycle. Define how approved deletion interacts with immutable evidence before production pilot. “Append-only” must not mean “retain forever”.

### P0-5 — Approve the principal-to-student authorization contract

The database intentionally has no identity tables, and tenant/student IDs are opaque. The Blueprint requires trusted membership data and server-side authorization on every protected request.

**Required outcome:** Specify how the authenticated principal maps to student identity, College Model membership, Student-Only ownership, trainer/TPO permissions, and any delegated access to attempts. Problem visibility alone is not sufficient authorization to read a student's code or evidence.

## 5. Follow-on design work (not blockers to this isolated DDL, but required before the corresponding feature)

1. **Attempt/result lifecycle:** Keep immutable attempt identity separate from mutable job/dispatch/result state. The current `execution_jobs.state = 'QUEUED'` constraint is appropriate for the acceptance-only slice, but a later migration must deliberately expand or separate lifecycle state before RUNNING/COMPLETED/FAILED transitions.
2. **Outbox dispatch lifecycle:** Preserve immutable event identity. Design a separate mutable dispatch/lease state boundary (or another explicitly justified mechanism) for claiming, publishing, acknowledgement, retry, lease expiry and dead-letter handling.
3. **Result/evaluation model:** Add versioned, idempotent result persistence, sanitized per-test outcomes, aggregate verdicts, resource metrics, and a rule that conflicting terminal results cannot overwrite each other.
4. **Evidence journey:** Plan additional change-aware snapshots/diffs and compiler/runtime/test evidence. One snapshot per Run/Submit is not equivalent to continuous editor history or a complete learning journey.
5. **Student-visible evidence:** Define evidence dimensions, confidence/freshness, explanations, next actions, privacy boundaries and correction/dispute paths before rendering progress or mastery claims.
6. **Separate decision dimensions:** If approved in the Blueprint, keep technical correctness, learning interpretation/mastery, reward eligibility and assessment-integrity review as distinct concepts. Do not derive one automatically from another.
7. **R2 migration:** Set a threshold based on measured payload size, access pattern, cost and retention; preserve hashes and private object authorization. Keep PostgreSQL metadata authoritative.
8. **Abuse controls:** Define per-student, per-assessment and per-tenant quotas, rate limits, concurrency budgets and abuse responses.
9. **Operational observability:** Correlation IDs, redacted structured logs, audit events, queue lag, retry/dead-letter metrics, runner health and incident procedures.

## 6. Validation audit — what the current green checks prove

The code/test commit `8783304102c4d8c0d1915e25d7cc90603c587359` passed repository CI, secret scanning and both M1 PostgreSQL workflow runs (#53 and #54). The subsequent review-only documentation commit `79ce54c3fc5df0a42ffbbbdf8987cbb07356b8f0` did not change the DDL or test harness; M1 PostgreSQL run #55 also passed on that head, and secret scanning run #195 passed. CI run #3435 was still in progress when this review was written. The PostgreSQL suite executes the canonical DDL against PostgreSQL 17 after catalog migrations and checks relational constraints, catalog authorization fixtures, FK catalog shape, append-only guards, rollback, and test-only independent-connection lock/unique-conflict primitives.

These results do **not** prove an application implementation, HTTP behavior, actual request fingerprint encoding, advisory-lock key encoding, identity-provider authorization, result lifecycle, queue publisher/consumer, runner isolation, retention compliance or end-to-end student evidence capture.

### Validation coverage still missing from the documented matrix

- The relational suite tests 1-, 255- and 256-byte ASCII idempotency keys and whitespace-only input, but does not exercise multibyte UTF-8 keys at the byte boundary.
- The concurrency shell harness uses READ COMMITTED transactions; it does not test an application-level refusal/retry policy under REPEATABLE READ.
- No fixed test vectors yet prove fingerprint v1 or advisory-lock key encoding. Those belong in application-level tests once implementation is separately authorized.
- No application transaction tests exist yet for exact source-byte replay, same-key/different-payload HTTP 409, stable replay identifiers, or bounded unique-conflict retry.
- Database fixtures use arbitrary 32-byte digest values to test width constraints; they do not prove the API computes SHA-256 over the exact stored source bytes.
- No UTF-8 validation test exists at the API boundary; PostgreSQL `bytea` itself does not establish that source bytes are valid UTF-8.

These are accurately deferred implementation tests, not failures of the current PostgreSQL DDL gate. The design document should not describe the full request algorithm as application-validated until those tests exist.

## 7. Recommendation and stop gate

**Recommendation:** Retain PR #216 as an open draft design/validation PR. Do not merge it as a production-ready implementation contract and do not create migration 0003, API repositories/routes, queue publisher/consumer, runner integration or deployment from this review.

Before implementation approval, obtain owner decisions for P0-1 through P0-5 and promote the resulting requirements/ADRs into `sky-high-blueprint`. Then update the M1 specification only where those approved decisions require it, preserving the current PostgreSQL evidence and explicit scope exclusions.

This review does not claim the historical research staging archive is approved, does not promote any unapproved decision, and does not authorize implementation.


## 8. Cross-repository implementation reality check (2026-11-30)

The current sky-high-platform default branch was inspected recursively. Its tracked tree currently contains only README.md, docs/README.md, and docs/implementation/LOGIN_IMPLEMENTATION_PLAN.md. There is no application source, identity provider integration, session implementation, identity schema, learner table, college membership table, role-assignment table, or authorization middleware at this head. Therefore “reuse Sky High identity, college, batch and student entities” in the Orbit Engine logical data model describes a future dependency, not an existing implementation contract. Do not write foreign keys to imagined tables or assume principal-to-learner mapping is already available.

The current approved Blueprint was read directly at its default branch. Its system architecture explicitly says College-scoped records use college_id directly or through a carefully modeled relationship; membership is checked server-side; client-supplied college identifiers are not authorization evidence; and Student-Only/global entities need an explicit model, not a fake college identifier.

### 8.1 Recommended execution ownership model (engineering recommendation; not yet owner-approved)

Do not model learner product access by overloading tenant_id, college_id, or student_id as interchangeable concepts. They answer different questions:

- **Learner identity:** who is the person? One canonical learner_id across College Model and Student-Only.
- **Product profile:** which product experience/configuration is active? Separate College Model and Student-Only profiles; not separate human identities.
- **Organizational membership:** which college currently has a verified relationship with the learner? One active college membership at a time, with history retained according to approved policy.
- **Execution ownership:** whose source code and attempt evidence is this? The canonical learner.
- **Execution context:** under which product/organizational context was the attempt created? College Model or Student-Only, with college context only for College Model.
- **Problem entitlement:** is this learner allowed to use this problem/version in this context? This is a content-access decision, not evidence ownership.

Recommended logical shape for the next design revision:

1. Introduce a first-class execution_scope (or equivalently named context) with a stable opaque ID and an explicit scope kind: COLLEGE or STUDENT_ONLY.
2. For COLLEGE, require a real college_id and a verified active learner membership at acceptance time. For STUDENT_ONLY, bind the scope to the canonical learner_id and require no college ID. Enforce exactly one valid scope shape with database constraints. Never create a fake college or pseudo-tenant for a personal learner.
3. Put canonical learner_id and execution_scope_id on snapshots, attempts, and idempotency scope. Keep both: the learner is the evidence owner; the scope captures context. Keep problem/version identity separate.
4. Make the scope immutable for each accepted attempt. A later college transfer or profile change must not silently rewrite historical evidence context. Transfer and membership-history policy remains a separate Blueprint decision.
5. Resolve the scope from authenticated server-side identity, verified product profile and membership records. Never accept learner_id, college_id, or scope ID from an untrusted request body as proof of authorization.
6. Authorize access to source snapshots and attempt evidence separately from problem visibility. A trainer's ability to view an assigned student's evidence must be derived from an explicit role + assignment + resource + purpose policy and enforced on every read/replay/export/background path. TPO or trainer status must not imply unrestricted raw-code access.
7. Model content visibility/entitlement independently: global/public learning content may be available to Student-Only learners, while institution-private assessments, hidden tests, restricted question pools and confidential institutional content remain unavailable unless separately authorized. Do not infer that portable learning state grants access to private college content.

This is a recommended conceptual model, not a final DDL. Before implementing it, define the canonical learner/profile/membership schema and field-level access policy in the Blueprint, then design exact FKs, uniqueness constraints, temporal membership semantics and deletion behavior. In particular, do not simply make tenant_id nullable and call the problem solved: nullable ownership without a first-class scope makes authorization and idempotency ambiguous.

### 8.2 Login requirement contradiction found in the approved Blueprint

docs/product/LOGIN_REQUIREMENTS.md currently contains a direct contradiction:
- The goal and authentication-flow sections explicitly require **email OTP-only** and exclude password login/password recovery.
- The functional-requirements section later requires an email/password field, password visibility toggle and password recovery.

The top-level goal and dedicated authentication-flow section are the coherent, specific direction; the later password bullets appear stale or copied from a password-login template. Engineering recommendation: treat **email OTP-only** as the intended login contract and revise/remove the conflicting password requirements in a Blueprint change, rather than implementing both flows or silently adding passwords. Before production, the OTP provider, expiry, one-time-use, rate limiting, resend cooldown, abuse controls, session issuance/revocation, and recovery/account-change procedures still need explicit decisions. This review records the conflict and recommendation; it does not modify the canonical Blueprint.

### 8.3 Milestone and repository boundary recommendation

Keep Blueprint milestones globally unambiguous (for example, SH-M1 Login Experience and SH-M2 Authentication & Protected Shell), and name Orbit Engine engineering milestones by subsystem (OE-M0 Secure Execution Proof, OE-M1 Core Coding Judge) rather than using bare M0/M1 in cross-repository discussions. Record Orbit Engine as a subsystem of Sky High Platform in the Blueprint only after the product owner confirms the dependency and release sequencing.

The Blueprint's development workflow says features begin with requirements/acceptance criteria and significant technical choices receive ADRs. Accordingly, the next approval-ready artifacts should be Blueprint proposals for:
- canonical learner/profile/membership identity and product-context model;
- execution-scope ownership and evidence authorization;
- content entitlement versus evidence ownership;
- coding-judge subsystem scope and milestone mapping;
- queue/outbox/runner trust boundary and operational assumptions;
- source-code evidence retention/deletion/privacy.

### 8.4 Immediate effect on PR #216

The current six-table PostgreSQL evidence remains valid for the schema that was tested. It does not validate the recommended scope model or prove the application has an authenticated learner context. The current tenant_id NOT NULL schema should therefore remain a **candidate baseline only**. Do not promote it to canonical production schema until the ownership/scope contract is approved and its relational constraints and authorization fixtures are redesigned accordingly.

No application, identity, membership or auth code was changed by this review.
