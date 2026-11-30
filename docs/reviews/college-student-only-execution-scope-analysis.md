# College Model vs Student-Only Execution Scope — Technical Decision Analysis

**Status:** Proposed analysis; owner decision required  
**Date:** 2026-11-30  
**Related:** PR #216; `docs/reviews/m1-execution-persistence-owner-decision-proposal.md`  
**Authority:** The approved `sky-high-blueprint` remains the product source of truth. This document proposes no accepted product or schema decision.

## 1. Finding

The current M1 schema uses a non-null `tenant_id` and `student_id` on snapshots, attempts and idempotency keys. The current specification describes these as opaque identity references from an authenticated principal. However, the approved Blueprint distinguishes two product models:

- College Model: college-managed membership, batches and authorized institutional views.
- Student-Only Model: independently used without institution-managed control.

The Blueprint explicitly says global/Student-Only entities need an explicit model rather than a fake college identifier. Therefore, a single non-null `tenant_id` cannot be assumed to represent both models unless the identity model formally defines a broader scope abstraction and its ownership semantics.

A second distinction is necessary: **problem catalog visibility** and **execution evidence ownership** are different authorization questions. A globally published problem can be executable by both product models, but that does not make a student's attempt or source code globally readable.

## 2. Existing facts and constraints

### Approved Blueprint facts
- College-scoped operations are authorized through trusted server-side college membership.
- A client-supplied `college_id` is not proof of access.
- Student-Only/global entities must have an explicit model.
- Authentication integration and role/membership resolution are roadmap work; the platform README does not claim real identity-provider sign-in is implemented.

### Existing Orbit Engine facts
- `problems.tenant_id` is nullable: NULL represents a global catalog problem; non-NULL represents a tenant-owned problem.
- The proposed execution evidence tables require `tenant_id NOT NULL` and `student_id NOT NULL`.
- The request algorithm uses the authenticated tenant to authorize global or matching-tenant published current problem versions.
- Composite foreign keys preserve consistency of tenant/student/problem/action identities across evidence records.
- Current PostgreSQL tests prove relational integrity and selected catalog authorization fixtures, not platform identity mapping or user membership authorization.

### Consequence
Do not rename `tenant_id` to `college_id` mechanically. The schema currently uses tenant identity both as an evidence partition key and as an input to catalog authorization. Those responsibilities need to be separated or explicitly reconciled.

## 3. Options

### Option A — First-class execution scope (recommended for evaluation)

Introduce a canonical scope abstraction in the product identity model, with explicit scope kinds such as `COLLEGE` and `PERSONAL`. Each execution evidence record belongs to exactly one scope and one learner.

Conceptual shape (not approved DDL):

- `execution_scopes`
  - stable scope ID
  - scope kind: COLLEGE or PERSONAL
  - College scope: references a real college
  - Personal scope: references the owning user/account
  - database constraints ensure exactly the appropriate owner reference is populated
- Membership/ownership mapping
  - College scope membership is derived from trusted, active college membership records and role policy
  - Personal scope access is derived from the authenticated account's ownership link
- Evidence records
  - reference `scope_id` and `student_id`
  - never accept either from an untrusted request body
  - composite keys/FKs ensure attempt, snapshot, submission and idempotency records share the same scope and learner
- Catalog authorization
  - remains independent: global problems are visible under global catalog policy; college-owned problems require authorized college context
  - personal learners cannot access college-private problems unless an explicit product rule grants it

**Benefits**
- Represents both product models without fake college IDs.
- Makes the evidence access boundary explicit and stable.
- Allows a learner to participate in multiple colleges without conflating those memberships with the learner's personal account.
- Keeps catalog ownership separate from evidence ownership.

**Costs**
- Requires a canonical scope entity and trusted mapping from authenticated principal to scope.
- Requires explicit policies for trainers/TPOs and learners who belong to multiple colleges.
- Requires a schema revision and migration plan; not a drop-in change to the six-table DDL.

**Risk to resolve**
Do not assume every student has one globally unique student row or one active college. Define identity linking and membership cardinality in the platform Blueprint first.

### Option B — Generalize the existing tenant abstraction

Retain a non-null `tenant_id`, but formally redefine the tenant table as a scope/ownership container with an explicit kind (for example COLLEGE or PERSONAL). A personal tenant must be a real first-class record owned by a user, not a sentinel college ID.

**Benefits**
- Potentially preserves the existing composite FK shape and much of the six-table design.
- Keeps evidence partitioning on one non-null identifier.
- Could simplify uniqueness and indexing.

**Costs**
- Requires proof that the existing tenant concept is not semantically synonymous with a college throughout the platform and Orbit Engine.
- Requires all authorization code to distinguish personal and college scope types.
- Risks leaking tenant terminology into product concepts and confusing catalog tenant ownership with evidence ownership.
- Existing problem catalog semantics would need a clearly defined mapping; a personal scope must not accidentally own or expose college catalog content.

**Approval condition**
Only acceptable if the Blueprint explicitly adopts tenant as a generalized scope abstraction and documents its relationship to college and personal account ownership.

### Option C — Nullable `tenant_id` with a separate personal owner column

Keep `tenant_id` for College Model records and represent Student-Only ownership with a separate personal owner identifier. Add checks requiring exactly one of the two scope forms.

**Benefits**
- Makes the two ownership modes explicit in rows.
- Avoids creating a personal pseudo-college.

**Costs**
- Nullable scope keys complicate composite unique/FK constraints and idempotency uniqueness.
- Every query, index, foreign key, retry key, and authorization predicate must correctly branch by scope type.
- A nullable tenant alone is ambiguous unless the personal owner is mandatory and the CHECK constraint enforces exactly one mode.

**Assessment**
Valid as a possible relational design, but less attractive than a normalized scope entity if additional product models or delegated access are expected.

## 4. Recommendation

Evaluate **Option A — first-class execution scope** as the preferred product architecture. It is the clearest match for the Blueprint's two product models and its prohibition on fake college identifiers.

Do not adopt Option A in code or DDL yet. First answer these owner-level questions:

1. Is a learner account globally unique and reusable across College Model and Student-Only experiences?
2. Can one learner belong to multiple colleges at once, and can a single execution be associated with exactly one selected college context?
3. Does Student-Only ownership belong directly to the authenticated user, or to a separately modeled learner profile that can be linked to more than one login identity?
4. Which roles can read raw source code, compiler/runtime output, hidden-test-derived results, and aggregate progress? Are trainer/TPO permissions assignment- or batch-scoped?
5. Can a Student-Only learner execute global catalog problems only, or can they purchase/access separately licensed private problem sets?

These answers determine scope cardinality, foreign keys, uniqueness, authorization and audit requirements.

## 5. Required authorization invariants (regardless of option)

1. The authenticated principal is resolved server-side.
2. The principal maps to a learner account through trusted identity-link records.
3. The active execution scope is selected/derived server-side and verified for that learner.
4. College access requires active membership and a role permitted for the requested operation.
5. Personal scope access requires ownership by the authenticated account.
6. Every execution, snapshot, submission, idempotency replay, result, export and evidence read is checked against the same owner/scope policy.
7. Problem visibility is checked separately from evidence ownership.
8. Trainers/TPOs receive no source-code access merely because they belong to the same college; access is least-privilege and policy-driven.
9. Background jobs carry stable identifiers only and revalidate/derive the authorization context from persisted trusted records; queue payloads are not authority.
10. Cross-college and cross-user access tests cover reads and writes, including replay and administrative/delegated paths.

## 6. Effect on PR #216

Until an owner decision is made:
- Keep the six-table DDL as a validated **candidate acceptance schema**, not the final product contract.
- Do not silently substitute `college_id` for `tenant_id`.
- Do not insert sentinel UUIDs for Student-Only learners.
- Do not relax NOT NULL or add nullable columns as an expedient.
- Do not implement migration 0003 or API handlers.
- Preserve current PostgreSQL validation evidence as evidence about the current candidate schema only.

After the Blueprint adopts an ownership model, revise the schema, fingerprint scope, advisory-lock uniqueness scope, catalog authorization predicate, composite FKs, indexes and test fixtures together. A partial rename would leave identity and isolation semantics inconsistent.

## 7. Decision record needed

The approved Blueprint should contain:
- canonical learner identity and identity-link cardinality;
- canonical execution-scope types and ownership references;
- college membership and personal ownership rules;
- multi-college selection behavior;
- evidence access matrix by role and data class;
- catalog visibility rules per product model;
- cross-scope isolation invariants and required tests.

Only then should an ADR select the relational representation and authorize a schema revision.
