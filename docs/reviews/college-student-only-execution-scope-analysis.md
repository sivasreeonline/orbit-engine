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


## 8. Reconciliation against the historical Flagship 2 decision archive

The owner directed this review to inspect both `sky-high-research` and, where needed, the canonical `flagship-2-decision-log`. The research repository README explicitly classifies itself as an **unapproved staging workspace** and says nothing becomes an approved requirement until its coverage/traceability audit passes and the owner promotes it into `sky-high-blueprint`. Its status taxonomy also distinguishes frozen/approved decisions from proposed, audit-layer, deferred and open material. Therefore, the records below are used as historical decision evidence and product-owner intent; they are not silently promoted to the current Blueprint by this PR.

### 8.1 Canonical learner identity is already decided

The previous open question "one learner account or two?" is answered by **F2D-0508 — Canonical Learner Identity Across the Product Family** (historical Decision #510, frozen, source SRC-0209):

- One stable internal learner ID identifies the same person across the product family.
- College Placement OS and Individual Placement Mentor retain separate product-specific profiles.
- College, batch, team, role and permission records are contextual memberships, not permanent identity attributes.
- External identity linking/merging requires verification; matching names or email addresses alone are insufficient.
- Learning evidence sharing is governed, compatible and purpose-limited.
- Institutional records, confidential assessments, proctoring evidence and private trainer notes are not automatically exposed across products.
- Leaving an institution or unlinking a profile does not automatically delete the canonical learner identity.

This confirms the owner's answer: **the same learner account can use both College Model and Student-Only**. It does not mean both profiles have the same institutional entitlements or data visibility.

**F2D-0507 — Layered Evidence-Backed Student 360** (historical Decision #509A, frozen, source SRC-0208) further says Student 360 is the current derived learner state, while raw and detailed historical evidence remains in dedicated evidence/history systems. Institutional context must not become permanent learner identity.

**Result:** Do not create a second learner identity for Student-Only. Do not store the learner's only identity inside a college tenant. Model canonical learner identity separately from product profiles, memberships and execution ownership.

### 8.2 College membership cardinality: one college, as owner-confirmed in this conversation

The owner has now explicitly specified that a learner can belong to **only one college**. The historical archive establishes the one-college pilot context (F2D-0011) and college-managed authentication/roles (F2D-0018), but the one-college-per-learner cardinality is treated as the owner's present clarification for this product design.

The data model should therefore support:
- one canonical learner ID;
- zero or one active College Model membership at a time (the user states one college, not multiple);
- a Student-Only product profile for the same learner;
- separate membership/profile lifecycle history so moving out of a college does not rewrite or destroy learner identity;
- verified institutional identifier and verified authenticated account links, as required by F2D-0183/F2D-0184.

**Important unresolved precision:** the owner's statement "No only one college" does not yet define whether a learner may leave one college and later join another, whether historical memberships remain queryable, or whether transfer requires institutional approval. The schema must not assume these lifecycle rules.

### 8.3 Personal ownership belongs to the canonical learner, not to a separate duplicate identity

The archive does not define a literal "personal tenant" or "personal execution scope" entity. What it does freeze is:
- one canonical learner identity across product family (F2D-0508);
- separate product-specific profiles and organizational memberships (F2D-0508);
- Student 360 as layered derived state, distinct from raw evidence (F2D-0507);
- governed sharing categories that exclude restricted evidence by default (F2D-0509).

**Recommended interpretation for execution persistence:** Student-Only execution evidence is owned by the canonical learner identity under the Student-Only product context/profile. College Model evidence is owned by the same learner identity but also associated with the learner's verified college membership and authorized institutional context. These are two distinct evidence authorization contexts, not two learners.

This does not prove that the product needs a separate database tenant row for personal execution. It argues against a fake college ID and against turning a personal profile into a second identity. Whether a dedicated `execution_scope` row or generalized scope abstraction is necessary remains a technical design choice to be reconciled with the Platform identity schema.

### 8.4 Trainer and TPO evidence access — historical decisions provide meaningful limits

The historical decision set provides these rules:

**MVP roles — F2D-0018 (approved):** Student, Team Manager, Team Lead, Batch Owner/Trainer, Training Head, Platform Administrator. Class Representative is not a distinct MVP role at this stage.

**RBAC with batch/team scope — F2D-0069 (approved; detailed matrix open):**
- Authorization derives from assigned role and permitted batch/team/resource scope.
- A role alone does not grant unrestricted access across batches, teams, students, assessments or records.
- Backend checks every protected operation.
- Role and assignment changes are preserved and audited.

**Separate evaluation visibility — F2D-0012 (approved):**
- Students can see their own individual results.
- Authorized trainers can see individual results within assigned responsibilities.
- Team Managers/Leads see only information specifically authorized for their own team and coordination duties.
- Sensitive assessment details and trainer evaluations remain restricted.
- Batch-wide exposure of all students' individual scores is not granted by default.

**One-college organization and trainer-led model — F2D-0011 (approved for pilot context):**
- Batch Owner/Trainer operates within assigned batch.
- Training Head has authorized cross-batch training functions and can create common assessments for selected/all batches.
- Team Managers/Leads have team coordination functions; official activities require trainer approval under the later owner-confirmed context recorded by the decision archive.
- Team outcomes and individual mastery remain separate.

**Trainer priority and personalization — F2D-0476/F2D-0477 (frozen):**
- An authorized trainer may set topic, activity-family, or exact-activity priorities within an authorized student/batch scope and validity window.
- The platform personalizes how the student works toward that target using evidence; trainer priority does not authorize unrestricted access to unrelated records.
- Assessment Mode remains governed by Assessment Engine policy.

**Trainer dashboard — F2D-0535 (approved product-design baseline):**
- Dashboard includes batch-level aggregate monitoring and a searchable live student list with authorized evidence drill-down.
- Individual drill-down can include authorized attempt history, code snapshots/diffs where available, compile/runtime errors and test outcomes.
- Student 360 and coding analytics distinguish raw observations, derived patterns, evidence quality, diagnosis, recommendation and outcomes.
- Public classroom displays use aggregate results; individual concerns are restricted to appropriately access-controlled views.
- Server-side authorization applies to pages, APIs, live events, drill-downs and exports.

**Classroom readiness — F2D-0534 (frozen):**
- Trainer receives evidence-based batch readiness, common error patterns and actionable support insights for their planned topic.
- The trainer retains lesson design/delivery ownership.
- The platform distinguishes insufficient evidence from demonstrated difficulty.
- A signal is not a verdict; no automatic misconduct conclusion from coding behavior.
- Individual prerequisite support is available independently of trainer noticing or accepting a whole-class refresher.

**TPO:** F2D-0435 describes TPO, Training Head and Batch Owner authority to configure placement-drive requirements within their respective institutional scopes. It does not provide unrestricted access to raw code or every student's detailed execution history. The detailed field-level permission matrix is still open.

### 8.5 Recommended evidence-access matrix (policy mapping, not a new approved matrix)

| Actor | Safe default derived from archive | Must not infer |
|---|---|---|
| Learner | Own personal profile, own learning history and Student 360 subject to applicable institutional obligations | Automatic access to hidden tests, private trainer notes or restricted integrity records |
| Batch Owner / Trainer | Assigned batch; individual coding journey drill-down for students/resources they are authorized to manage; operational interventions | All-college evidence or unassigned batches |
| Training Head | Authorized cross-batch training functions and institutional reporting within role scope | Unrestricted raw source-code access to every learner |
| TPO | Institution/placement-drive scope for authorized placement workflows and aggregate/approved reporting | General access to private learner conversations, source code or sensitive assessment material |
| Team Manager / Team Lead | Specifically permitted own-team coordination and limited individual indicators needed for coordination | Full individual assessment detail, raw coding evidence or ability to alter official results |
| Platform Administrator | Platform-operational functions subject to least privilege and audit | Routine educational need-to-know access to all private evidence |

This table translates multiple decisions into a conservative access baseline. It is **not** the missing field-level permission matrix. Exact resource/field permissions, temporary delegated access, trainer assignment changes, evidence export, and audit requirements need an approved consolidated matrix before application implementation.

### 8.6 Student-Only content and adaptive problem access

The owner says Student-Only learners should receive new problems and learning content according to their progressions. The archive supports this direction:

- F2D-0005 (approved): coding-attempt history informs strengths/gaps and personalized daily challenges; raw evidence stays separate from inferred learning state.
- F2D-0006 (approved learning-cycle direction): identify likely gap → short teaching/guide → knowledge check → targeted coding practice → unseen independent reassessment; balance remediation, fluency and advanced/transfer activity.
- F2D-0017 (approved MVP): Coding Practice Engine (Java/Python), daily personalized learning, evidence-based recommendations and question-bank/problem capabilities.
- F2D-0507/F2D-0511–0514 (frozen): Student 360, governed mastery, multidimensional evidence and evidence status separate from mastery.
- F2D-0473–0475 (evidence-backed question pool and content integrity chain) and F2D-0476 onward (trainer-scoped adaptive execution) support validated problem variants and personalized execution within authorized constraints.
- F2D-0509 (frozen): learning state may be portable when compatible and authorized; restricted evidence such as raw code snapshots and detailed attempt histories is not automatically shared across products.

**Recommended interpretation:** Student-Only should not be restricted to a static set of global public problems. Its learner-owned product profile should receive eligible global problems plus a governed, progression-driven feed of validated new problems/variants and learning content from the content-intelligence/question-pool pipeline. Eligibility, sequencing and difficulty should be guided by the learner's current evidence, goals, prerequisites, retention and transfer needs.

**Important boundary:** adaptive selection does not mean private college problem sets or assessment content automatically become available to Student-Only. The archive does not provide a blanket product licensing/access rule for all private problem pools. Catalog ownership, publication status, licensing/entitlement, assessment restrictions, content validation, and evidence compatibility must be checked independently. The student's raw college code/assessment history is not automatically imported into the Student-Only profile; governed portable learning-state claims may be considered only where compatibility, purpose and permission permit.

### 8.7 Execution-scope architecture conclusion

The earlier Option A first-class scope remains a useful candidate, but the purpose should now be described more precisely:

- **Canonical learner identity:** one stable internal learner ID across product family.
- **Product profile:** at least a College Model profile/context and a Student-Only profile/context; one learner may use both.
- **Institutional membership:** at most one college membership per learner per the owner's present requirement; membership is contextual, not identity.
- **Execution ownership/context:** evidence is owned by the canonical learner and associated with the product/evidence context and, for college work, the verified college membership and resource/assessment scope.
- **Authorization:** personal learner access and institutional staff access use different policies; every operation is enforced server-side and every access to restricted evidence is audited.
- **Content access:** problem visibility, entitlement, assessment eligibility, and evidence ownership are separate checks.

Do not blindly use `tenant_id = learner_id`, `tenant_id = college_id`, or a sentinel value. Determine whether the current Orbit Engine `tenant_id` should be replaced/augmented by `learner_id`, `product_context_id`, `college_membership_id`, or a first-class execution-scope identifier after the Platform identity schema is inspected and the Blueprint is updated.

## 9. Source traceability and authority caveat

Primary historical records reviewed:

- `sky-high-research/README.md`, `STATE.md`, `STATUS_TAXONOMY.md`, `DOMAIN_MAP.md`, `PROTOCOL.md` — establishes staging/approval rules and archive status discipline.
- `flagship-2-decision-log/decisions/F2D-0005` and `F2D-0006` — coding journey and adaptive-learning loop.
- `F2D-0011`, `F2D-0012`, `F2D-0017`, `F2D-0018`, `F2D-0069` — college pilot, evaluation visibility, MVP capability set, authentication/roles and RBAC scope.
- `F2D-0182`–`F2D-0184` — identity onboarding, verified roster and permanent internal student ID.
- `F2D-0435`, `F2D-0473`–`F2D-0486` — institutional allocation authority, validated problem pools, scoped trainer priority and adaptive execution.
- `F2D-0507`–`F2D-0514` — layered Student 360, canonical learner identity, governed portability and mastery/evidence separation.
- `F2D-0534`–`F2D-0535` — evidence-driven classroom readiness and trainer dashboard access/presentation baseline.

The research workspace README explicitly says it is unapproved staging and not itself an approved requirements source. The historical decision log is the canonical archive of past owner decisions, but archived frozen decisions still require reconciliation/promotion into the current approved `sky-high-blueprint` before becoming current engineering authority. This PR records the traceability and uses the owner's direct answers in this conversation; it does not edit either source repository.
