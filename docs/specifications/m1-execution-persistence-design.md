# M1 Execution Persistence — Design Specification

- Status: **Proposed design; not an implementation authorization**
- Scope: M1 durable request acceptance, immutable attempt evidence, job intent, idempotency and transactional outbox record.
- Explicitly excluded: migration creation, API routes/repositories, queue publisher/consumer, runner integration, execution result persistence, sandbox implementation and deployment.
- Governing sources: `AGENTS.md`, `architecture-baseline.yaml`, ADR-0005, ADR-0006, ADR-0012, ADR-0014, ADR-0015, decision register D-004/D-005/D-012/D-017/D-018/D-019/D-025.

## 1. Architecture and scope

Neon PostgreSQL is authoritative. The API validates/authenticates the request and atomically persists the request's immutable evidence and the intent to execute it. Cloudflare Queues is downstream delivery only. Queue messages are at-least-once and are not authoritative state.

The execution path remains:

1. Authenticated API request (Run or Submit).
2. Validate problem visibility, payload, language/runtime pin and source byte limit.
3. One PostgreSQL transaction persists the source snapshot, immutable attempt, queued job, optional submission, outbox event and completed idempotency record.
4. Commit.
5. Return HTTP 202 with stable identifiers.
6. A later, separately scoped queue-orchestration slice claims/publishes outbox records and integrates a runner.

**M1 persistence does not execute code.** Never execute source in Workers, Durable Objects, the API process or the browser. Do not add a queue publisher/consumer or runner behavior in this slice. Do not expose hidden test inputs/expected outputs. Judge0 remains prohibited.

## 2. Decisions fixed by this design

- Run and Submit each create a distinct immutable attempt.
- An attempt is immutable evidence, not a mutable lifecycle row. It has no `status` or `completed_at`.
- M1 job state is `QUEUED` only. Future lifecycle state belongs to the job/dispatch/result model, not the immutable attempt.
- A source snapshot stores exact UTF-8 source bytes and the SHA-256 digest of those exact bytes. The API computes the digest; database checks byte length and digest width. No pgcrypto extension is assumed.
- A snapshot is not deduplicated by hash. A hash is an integrity identifier, not a uniqueness key. This avoids treating a theoretical SHA-256 collision as byte equality and ensures each attempt has a stable source artifact.
- Snapshot source limit is **200,000 UTF-8 bytes**, not 200,000 Unicode characters. API validation and database constraint must enforce the same byte limit.
- Tenant and student IDs are opaque identity references supplied by the authenticated Sky High principal. This schema does not create identity tables.
- Tenant/problem authorization is checked by the API against the problem's owning tenant: global problems (`problems.tenant_id IS NULL`) are visible according to the existing catalog policy; tenant-owned problems require equality with the authenticated principal's tenant. The DB FKs below enforce internal record consistency, not identity-provider authorization.
- Idempotency records are inserted only as completed records in the same transaction as the accepted attempt. No committed PENDING reservation exists.
- Queue payload contains identifiers only; never source code, credentials, hidden tests or secrets.
- No outbox publisher lifecycle columns are introduced in this persistence slice.

## 3. Relational model

Six tables are required:

1. `code_snapshots`: immutable exact source artifact.
2. `execution_attempts`: immutable Run/Submit evidence and canonical execution identity.
3. `execution_jobs`: one queued work item per attempt.
4. `submissions`: Submit-specific resource linked to a SUBMIT attempt.
5. `idempotency_keys`: completed request replay record.
6. `outbox_events`: durable execution-requested event written in the same transaction.

### 3.1 SQL design

The following is a reviewable schema blueprint, not a migration file. It assumes the existing `problems` and `problem_versions` tables and `schema_migrations` convention remain unchanged.

```sql
CREATE TABLE code_snapshots (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  student_id uuid NOT NULL,
  problem_version_id uuid NOT NULL
    REFERENCES problem_versions(id) ON DELETE RESTRICT,
  source_bytes bytea NOT NULL,
  source_sha256 bytea NOT NULL,
  source_size integer GENERATED ALWAYS AS (octet_length(source_bytes)) STORED,
  created_at timestamptz NOT NULL DEFAULT now(),

  CHECK (octet_length(source_bytes) BETWEEN 0 AND 200000),
  CHECK (octet_length(source_sha256) = 32),
  UNIQUE (id, tenant_id, student_id, problem_version_id)
);

CREATE INDEX idx_code_snapshots_owner_problem
  ON code_snapshots (tenant_id, student_id, problem_version_id, created_at DESC);

CREATE TABLE execution_attempts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  execution_id uuid NOT NULL DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  student_id uuid NOT NULL,
  action varchar(8) NOT NULL CHECK (action IN ('RUN', 'SUBMIT')),
  problem_version_id uuid NOT NULL
    REFERENCES problem_versions(id) ON DELETE RESTRICT,
  code_snapshot_id uuid NOT NULL,
  language varchar(16) NOT NULL CHECK (language IN ('JAVA', 'PYTHON')),
  runtime_version varchar(80) NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),

  UNIQUE (execution_id),
  UNIQUE (id, execution_id),
  UNIQUE (id, tenant_id, student_id, problem_version_id, action),
  FOREIGN KEY (
    code_snapshot_id, tenant_id, student_id, problem_version_id
  ) REFERENCES code_snapshots (
    id, tenant_id, student_id, problem_version_id
  ) ON DELETE RESTRICT
);

CREATE INDEX idx_execution_attempts_student_created
  ON execution_attempts (tenant_id, student_id, created_at DESC);

CREATE TABLE execution_jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  attempt_id uuid NOT NULL UNIQUE,
  execution_id uuid NOT NULL UNIQUE,
  state varchar(16) NOT NULL DEFAULT 'QUEUED'
    CHECK (state = 'QUEUED'),
  created_at timestamptz NOT NULL DEFAULT now(),

  FOREIGN KEY (attempt_id, execution_id)
    REFERENCES execution_attempts (id, execution_id)
    ON DELETE RESTRICT,
);

CREATE TABLE submissions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  attempt_id uuid NOT NULL UNIQUE,
  tenant_id uuid NOT NULL,
  student_id uuid NOT NULL,
  problem_version_id uuid NOT NULL,
  action varchar(8) NOT NULL DEFAULT 'SUBMIT' CHECK (action = 'SUBMIT'),
  created_at timestamptz NOT NULL DEFAULT now(),

  FOREIGN KEY (
    attempt_id, tenant_id, student_id, problem_version_id, action
  ) REFERENCES execution_attempts (
    id, tenant_id, student_id, problem_version_id, action
  ) ON DELETE RESTRICT,
  UNIQUE (
    id, attempt_id, tenant_id, student_id, problem_version_id, action
  )
);

CREATE TABLE idempotency_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  student_id uuid NOT NULL,
  action varchar(8) NOT NULL CHECK (action IN ('RUN', 'SUBMIT')),
  problem_version_id uuid NOT NULL
    REFERENCES problem_versions(id) ON DELETE RESTRICT,
  client_key varchar(255) NOT NULL CHECK (octet_length(convert_to(client_key, 'UTF8')) BETWEEN 1 AND 255 AND client_key !~ '^[[:space:]]*$'),
  request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
  attempt_id uuid NOT NULL,
  submission_id uuid NULL,
  created_at timestamptz NOT NULL DEFAULT now(),

  UNIQUE (tenant_id, student_id, action, client_key),
  FOREIGN KEY (
    attempt_id, tenant_id, student_id, problem_version_id, action
  ) REFERENCES execution_attempts (
    id, tenant_id, student_id, problem_version_id, action
  ) ON DELETE RESTRICT,
  FOREIGN KEY (
    submission_id, attempt_id, tenant_id, student_id, problem_version_id, action
  ) REFERENCES submissions (
    id, attempt_id, tenant_id, student_id, problem_version_id, action
  ) ON DELETE RESTRICT,
  CHECK (
    (action = 'RUN' AND submission_id IS NULL)
    OR
    (action = 'SUBMIT' AND submission_id IS NOT NULL)
  )
);

CREATE TABLE outbox_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_type varchar(80) NOT NULL,
  aggregate_type varchar(40) NOT NULL CHECK (aggregate_type = 'execution_attempt'),
  aggregate_id uuid NOT NULL
    REFERENCES execution_attempts(id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),

  UNIQUE (event_type, aggregate_id),
  CHECK (event_type = 'execution.requested')
);
```

### 3.2 Why the FK targets are valid

Every composite FK has an exact unique target with the same ordered columns and compatible types:

- Snapshot scope: `code_snapshots(id, tenant_id, student_id, problem_version_id)`.
- Attempt scope/action: `execution_attempts(id, tenant_id, student_id, problem_version_id, action)`.
- Attempt/execution pair: `execution_attempts(id, execution_id)`.
- Submission identity/action: `submissions(id, attempt_id, tenant_id, student_id, problem_version_id, action)`.

No `MATCH PARTIAL` is used; PostgreSQL does not implement it. The nullable submission FK uses normal `MATCH SIMPLE`; the CHECK constraint ensures it is null for RUN and non-null for SUBMIT.

The submission FK includes `action='SUBMIT'`, so a submission cannot reference a RUN attempt. The attempt-to-snapshot FK includes all ownership and problem-version scope columns, so an attempt cannot point at another student's/tenant's snapshot or a snapshot for another problem version. The job's composite FK proves that its execution ID is the attempt's execution ID; no trigger is needed for that relationship.

The schema intentionally does not create a UNIQUE constraint on `(tenant_id, student_id, problem_version_id, source_sha256)`. Hash equality alone is not proof of source-byte equality. API code must calculate SHA-256 over the exact stored UTF-8 bytes and must not normalize line endings, Unicode normalization forms, or trailing newlines before storing/hashing.

### 3.3 Immutability

Install BEFORE UPDATE OR DELETE triggers on `code_snapshots`, `execution_attempts` and `submissions` that unconditionally raise SQLSTATE `55000`. Do not allow even no-op updates. These tables are append-only evidence.

Treat `idempotency_keys` and `outbox_events` as append-only in this slice as well: install unconditional BEFORE UPDATE OR DELETE rejection triggers on both. The later publisher slice must define a separately reviewed delivery/lease model (prefer a separate delivery-state table or a deliberate migration) rather than silently mutating this immutable event record.

A single trigger function can enforce this invariant for all five append-only tables:

```sql
CREATE OR REPLACE FUNCTION reject_append_only_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $
BEGIN
  RAISE EXCEPTION 'table % is append-only; % is prohibited', TG_TABLE_NAME, TG_OP
    USING ERRCODE = '55000';
END;
$;

CREATE TRIGGER trg_code_snapshots_append_only
BEFORE UPDATE OR DELETE ON code_snapshots
FOR EACH ROW EXECUTE FUNCTION reject_append_only_mutation();

CREATE TRIGGER trg_execution_attempts_append_only
BEFORE UPDATE OR DELETE ON execution_attempts
FOR EACH ROW EXECUTE FUNCTION reject_append_only_mutation();

CREATE TRIGGER trg_submissions_append_only
BEFORE UPDATE OR DELETE ON submissions
FOR EACH ROW EXECUTE FUNCTION reject_append_only_mutation();

CREATE TRIGGER trg_idempotency_keys_append_only
BEFORE UPDATE OR DELETE ON idempotency_keys
FOR EACH ROW EXECUTE FUNCTION reject_append_only_mutation();

CREATE TRIGGER trg_outbox_events_append_only
BEFORE UPDATE OR DELETE ON outbox_events
FOR EACH ROW EXECUTE FUNCTION reject_append_only_mutation();
```

The function always raises and never returns OLD/NEW, so even no-op UPDATE statements are rejected. INSERT remains permitted. Do not attach this trigger to `execution_jobs`, whose lifecycle is deliberately handled in a later migration.

`execution_jobs` is the only table in this six-table model intended to gain lifecycle updates in a later queue-orchestration slice. In this M1 persistence slice, only `QUEUED` is permitted; no publisher/consumer states are added here.

## 4. Request fingerprint and idempotency

### 4.1 Scope

The uniqueness scope is:

`(tenant_id, student_id, action, client_key)`

The same textual key may safely be reused by another student, tenant or action. A key is required for both Run and Submit.

### 4.2 Fingerprint v1

Compute SHA-256 over a deterministic, domain-separated, length-prefixed binary encoding. Do not concatenate delimiter-separated strings.

The v1 field sequence is:

1. Domain separator bytes: `skyhigh.execution-request.v1\0`.
2. Tenant UUID (16 bytes).
3. Student UUID (16 bytes).
4. Action as one fixed enum byte (`RUN=0x01`, `SUBMIT=0x02`).
5. Problem-version UUID (16 bytes).
6. Language as UTF-8 with unsigned 32-bit big-endian byte length.
7. Runtime version as UTF-8 with unsigned 32-bit big-endian byte length.
8. Exact source bytes with unsigned 32-bit big-endian byte length.

Store only `fingerprint_version=1` and the 32-byte `request_fingerprint`; do not add redundant `request_hash` or `request_identity` fields.

On replay, a fingerprint match is a fast check, not mathematical proof of byte equality. Load the referenced attempt and snapshot and compare the full semantic request tuple and exact source bytes. A different request under the same key returns 409. An identical request returns the original identifiers and accepted state; it must not create another attempt.

### 4.3 Race-safe transaction algorithm

Use a deterministic signed 64-bit advisory-lock key derived as follows: SHA-256 over `skyhigh.idempotency-lock.v1\0`, tenant UUID bytes (16), student UUID bytes (16), action enum byte (`RUN=0x01`, `SUBMIT=0x02`), then client key UTF-8 bytes prefixed by an unsigned 32-bit big-endian byte length. Interpret the first eight digest bytes as a signed two's-complement 64-bit big-endian integer and pass that bigint to `pg_advisory_xact_lock`. Acquire the transaction-scoped lock before looking up the key. A 64-bit hash collision can only cause unnecessary serialization; the unique constraint remains the correctness backstop.

Transaction (use PostgreSQL `READ COMMITTED` isolation explicitly):

1. `BEGIN ISOLATION LEVEL READ COMMITTED`.
2. Acquire transaction-scoped advisory lock for the idempotency scope.
3. Resolve and lock the problem authorization context for the requested `problem_version_id`: join `problem_versions` to `problems`, require the version to be published and the problem lifecycle to be `PUBLISHED`, and require either a global problem (`tenant_id IS NULL`) or tenant ownership matching the authenticated principal. Lock the owning `problems` row with `FOR SHARE` for the duration of the transaction so a concurrent ownership/lifecycle update cannot race the authorization check. Reuse the same policy as the existing catalog API.
4. SELECT the idempotency row by the unique scope, joining its attempt and snapshot (and submission when present).
5. If found, compare fingerprint version/digest and exact request fields/source bytes:
   - identical: COMMIT read-only transaction and return the original 202 response identifiers;
   - different: ROLLBACK and return 409 idempotency conflict.
6. INSERT a new code snapshot.
7. INSERT the immutable execution attempt referencing that snapshot.
8. INSERT one execution job with the attempt's exact `execution_id`.
9. For SUBMIT only, INSERT the submission referencing the SUBMIT attempt.
10. INSERT the outbox event with `aggregate_id = attempt.id`. Do not duplicate attempt/execution identifiers in a JSON payload; the publisher later projects them from the immutable attempt and its job.
11. INSERT the completed idempotency row referencing the attempt and, for SUBMIT, the submission.
12. COMMIT; only after commit return HTTP 202.

There is no committed PENDING idempotency state: the key row is written last, in the same transaction, and is complete at insertion. If any step fails, the entire transaction rolls back, including the snapshot and outbox event.

`READ COMMITTED` is required so the SELECT after waiting for an advisory lock obtains a fresh statement snapshot and sees the transaction that released the lock. Do not silently run this algorithm at `REPEATABLE READ` or `SERIALIZABLE` without a separately specified retry strategy. The advisory lock serializes cooperating requests for the same key. The unique constraint still protects against writers that do not use the lock. If the final idempotency insert receives a unique violation on the idempotency-scope constraint, roll back and retry the whole transaction from step 1 with a small bounded retry count (for example, 3 total attempts). On retry, read the winner and compare exact request content. Do not continue inside an aborted transaction, do not use ambiguous `SET column = column` assignments, and do not assume a conflicting row is visible before the competing transaction commits.

## 5. API behavior

- `POST /api/v1/runs`: require authentication and `Idempotency-Key`; action is RUN; return 202 with stable attempt/execution identifiers and `QUEUED` acceptance state.
- `POST /api/v1/submissions`: same requirements; action is SUBMIT; return 202 with attempt/execution and submission identifiers.
- Repeating the same key and same semantic request returns the same identifiers; it does not enqueue a second logical attempt.
- Repeating the same key with any changed semantic field or source bytes returns 409.
- Missing/invalid authentication fails closed. Do not introduce a bypass because identity-provider integration is unresolved (D-019).
- The API validates the authenticated principal's tenant/student IDs, problem-version visibility, allowed language/runtime, and UTF-8 byte count. Require a non-empty, bounded `Idempotency-Key` value (maximum 255 UTF-8 bytes); reject whitespace-only values. Normalize the action and language enum values before fingerprinting. Runtime version must match a server-approved pinned runtime configuration, not an arbitrary client-selected image or digest. Client-supplied tenant/student identifiers are not trusted.
- A 202 response means durable acceptance only. It is not a verdict and does not imply compilation/execution has begun or completed.
- No final result is replayed from this schema because result persistence is outside this slice.

## 6. Outbox contract and later boundary

The transaction writes exactly one logical `execution.requested` event per attempt. `UNIQUE(event_type, aggregate_id)` is meaningful logical deduplication; adding a timestamp to that key would defeat deduplication. The event's aggregate ID is the attempt ID. The outbox row stores only the event type and canonical attempt aggregate ID, with no denormalized JSON identifiers. The later publisher joins the immutable attempt/job rows to construct the identifier-only queue message (schema version, attempt ID and execution ID). The database is authoritative; the queue is a delivery mechanism. A later slice must design:
- atomic outbox claiming/leases and publisher crash recovery, without mutating immutable event identity;
- publish acknowledgement vs lease expiry;
- at-least-once delivery and consumer idempotency;
- retry/backoff and dead-letter policy (D-006);
- queue pull-consumer identity/authentication (D-005);
- runner retrieval and source access without exposing database credentials to sandboxed code.

Those behaviors are intentionally not implemented by this specification.

## 7. Security, privacy and open decisions

- Source code is sensitive student data. Do not include source bytes, source text, hidden tests, credentials or unrestricted compiler output in logs or queue messages.
- PostgreSQL stores small source artifacts for this first slice. R2 threshold remains D-012; do not invent a threshold or add R2 writes here.
- Retention/deletion and legal basis remain D-017. Immutability must be reconciled with the eventual approved retention/deletion policy before production pilot; do not claim immutable means retained forever.
- Multi-tenancy reuses Sky High identity/college model (D-018); no new identity tables.
- Authentication integration remains D-019; API routes stay fail-closed until the approved provider contract exists.
- Per-student/per-assessment abuse controls and quotas remain required (D-025), but quota design is a separate slice.
- Exact Java/Python patch versions and image digests remain pinned configuration decisions (D-009/D-010); do not infer values from language family names.

## 8. Acceptance checklist for design approval

- [ ] All six tables and every FK target exist in the exact ordered shape shown.
- [ ] PostgreSQL accepts the DDL on the repository's supported PostgreSQL version.
- [ ] No unsupported FK match mode or SQL comment syntax appears.
- [ ] RUN and SUBMIT both satisfy the idempotency CHECK/FK rules.
- [ ] A submission can reference only a SUBMIT attempt with identical tenant/student/problem version.
- [ ] A job cannot carry an execution ID different from its attempt.
- [ ] An attempt cannot reference another scope's source snapshot.
- [ ] Attempts, snapshots and submissions reject every UPDATE and DELETE.
- [ ] No mutable lifecycle field is placed on immutable attempts.
- [ ] No hash-only uniqueness assumption is used for source equality.
- [ ] Transaction pseudocode uses valid PostgreSQL ordering and no ambiguous assignments.
- [ ] Concurrent same-key requests produce one logical attempt; same request replays, different request conflicts.
- [ ] A failed transaction leaves no orphan snapshot, attempt, job, submission, idempotency row or outbox event.
- [ ] The outbox stores only canonical event identity; the later publisher derives the identifier-only queue message from the attempt/job rows; no publisher/consumer is implemented in this slice.
- [ ] No migration, application code, tests, deployment or production sandbox approval is implied by this design document.

## 9. Required PostgreSQL validation matrix

Before this design is promoted from Proposed, validate the complete DDL and trigger definitions on the same PostgreSQL major version used by the project. Use a disposable database seeded with the existing problem catalog schema; do not point tests at production or a shared development database.

| Case | Setup / operation | Required result |
|---|---|---|
| Schema creation | Apply the complete proposed schema to a clean database | All six tables, indexes, constraints and triggers are created |
| FK target validity | Inspect `pg_constraint` and attempt representative inserts | Every FK is valid and targets the intended ordered unique key |
| Snapshot scope | Create a snapshot for student A, then attempt an attempt for student B referencing it | FK violation |
| Problem-version scope | Create snapshot for problem version A, then attempt referencing it as version B | FK violation |
| Job execution identity | Create attempt with execution ID X, then job with same attempt and ID Y | FK violation |
| Submission action | Create RUN attempt, then submission referencing it | FK violation |
| Submission ownership | Create SUBMIT attempt for student A, then submission with student B | FK violation |
| Idempotency RUN | Insert completed RUN key with null submission ID | Accepted |
| Idempotency SUBMIT | Insert completed SUBMIT key referencing matching submission | Accepted |
| Idempotency mismatch | SUBMIT key with null submission ID; RUN key with non-null submission ID | CHECK violation |
| Source byte bound | Insert 200,000-byte and 200,001-byte source snapshots | First accepted; second rejected |
| Digest width | Insert 31-byte and 32-byte digest | First rejected; second accepted |
| Append-only evidence | Attempt UPDATE (including no-op UPDATE) and DELETE on each of the five append-only tables | Every mutation rejected with SQLSTATE 55000 |
| Job lifecycle boundary | Attempt to insert a non-QUEUED job state | CHECK violation |
| Outbox deduplication | Insert duplicate `execution.requested` for same attempt | Unique violation |
| Transaction rollback | Force failure after snapshot/attempt/job/outbox inserts but before idempotency insert | No rows from the transaction remain |
| Idempotent replay | Submit same scoped key and identical request twice | Same identifiers; exactly one attempt/job/submission/outbox |
| Key conflict | Reuse same scoped key with changed source or semantic field | 409; no second attempt |
| Concurrent replay | Run two concurrent same-key identical requests | One accepted attempt; other returns same identifiers |
| Concurrent conflict | Run two concurrent same-key requests with different bodies | One wins; other returns 409 |
| Advisory lock collision simulation | Force two different scopes to use same advisory lock value in test harness | Requests serialize but remain distinct due to full unique scope |
| Non-cooperating writer race | Bypass advisory lock in a controlled test and collide on unique idempotency scope | Losing transaction rolls back and bounded retry reads winner |
| Isolation level | Run algorithm under READ COMMITTED and separately demonstrate why REPEATABLE READ is not supported | READ COMMITTED passes; unsupported isolation is rejected by implementation/configuration |

The concurrency tests must use independent database connections and real overlapping transactions; sequential tests do not prove race safety. Assert row counts across all six tables, not only HTTP responses.

## 10. Implementation sequence after explicit approval

1. Independently validate this schema against the actual PostgreSQL version and existing migration conventions in a disposable local database.
2. Resolve any PostgreSQL syntax/constraint errors in this design before writing a migration.
3. Obtain explicit approval for the implementation scope.
4. Only then create a focused feature branch and migration; add repository-level transaction tests and route tests in separate vertical slices.
5. Keep the queue publisher/consumer and runner integration as later master-plan milestones.
),
  fingerprint_version smallint NOT NULL CHECK (fingerprint_version = 1),
  request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
  attempt_id uuid NOT NULL,
  submission_id uuid NULL,
  created_at timestamptz NOT NULL DEFAULT now(),

  UNIQUE (tenant_id, student_id, action, client_key),
  FOREIGN KEY (
    attempt_id, tenant_id, student_id, problem_version_id, action
  ) REFERENCES execution_attempts (
    id, tenant_id, student_id, problem_version_id, action
  ) ON DELETE RESTRICT,
  FOREIGN KEY (
    submission_id, attempt_id, tenant_id, student_id, problem_version_id, action
  ) REFERENCES submissions (
    id, attempt_id, tenant_id, student_id, problem_version_id, action
  ) ON DELETE RESTRICT,
  CHECK (
    (action = 'RUN' AND submission_id IS NULL)
    OR
    (action = 'SUBMIT' AND submission_id IS NOT NULL)
  )
);

CREATE TABLE outbox_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_type varchar(80) NOT NULL,
  aggregate_type varchar(40) NOT NULL CHECK (aggregate_type = 'execution_attempt'),
  aggregate_id uuid NOT NULL
    REFERENCES execution_attempts(id) ON DELETE RESTRICT,
  created_at timestamptz NOT NULL DEFAULT now(),

  UNIQUE (event_type, aggregate_id),
  CHECK (event_type = 'execution.requested')
);
```

### 3.2 Why the FK targets are valid

Every composite FK has an exact unique target with the same ordered columns and compatible types:

- Snapshot scope: `code_snapshots(id, tenant_id, student_id, problem_version_id)`.
- Attempt scope/action: `execution_attempts(id, tenant_id, student_id, problem_version_id, action)`.
- Attempt/execution pair: `execution_attempts(id, execution_id)`.
- Submission identity/action: `submissions(id, attempt_id, tenant_id, student_id, problem_version_id, action)`.

No `MATCH PARTIAL` is used; PostgreSQL does not implement it. The nullable submission FK uses normal `MATCH SIMPLE`; the CHECK constraint ensures it is null for RUN and non-null for SUBMIT.

The submission FK includes `action='SUBMIT'`, so a submission cannot reference a RUN attempt. The attempt-to-snapshot FK includes all ownership and problem-version scope columns, so an attempt cannot point at another student's/tenant's snapshot or a snapshot for another problem version. The job's composite FK proves that its execution ID is the attempt's execution ID; no trigger is needed for that relationship.

The schema intentionally does not create a UNIQUE constraint on `(tenant_id, student_id, problem_version_id, source_sha256)`. Hash equality alone is not proof of source-byte equality. API code must calculate SHA-256 over the exact stored UTF-8 bytes and must not normalize line endings, Unicode normalization forms, or trailing newlines before storing/hashing.

### 3.3 Immutability

Install BEFORE UPDATE OR DELETE triggers on `code_snapshots`, `execution_attempts` and `submissions` that unconditionally raise SQLSTATE `55000`. Do not allow even no-op updates. These tables are append-only evidence.

Treat `idempotency_keys` and `outbox_events` as append-only in this slice as well: install unconditional BEFORE UPDATE OR DELETE rejection triggers on both. The later publisher slice must define a separately reviewed delivery/lease model (prefer a separate delivery-state table or a deliberate migration) rather than silently mutating this immutable event record.

`execution_jobs` is the only table in this six-table model intended to gain lifecycle updates in a later queue-orchestration slice. In this M1 persistence slice, only `QUEUED` is permitted; no publisher/consumer states are added here.

## 4. Request fingerprint and idempotency

### 4.1 Scope

The uniqueness scope is:

`(tenant_id, student_id, action, client_key)`

The same textual key may safely be reused by another student, tenant or action. A key is required for both Run and Submit.

### 4.2 Fingerprint v1

Compute SHA-256 over a deterministic, domain-separated, length-prefixed binary encoding. Do not concatenate delimiter-separated strings.

The v1 field sequence is:

1. Domain separator bytes: `skyhigh.execution-request.v1\0`.
2. Tenant UUID (16 bytes).
3. Student UUID (16 bytes).
4. Action as one fixed enum byte (`RUN=0x01`, `SUBMIT=0x02`).
5. Problem-version UUID (16 bytes).
6. Language as UTF-8 with unsigned 32-bit big-endian byte length.
7. Runtime version as UTF-8 with unsigned 32-bit big-endian byte length.
8. Exact source bytes with unsigned 32-bit big-endian byte length.

Store only `fingerprint_version=1` and the 32-byte `request_fingerprint`; do not add redundant `request_hash` or `request_identity` fields.

On replay, a fingerprint match is a fast check, not mathematical proof of byte equality. Load the referenced attempt and snapshot and compare the full semantic request tuple and exact source bytes. A different request under the same key returns 409. An identical request returns the original identifiers and accepted state; it must not create another attempt.

### 4.3 Race-safe transaction algorithm

Use a deterministic signed 64-bit advisory-lock key derived as follows: SHA-256 over `skyhigh.idempotency-lock.v1\\0`, tenant UUID bytes (16), student UUID bytes (16), action enum byte (`RUN=0x01`, `SUBMIT=0x02`), then client key UTF-8 bytes prefixed by an unsigned 32-bit big-endian byte length. Interpret the first eight digest bytes as a signed two's-complement 64-bit big-endian integer and pass that bigint to `pg_advisory_xact_lock`. Acquire the transaction-scoped lock before looking up the key. A 64-bit hash collision can only cause unnecessary serialization; the unique constraint remains the correctness backstop.

Transaction:

1. `BEGIN`.
2. Acquire transaction-scoped advisory lock for the idempotency scope.
3. SELECT the idempotency row by the unique scope, joining its attempt and snapshot (and submission when present).
4. If found, compare fingerprint version/digest and exact request fields/source bytes:
   - identical: COMMIT read-only transaction and return the original 202 response identifiers;
   - different: ROLLBACK and return 409 idempotency conflict.
5. If absent, validate/lock the published problem-version authorization context as required by the API's transaction policy.
6. INSERT a new code snapshot.
7. INSERT the immutable execution attempt referencing that snapshot.
8. INSERT one execution job with the attempt's exact `execution_id`.
9. For SUBMIT only, INSERT the submission referencing the SUBMIT attempt.
10. INSERT the outbox event with `aggregate_id = attempt.id`. Do not duplicate attempt/execution identifiers in a JSON payload; the publisher later projects them from the immutable attempt and its job.
11. INSERT the completed idempotency row referencing the attempt and, for SUBMIT, the submission.
12. COMMIT; only after commit return HTTP 202.

There is no committed PENDING idempotency state: the key row is written last, in the same transaction, and is complete at insertion. If any step fails, the entire transaction rolls back, including the snapshot and outbox event.

The advisory lock serializes cooperating requests for the same key. The unique constraint still protects against writers that do not use the lock. If the final idempotency insert receives a unique violation on the idempotency-scope constraint, roll back and retry the whole transaction from step 1 with a small bounded retry count (for example, 3 total attempts). On retry, read the winner and compare exact request content. Do not continue inside an aborted transaction, do not use ambiguous `SET column = column` assignments, and do not assume a conflicting row is visible before the competing transaction commits.

## 5. API behavior

- `POST /api/v1/runs`: require authentication and `Idempotency-Key`; action is RUN; return 202 with stable attempt/execution identifiers and `QUEUED` acceptance state.
- `POST /api/v1/submissions`: same requirements; action is SUBMIT; return 202 with attempt/execution and submission identifiers.
- Repeating the same key and same semantic request returns the same identifiers; it does not enqueue a second logical attempt.
- Repeating the same key with any changed semantic field or source bytes returns 409.
- Missing/invalid authentication fails closed. Do not introduce a bypass because identity-provider integration is unresolved (D-019).
- The API validates the authenticated principal's tenant/student IDs, problem-version visibility, allowed language/runtime, and UTF-8 byte count. Require a non-empty, bounded `Idempotency-Key` value (maximum 255 UTF-8 bytes); reject whitespace-only values. Normalize the action and language enum values before fingerprinting. Runtime version must match a server-approved pinned runtime configuration, not an arbitrary client-selected image or digest. Client-supplied tenant/student identifiers are not trusted.
- A 202 response means durable acceptance only. It is not a verdict and does not imply compilation/execution has begun or completed.
- No final result is replayed from this schema because result persistence is outside this slice.

## 6. Outbox contract and later boundary

The transaction writes exactly one logical `execution.requested` event per attempt. `UNIQUE(event_type, aggregate_id)` is meaningful logical deduplication; adding a timestamp to that key would defeat deduplication. The event's aggregate ID is the attempt ID. The event row is immutable and contains no denormalized JSON identifiers; the publisher joins the attempt/job rows when it constructs the queue message.

The outbox row stores the event type and canonical attempt aggregate ID only. The later publisher reads the immutable attempt and its job to construct the identifier-only queue message (schema version, attempt ID and execution ID); this avoids storing a second, potentially inconsistent copy of those identifiers in JSON. The database is authoritative; the queue is a delivery mechanism. A later slice must design:
- atomic outbox claiming/leases and publisher crash recovery, without mutating immutable event identity;
- publish acknowledgement vs lease expiry;
- at-least-once delivery and consumer idempotency;
- retry/backoff and dead-letter policy (D-006);
- queue pull-consumer identity/authentication (D-005);
- runner retrieval and source access without exposing database credentials to sandboxed code.

Those behaviors are intentionally not implemented by this specification.

## 7. Security, privacy and open decisions

- Source code is sensitive student data. Do not include source bytes, source text, hidden tests, credentials or unrestricted compiler output in logs or queue messages.
- PostgreSQL stores small source artifacts for this first slice. R2 threshold remains D-012; do not invent a threshold or add R2 writes here.
- Retention/deletion and legal basis remain D-017. Immutability must be reconciled with the eventual approved retention/deletion policy before production pilot; do not claim immutable means retained forever.
- Multi-tenancy reuses Sky High identity/college model (D-018); no new identity tables.
- Authentication integration remains D-019; API routes stay fail-closed until the approved provider contract exists.
- Per-student/per-assessment abuse controls and quotas remain required (D-025), but quota design is a separate slice.
- Exact Java/Python patch versions and image digests remain pinned configuration decisions (D-009/D-010); do not infer values from language family names.

## 8. Acceptance checklist for design approval

- [ ] All six tables and every FK target exist in the exact ordered shape shown.
- [ ] PostgreSQL accepts the DDL on the repository's supported PostgreSQL version.
- [ ] No unsupported FK match mode or SQL comment syntax appears.
- [ ] RUN and SUBMIT both satisfy the idempotency CHECK/FK rules.
- [ ] A submission can reference only a SUBMIT attempt with identical tenant/student/problem version.
- [ ] A job cannot carry an execution ID different from its attempt.
- [ ] An attempt cannot reference another scope's source snapshot.
- [ ] Attempts, snapshots and submissions reject every UPDATE and DELETE.
- [ ] No mutable lifecycle field is placed on immutable attempts.
- [ ] No hash-only uniqueness assumption is used for source equality.
- [ ] Transaction pseudocode uses valid PostgreSQL ordering and no ambiguous assignments.
- [ ] Concurrent same-key requests produce one logical attempt; same request replays, different request conflicts.
- [ ] A failed transaction leaves no orphan snapshot, attempt, job, submission, idempotency row or outbox event.
- [ ] The outbox stores only canonical event identity; the later publisher derives the identifier-only queue message from the attempt/job rows; no publisher/consumer is implemented in this slice.
- [ ] No migration, application code, tests, deployment or production sandbox approval is implied by this design document.

## 9. Implementation sequence after explicit approval

1. Independently validate this schema against the actual PostgreSQL version and existing migration conventions in a disposable local database.
2. Resolve any PostgreSQL syntax/constraint errors in this design before writing a migration.
3. Obtain explicit approval for the implementation scope.
4. Only then create a focused feature branch and migration; add repository-level transaction tests and route tests in separate vertical slices.
5. Keep the queue publisher/consumer and runner integration as later master-plan milestones.
