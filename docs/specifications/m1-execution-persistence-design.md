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

Six tables form the durable acceptance boundary:

1. `code_snapshots`: immutable exact source artifact.
2. `execution_attempts`: immutable Run/Submit evidence and execution identity.
3. `execution_jobs`: one queued work item per attempt.
4. `submissions`: Submit-specific resource linked to a SUBMIT attempt.
5. `idempotency_keys`: completed request replay record.
6. `outbox_events`: immutable execution-requested event.

### 3.1 Catalog assumptions verified against migrations 0001 and 0002

The existing catalog schema is authoritative:

- `problems.id` owns the problem.
- `problems.tenant_id` is nullable; NULL denotes a global problem.
- `problems.lifecycle_status` is DRAFT, PUBLISHED or ARCHIVED.
- `problem_versions.id` is the requested version.
- `problem_versions.problem_id` references `problems.id`.
- `problem_versions.published_at` is non-null for a published version.
- `problems.current_version_id` is constrained to a version belonging to that same problem.

The authorization lookup must join `problem_versions pv` to `problems p ON p.id = pv.problem_id`, require `pv.id = p.current_version_id`, `pv.published_at IS NOT NULL`, `p.lifecycle_status = 'PUBLISHED'`, and `(p.tenant_id IS NULL OR p.tenant_id = $authenticated_tenant_id)`. This matches the existing published catalog repository, including its current-version predicate, and uses the actual catalog column name.

### 3.2 Canonical SQL design

This is the canonical DDL blueprint, not a migration. It was executed successfully on PostgreSQL 17.12 after migrations 0001 and 0002 in disposable GitHub Actions run #5 (PR merge commit `70e2ecb1b041084b91077bc55ec189d6483bcd4b`, containing PR head `231ea772185e78a9886b473d0b1689c4f74f9e5b`). The expanded relational test set added at `375805c733ca45bd674ea3f90f87000ad602ca37` is awaiting its own run.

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
    REFERENCES execution_attempts (id, execution_id) ON DELETE RESTRICT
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
  client_key varchar(255) NOT NULL CHECK (
    octet_length(convert_to(client_key, 'UTF8')) BETWEEN 1 AND 255
    AND client_key !~ '^[[:space:]]*$'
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

CREATE OR REPLACE FUNCTION reject_append_only_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'table % is append-only; % is prohibited', TG_TABLE_NAME, TG_OP
    USING ERRCODE = '55000';
END;
$$;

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

### 3.3 Foreign-key and immutability invariants

Every composite FK targets a unique key with the same ordered columns:

- Snapshot scope: `code_snapshots(id, tenant_id, student_id, problem_version_id)`.
- Attempt scope/action: `execution_attempts(id, tenant_id, student_id, problem_version_id, action)`.
- Attempt/execution pair: `execution_attempts(id, execution_id)`.
- Submission identity/action: `submissions(id, attempt_id, tenant_id, student_id, problem_version_id, action)`.

The nullable submission FK uses PostgreSQL's default MATCH SIMPLE behavior. The CHECK constraint makes the relationship intentional: RUN has no submission; SUBMIT must have one. The action included in the submission FK ensures a RUN attempt cannot be referenced by a submission.

The five append-only tables are `code_snapshots`, `execution_attempts`, `submissions`, `idempotency_keys` and `outbox_events`. Their triggers reject every UPDATE (including no-op updates) and DELETE with SQLSTATE 55000. INSERT remains allowed. The triggers are not attached to `execution_jobs`; that table is the future lifecycle boundary, although this first schema permits only QUEUED.

No source-hash uniqueness constraint is used. SHA-256 is an integrity identifier, not proof of byte equality. The API must hash exact UTF-8 bytes stored in `source_bytes`, without normalizing line endings, Unicode or trailing newlines.

### 3.4 Fingerprint v1 encoding

Compute SHA-256 over a deterministic, domain-separated, length-prefixed binary encoding:

1. Domain separator bytes `skyhigh.execution-request.v1\0`.
2. Tenant UUID in its 16-byte network-order representation.
3. Student UUID in its 16-byte network-order representation.
4. Action enum byte: RUN = 0x01, SUBMIT = 0x02.
5. Problem-version UUID in its 16-byte network-order representation.
6. Language UTF-8 bytes prefixed by an unsigned 32-bit big-endian byte length.
7. Runtime version UTF-8 bytes prefixed by an unsigned 32-bit big-endian byte length.
8. Exact source bytes prefixed by an unsigned 32-bit big-endian byte length.

Persist `fingerprint_version = 1` and the 32-byte `request_fingerprint`. A replay compares the version/digest and then the complete semantic tuple plus exact source bytes. Fingerprint equality alone is never treated as byte equality.

### 3.5 Advisory-lock key encoding

The lock scope is exactly `(tenant_id, student_id, action, client_key)`, matching the database unique constraint. Derive a signed 64-bit key by hashing:

1. Domain separator bytes `skyhigh.idempotency-lock.v1\0`.
2. Tenant UUID bytes (16).
3. Student UUID bytes (16).
4. Action enum byte (RUN = 0x01, SUBMIT = 0x02).
5. Client key UTF-8 bytes prefixed by an unsigned 32-bit big-endian byte length.

Interpret the first eight digest bytes as a signed two's-complement 64-bit big-endian integer and pass that bigint to `pg_advisory_xact_lock(bigint)`. A hash collision may serialize unrelated requests, but cannot merge their database uniqueness scopes.

## 4. Transaction and authorization algorithm

The complete request operation must use PostgreSQL `READ COMMITTED` isolation. Do not silently run this algorithm under REPEATABLE READ or SERIALIZABLE without a separately specified retry design.

1. Begin a transaction at READ COMMITTED.
2. Acquire `pg_advisory_xact_lock($lock_key::bigint)` for the exact idempotency scope.
3. Resolve the requested version by joining `problem_versions pv` to `problems p ON p.id = pv.problem_id`. Require `pv.id = $problem_version_id`, `pv.id = p.current_version_id`, `pv.published_at IS NOT NULL`, `p.lifecycle_status = 'PUBLISHED'`, and `(p.tenant_id IS NULL OR p.tenant_id = $authenticated_tenant_id)`. Lock the owning problem row with `FOR SHARE OF p` and keep the lock until commit. If no authorized published row exists, reject the request without disclosing whether an inaccessible problem exists.
4. Only after authorization succeeds, query `idempotency_keys` by `(tenant_id, student_id, action, client_key)`, joining the immutable attempt and snapshot and optional submission.
5. If found, compare fingerprint version/digest and all semantic fields plus exact source bytes. Return the original 202 identifiers only when identical; otherwise roll back and return 409.
6. If absent, insert the source snapshot.
7. Insert the immutable attempt referencing that snapshot.
8. Insert exactly one execution job using the attempt's exact `execution_id`.
9. For SUBMIT only, insert the submission referencing the SUBMIT attempt.
10. Insert one `execution.requested` outbox event with `aggregate_id = attempt.id`. Store no denormalized JSON identifiers or source code.
11. Insert the completed idempotency row last, referencing the attempt and (for SUBMIT) the submission.
12. Commit. Return HTTP 202 only after commit.

Authorization precedes replay so an old key cannot bypass current problem visibility. `FOR SHARE OF p` keeps the checked ownership, lifecycle and current-version relationship stable until commit. Published problem-version rows are immutable under migration 0001's trigger.

There is no committed PENDING idempotency row. The key is inserted as complete in the same transaction as evidence, job and outbox event. Any failure rolls back every row created in that transaction.

The transaction-scoped advisory lock serializes cooperating requests sharing the scope. READ COMMITTED gives the SELECT after a lock wait a fresh statement snapshot, allowing it to see the committed winner. The unique scope constraint protects against non-cooperating writers. If that constraint raises a unique violation, roll back the whole transaction and retry from step 1, bounded to three total attempts. The retry must re-authorize and compare exact request content. Never continue inside the aborted transaction.

### 4.1 Authorization semantics

The lookup mirrors `apps/api/src/db/problem-repository.ts`: global problems are visible to authenticated tenants; tenant-owned problems are visible only to that tenant. Tenant/student IDs come from authenticated server-side identity context, never caller-controlled body values.

### 4.2 Replay and failure outcomes

- Same scope and identical request: return original attempt/execution identifiers and create no rows.
- Same scope with any changed semantic field or source byte: HTTP 409 and no second write.
- Different tenant, student, action or key: independent scope.
- Any failure before commit: no snapshot, attempt, job, submission, idempotency key or outbox event from that transaction remains.
- Duplicate event type and aggregate: unique-constraint rejection.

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

## 8. Design-review checklist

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

Static inspection is not PostgreSQL validation. Run the complete DDL and transaction tests against the same PostgreSQL major version used by Neon, in a disposable database seeded with migrations 0001 and 0002. Never use production or a shared development database.

| Case | Operation | Required result |
|---|---|---|
| Full DDL | Apply all six tables, indexes and triggers | Entire script commits |
| Catalog authorization | Test global, matching-tenant, wrong-tenant, draft and archived problems | Only published current global or matching-tenant problem accepted |
| FK targets | Inspect `pg_constraint` and perform valid inserts | All FKs target stated ordered unique keys |
| Snapshot scope | Attempt for student B using student A's snapshot | FK violation |
| Version scope | Attempt with a snapshot for another version | FK violation |
| Job identity | Insert job with execution ID different from its attempt | FK violation |
| Submission action | Reference a RUN attempt from submissions | FK violation |
| Submission ownership | Change tenant/student/version from SUBMIT attempt | FK violation |
| RUN idempotency | Completed RUN key with NULL submission | Accepted |
| SUBMIT idempotency | Completed SUBMIT key referencing matching submission | Accepted |
| Idempotency CHECK | SUBMIT with NULL submission and RUN with non-NULL submission | CHECK violation |
| Key byte limit | 1, 255 and 256 UTF-8-byte keys; multibyte and whitespace-only | 1/255 accepted; oversize/blank rejected |
| Source bound | 200,000 and 200,001 source bytes | First accepted; second rejected |
| Digest width | 31-byte and 32-byte digest | First rejected; second accepted |
| Append-only | UPDATE (including no-op) and DELETE each of five append-only tables | SQLSTATE 55000 for every mutation |
| Job state | Insert a non-QUEUED job | CHECK violation |
| Outbox dedupe | Insert same event type and aggregate twice | Unique violation |
| Rollback | Fail after outbox insert but before commit | No rows from transaction remain across all six tables |
| Replay | Submit identical request twice with same scope | Same IDs; one logical row set |
| Conflict | Reuse key with changed source or semantic field | 409; no second row set |
| Concurrent replay | Independent connections submit identical same-key requests concurrently | One logical write; same IDs returned |
| Concurrent conflict | Independent connections submit different same-key requests concurrently | One write; loser returns 409 |
| Advisory collision | Force unrelated scopes to share a lock key | Serialized but remain distinct |
| Non-cooperating writer | Bypass advisory lock and collide on unique scope | Loser rolls back and bounded retry reads/compares winner |
| Isolation | Exercise READ COMMITTED and reject unsupported REPEATABLE READ | READ COMMITTED passes; unsupported isolation refused |

Concurrency cases require independent database connections and overlapping transactions. Sequential tests do not prove race safety. Assert row counts across all six tables, not only HTTP responses.

### 9.1 Disposable database procedure

1. Start a disposable PostgreSQL instance matching the Neon PostgreSQL major version.
2. Apply `apps/api/migrations/0001_problem_catalog.sql` and `0002_seed_two_sum.sql`.
3. Apply the canonical DDL inside a transaction.
4. Execute all cases above, including multi-connection concurrency tests.
5. Destroy the disposable database on success or failure.
6. Record server version, exact command, complete test output and tested commit SHA in the PR.

Do not mark this gate complete based on parsing, mocks, static analysis or container startup alone.

**Validation status:** The canonical DDL, expanded relational invariant suite, FK catalog-shape assertions and independent-connection PostgreSQL primitive harness passed on PostgreSQL 17.12 in disposable GitHub Actions run #50 (run ID `46377081716`, tested PR head `e80793fb217dc0b8f94667eac5ef59799888065e`, workflow merge commit `e41d580dd7ba80581da04f1fc74370aac86e4271`). The run applied catalog migrations 0001 and 0002 and extracted the single canonical DDL block from this specification. Catalog authorization passed for global and matching-tenant published-current versions and denied wrong-tenant, draft, archived and stale versions. All nine declared foreign keys were inspected through `pg_constraint` and confirmed to reference the exact ordered source/target columns in the design. Relational checks passed for append-only mutation guards; attempt/snapshot, submission/attempt and idempotency/attempt tenant/student/version scope; job attempt/execution identity and QUEUED-only state; digest/fingerprint widths; key/source boundaries; selected CHECK/unique constraints; and full six-table rollback. Independent connections verified same-key advisory-lock serialization/replay, different-payload conflict detection, a forced advisory-key collision that demonstrably waits for lock release without merging distinct scopes, non-cooperating unique-conflict rejection followed by a fresh transaction reading the winner, and READ COMMITTED behavior. **These concurrency tests validate PostgreSQL primitives and a simplified test-only transaction pattern; they do not prove application/API transaction code, fingerprint encoding, HTTP outcomes or bounded retry implementation.** Those require application-level tests once implementation is separately authorized.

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
