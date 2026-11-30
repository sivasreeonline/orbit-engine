\set ON_ERROR_STOP on

CREATE OR REPLACE FUNCTION pg_temp.assert_sqlstate(statement text, expected_state text, label text)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
  actual_state text;
BEGIN
  BEGIN
    EXECUTE statement;
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS actual_state = RETURNED_SQLSTATE;
    IF actual_state = expected_state THEN
      RAISE NOTICE 'PASS: % (SQLSTATE %)', label, actual_state;
      RETURN;
    END IF;
    RAISE EXCEPTION 'FAIL: % expected SQLSTATE %, received %', label, expected_state, actual_state;
  END;
  RAISE EXCEPTION 'FAIL: % expected SQLSTATE %, but statement succeeded', label, expected_state;
END;
$$;

CREATE OR REPLACE FUNCTION pg_temp.assert_fk_columns(
  source_table text,
  source_columns text[],
  target_table text,
  target_columns text[]
)
RETURNS void
LANGUAGE plpgsql
AS $$
DECLARE
  fk_exists boolean;
BEGIN
  SELECT EXISTS (
    SELECT 1
    FROM pg_constraint c
    WHERE c.contype = 'f'
      AND c.conrelid = format('%I.%I', 'public', source_table)::regclass
      AND c.confrelid = format('%I.%I', 'public', target_table)::regclass
      AND ARRAY(
        SELECT a.attname::text
        FROM unnest(c.conkey) WITH ORDINALITY AS key_column(attnum, ordinal)
        JOIN pg_attribute a
          ON a.attrelid = c.conrelid AND a.attnum = key_column.attnum
        ORDER BY key_column.ordinal
      ) = source_columns
      AND ARRAY(
        SELECT a.attname::text
        FROM unnest(c.confkey) WITH ORDINALITY AS key_column(attnum, ordinal)
        JOIN pg_attribute a
          ON a.attrelid = c.confrelid AND a.attnum = key_column.attnum
        ORDER BY key_column.ordinal
      ) = target_columns
      AND c.convalidated
  ) INTO fk_exists;

  IF NOT fk_exists THEN
    RAISE EXCEPTION 'Missing or incorrectly ordered FK: %.% -> %.%',
      source_table, source_columns, target_table, target_columns;
  END IF;
  RAISE NOTICE 'PASS: FK %.% -> %.% has exact ordered target',
    source_table, source_columns, target_table, target_columns;
END;
$$;

DO $$
DECLARE
  v_tenant uuid := '11111111-1111-4111-8111-111111111111';
  v_student uuid := '22222222-2222-4222-8222-222222222222';
  v_problem uuid := 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
  v_snapshot_run uuid := '33333333-3333-4333-8333-333333333331';
  v_snapshot_submit uuid := '33333333-3333-4333-8333-333333333332';
  v_attempt_run uuid := '44444444-4444-4444-8444-444444444441';
  v_execution_run uuid := '55555555-5555-4555-8555-555555555551';
  v_attempt_submit uuid := '44444444-4444-4444-8444-444444444442';
  v_execution_submit uuid := '55555555-5555-4555-8555-555555555552';
  v_submission uuid := '66666666-6666-4666-8666-666666666661';
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM problem_versions pv
    JOIN problems p ON p.id = pv.problem_id
    WHERE pv.id = v_problem
      AND pv.id = p.current_version_id
      AND pv.published_at IS NOT NULL
      AND p.lifecycle_status = 'PUBLISHED'
      AND p.tenant_id IS NULL
  ) THEN
    RAISE EXCEPTION 'Seeded global published current problem version was not found';
  END IF;

  PERFORM pg_temp.assert_fk_columns(
    'code_snapshots', ARRAY['problem_version_id'], 'problem_versions', ARRAY['id']);
  PERFORM pg_temp.assert_fk_columns(
    'execution_attempts', ARRAY['problem_version_id'], 'problem_versions', ARRAY['id']);
  PERFORM pg_temp.assert_fk_columns(
    'execution_attempts',
    ARRAY['code_snapshot_id', 'tenant_id', 'student_id', 'problem_version_id'],
    'code_snapshots', ARRAY['id', 'tenant_id', 'student_id', 'problem_version_id']);
  PERFORM pg_temp.assert_fk_columns(
    'execution_jobs', ARRAY['attempt_id', 'execution_id'],
    'execution_attempts', ARRAY['id', 'execution_id']);
  PERFORM pg_temp.assert_fk_columns(
    'submissions',
    ARRAY['attempt_id', 'tenant_id', 'student_id', 'problem_version_id', 'action'],
    'execution_attempts', ARRAY['id', 'tenant_id', 'student_id', 'problem_version_id', 'action']);
  PERFORM pg_temp.assert_fk_columns(
    'idempotency_keys', ARRAY['problem_version_id'], 'problem_versions', ARRAY['id']);
  PERFORM pg_temp.assert_fk_columns(
    'idempotency_keys',
    ARRAY['attempt_id', 'tenant_id', 'student_id', 'problem_version_id', 'action'],
    'execution_attempts', ARRAY['id', 'tenant_id', 'student_id', 'problem_version_id', 'action']);
  PERFORM pg_temp.assert_fk_columns(
    'idempotency_keys',
    ARRAY['submission_id', 'attempt_id', 'tenant_id', 'student_id', 'problem_version_id', 'action'],
    'submissions', ARRAY['id', 'attempt_id', 'tenant_id', 'student_id', 'problem_version_id', 'action']);
  PERFORM pg_temp.assert_fk_columns(
    'outbox_events', ARRAY['aggregate_id'], 'execution_attempts', ARRAY['id']);

  INSERT INTO code_snapshots
    (id, tenant_id, student_id, problem_version_id, source_bytes, source_sha256)
  VALUES
    (v_snapshot_run, v_tenant, v_student, v_problem, convert_to('class Main {}', 'UTF8'), decode(repeat('11', 32), 'hex')),
    (v_snapshot_submit, v_tenant, v_student, v_problem, convert_to('class Main { }', 'UTF8'), decode(repeat('22', 32), 'hex'));

  INSERT INTO execution_attempts
    (id, execution_id, tenant_id, student_id, action, problem_version_id,
     code_snapshot_id, language, runtime_version)
  VALUES
    (v_attempt_run, v_execution_run, v_tenant, v_student, 'RUN', v_problem,
     v_snapshot_run, 'JAVA', 'java-25'),
    (v_attempt_submit, v_execution_submit, v_tenant, v_student, 'SUBMIT', v_problem,
     v_snapshot_submit, 'JAVA', 'java-25');

  INSERT INTO execution_jobs (attempt_id, execution_id)
  VALUES (v_attempt_run, v_execution_run), (v_attempt_submit, v_execution_submit);

  INSERT INTO submissions
    (id, attempt_id, tenant_id, student_id, problem_version_id, action)
  VALUES
    (v_submission, v_attempt_submit, v_tenant, v_student, v_problem, 'SUBMIT');

  INSERT INTO idempotency_keys
    (tenant_id, student_id, action, problem_version_id, client_key,
     fingerprint_version, request_fingerprint, attempt_id, submission_id)
  VALUES
    (v_tenant, v_student, 'RUN', v_problem, 'run-key-1', 1, decode(repeat('33', 32), 'hex'), v_attempt_run, NULL),
    (v_tenant, v_student, 'SUBMIT', v_problem, 'submit-key-1', 1, decode(repeat('44', 32), 'hex'), v_attempt_submit, v_submission);

  INSERT INTO outbox_events (event_type, aggregate_type, aggregate_id)
  VALUES
    ('execution.requested', 'execution_attempt', v_attempt_run),
    ('execution.requested', 'execution_attempt', v_attempt_submit);

  PERFORM pg_temp.assert_sqlstate(
    format('UPDATE code_snapshots SET source_bytes = source_bytes WHERE id = %L', v_snapshot_run),
    '55000', 'snapshot no-op UPDATE rejected');
  PERFORM pg_temp.assert_sqlstate(
    format('DELETE FROM execution_attempts WHERE id = %L', v_attempt_run),
    '55000', 'attempt DELETE rejected');
  PERFORM pg_temp.assert_sqlstate(
    format('UPDATE submissions SET action = action WHERE id = %L', v_submission),
    '55000', 'submission no-op UPDATE rejected');
  PERFORM pg_temp.assert_sqlstate(
    format('DELETE FROM idempotency_keys WHERE client_key = %L', 'run-key-1'),
    '55000', 'idempotency DELETE rejected');
  PERFORM pg_temp.assert_sqlstate(
    format('UPDATE outbox_events SET event_type = event_type WHERE aggregate_id = %L', v_attempt_run),
    '55000', 'outbox no-op UPDATE rejected');

  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO execution_jobs (attempt_id, execution_id) VALUES (%L, %L)',
      '77777777-7777-4777-8777-777777777771',
      '88888888-8888-4888-8888-888888888881'
    ),
    '23503', 'job rejects an unregistered attempt/execution pair');
  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO submissions (attempt_id, tenant_id, student_id, problem_version_id, action) VALUES (%L, %L, %L, %L, %L)',
      v_attempt_run, v_tenant, v_student, v_problem, 'SUBMIT'
    ),
    '23503', 'RUN attempt cannot be used as a submission');
  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO idempotency_keys (tenant_id, student_id, action, problem_version_id, client_key, fingerprint_version, request_fingerprint, attempt_id, submission_id) VALUES (%L, %L, %L, %L, %L, 1, %L, %L, NULL)',
      v_tenant, v_student, 'SUBMIT', v_problem, 'invalid-submit', decode(repeat('55', 32), 'hex'), v_attempt_submit
    ),
    '23514', 'SUBMIT idempotency requires a submission');
  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO code_snapshots (tenant_id, student_id, problem_version_id, source_bytes, source_sha256) VALUES (%L, %L, %L, %L, %L)',
      v_tenant, v_student, v_problem, decode(repeat('aa', 200001), 'hex'), decode(repeat('66', 32), 'hex')
    ),
    '23514', 'source byte limit enforced');
  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO idempotency_keys (tenant_id, student_id, action, problem_version_id, client_key, fingerprint_version, request_fingerprint, attempt_id) VALUES (%L, %L, %L, %L, %L, 1, %L, %L)',
      v_tenant, v_student, 'RUN', v_problem, repeat('k', 256), decode(repeat('77', 32), 'hex'), v_attempt_run
    ),
    '22001', 'idempotency key byte limit enforced');
  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO outbox_events (event_type, aggregate_type, aggregate_id) VALUES (%L, %L, %L)',
      'execution.requested', 'execution_attempt', v_attempt_run
    ),
    '23505', 'outbox logical event deduplication enforced');

  RAISE NOTICE 'PASS: RUN and SUBMIT canonical row sets inserted';
END;
$$;


DO $m1$
DECLARE
  v_tenant uuid := '11111111-1111-4111-8111-111111111111';
  v_student uuid := '22222222-2222-4222-8222-222222222222';
  v_problem uuid := 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
  v_new_snapshot uuid := gen_random_uuid();
  v_new_attempt uuid := gen_random_uuid();
  v_other_problem uuid := 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2';
  v_other_version uuid := 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2';
  v_attempt_job uuid := gen_random_uuid();
  v_execution_job uuid := gen_random_uuid();
  v_attempt_submit_student uuid := gen_random_uuid();
  v_execution_submit_student uuid := gen_random_uuid();
  v_attempt_submit_version uuid := gen_random_uuid();
  v_execution_submit_version uuid := gen_random_uuid();
  v_attempt_idem uuid := gen_random_uuid();
  v_execution_idem uuid := gen_random_uuid();
  v_tenant_problem uuid := 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3';
  v_tenant_version uuid := 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb3';
  v_archived_problem uuid := 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa4';
  v_archived_version uuid := 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb4';
  v_stale_problem uuid := 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa5';
  v_stale_version uuid := 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb5';
  v_current_version uuid := 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb6';
  v_authorized boolean;
BEGIN
  INSERT INTO problems (id, tenant_id, slug, lifecycle_status)
  VALUES (v_other_problem, v_tenant, 'm1-validation-draft', 'DRAFT');

  INSERT INTO problem_versions
    (id, problem_id, version_number, title, difficulty, category, summary,
     statement, output_format, published_at)
  VALUES
    (v_other_version, v_other_problem, 1, 'M1 validation fixture', 'Easy',
     'Validation', 'Disposable validation fixture', 'Not for publication',
     'No output', NULL);

  INSERT INTO problems (id, tenant_id, slug, lifecycle_status)
  VALUES
    (v_tenant_problem, v_tenant, 'm1-validation-tenant-published', 'DRAFT'),
    (v_archived_problem, v_tenant, 'm1-validation-archived', 'DRAFT'),
    (v_stale_problem, v_tenant, 'm1-validation-stale', 'DRAFT');

  INSERT INTO problem_versions
    (id, problem_id, version_number, title, difficulty, category, summary,
     statement, output_format, published_at)
  VALUES
    (v_tenant_version, v_tenant_problem, 1, 'Tenant published fixture', 'Easy',
     'Validation', 'Tenant current version', 'Disposable fixture', 'No output', now()),
    (v_archived_version, v_archived_problem, 1, 'Archived fixture', 'Easy',
     'Validation', 'Archived version', 'Disposable fixture', 'No output', now()),
    (v_stale_version, v_stale_problem, 1, 'Stale fixture v1', 'Easy',
     'Validation', 'Old published version', 'Disposable fixture', 'No output', now()),
    (v_current_version, v_stale_problem, 2, 'Current fixture v2', 'Easy',
     'Validation', 'Current published version', 'Disposable fixture', 'No output', now());

  UPDATE problems SET current_version_id = v_tenant_version,
    lifecycle_status = 'PUBLISHED' WHERE id = v_tenant_problem;
  UPDATE problems SET current_version_id = v_archived_version,
    lifecycle_status = 'ARCHIVED' WHERE id = v_archived_problem;
  UPDATE problems SET current_version_id = v_current_version,
    lifecycle_status = 'PUBLISHED' WHERE id = v_stale_problem;

  SELECT EXISTS (
    SELECT 1 FROM problem_versions pv JOIN problems p ON p.id = pv.problem_id
    WHERE pv.id = v_problem AND pv.id = p.current_version_id
      AND pv.published_at IS NOT NULL AND p.lifecycle_status = 'PUBLISHED'
      AND (p.tenant_id IS NULL OR p.tenant_id = v_tenant)
  ) INTO v_authorized;
  IF NOT v_authorized THEN RAISE EXCEPTION 'Global published current problem should be visible'; END IF;
  RAISE NOTICE 'PASS: global published current problem is authorized';

  SELECT EXISTS (
    SELECT 1 FROM problem_versions pv JOIN problems p ON p.id = pv.problem_id
    WHERE pv.id = v_tenant_version AND pv.id = p.current_version_id
      AND pv.published_at IS NOT NULL AND p.lifecycle_status = 'PUBLISHED'
      AND (p.tenant_id IS NULL OR p.tenant_id = v_tenant)
  ) INTO v_authorized;
  IF NOT v_authorized THEN RAISE EXCEPTION 'Matching-tenant published current problem should be visible'; END IF;
  RAISE NOTICE 'PASS: matching-tenant published current problem is authorized';

  SELECT EXISTS (
    SELECT 1 FROM problem_versions pv JOIN problems p ON p.id = pv.problem_id
    WHERE pv.id = v_tenant_version AND pv.id = p.current_version_id
      AND pv.published_at IS NOT NULL AND p.lifecycle_status = 'PUBLISHED'
      AND (p.tenant_id IS NULL OR p.tenant_id = '99999999-9999-4999-8999-999999999999')
  ) INTO v_authorized;
  IF v_authorized THEN RAISE EXCEPTION 'Wrong tenant must not see tenant-owned problem'; END IF;
  RAISE NOTICE 'PASS: wrong tenant is denied tenant-owned problem';

  SELECT EXISTS (
    SELECT 1 FROM problem_versions pv JOIN problems p ON p.id = pv.problem_id
    WHERE pv.id = v_other_version AND pv.id = p.current_version_id
      AND pv.published_at IS NOT NULL AND p.lifecycle_status = 'PUBLISHED'
      AND (p.tenant_id IS NULL OR p.tenant_id = v_tenant)
  ) INTO v_authorized;
  IF v_authorized THEN RAISE EXCEPTION 'Draft problem must not be authorized'; END IF;
  RAISE NOTICE 'PASS: draft problem is denied';

  SELECT EXISTS (
    SELECT 1 FROM problem_versions pv JOIN problems p ON p.id = pv.problem_id
    WHERE pv.id = v_archived_version AND pv.id = p.current_version_id
      AND pv.published_at IS NOT NULL AND p.lifecycle_status = 'PUBLISHED'
      AND (p.tenant_id IS NULL OR p.tenant_id = v_tenant)
  ) INTO v_authorized;
  IF v_authorized THEN RAISE EXCEPTION 'Archived problem must not be authorized'; END IF;
  RAISE NOTICE 'PASS: archived problem is denied';

  SELECT EXISTS (
    SELECT 1 FROM problem_versions pv JOIN problems p ON p.id = pv.problem_id
    WHERE pv.id = v_stale_version AND pv.id = p.current_version_id
      AND pv.published_at IS NOT NULL AND p.lifecycle_status = 'PUBLISHED'
      AND (p.tenant_id IS NULL OR p.tenant_id = v_tenant)
  ) INTO v_authorized;
  IF v_authorized THEN RAISE EXCEPTION 'Stale published version must not be authorized'; END IF;
  RAISE NOTICE 'PASS: stale published problem version is denied';

  INSERT INTO execution_attempts
    (id, execution_id, tenant_id, student_id, action, problem_version_id,
     code_snapshot_id, language, runtime_version)
  VALUES
    (v_attempt_job, v_execution_job, v_tenant, v_student, 'RUN', v_problem,
     '33333333-3333-4333-8333-333333333331', 'JAVA', 'java-25'),
    (v_attempt_submit_student, v_execution_submit_student, v_tenant, v_student,
     'SUBMIT', v_problem, '33333333-3333-4333-8333-333333333332', 'JAVA', 'java-25'),
    (v_attempt_submit_version, v_execution_submit_version, v_tenant, v_student,
     'SUBMIT', v_problem, '33333333-3333-4333-8333-333333333332', 'JAVA', 'java-25'),
    (v_attempt_idem, v_execution_idem, v_tenant, v_student, 'RUN', v_problem,
     '33333333-3333-4333-8333-333333333331', 'JAVA', 'java-25');

  INSERT INTO execution_attempts
    (id, execution_id, tenant_id, student_id, action, problem_version_id,
     code_snapshot_id, language, runtime_version)
  VALUES
    ('44444444-4444-4444-8444-444444444443',
     '55555555-5555-4555-8555-555555555553',
     v_tenant, v_student, 'SUBMIT', v_problem,
     '33333333-3333-4333-8333-333333333332', 'JAVA', 'java-25');

  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO execution_attempts (tenant_id, student_id, action, problem_version_id, code_snapshot_id, language, runtime_version) VALUES (%L, %L, %L, %L, %L, %L, %L)',
      '99999999-9999-4999-8999-999999999999', v_student, 'RUN', v_problem,
      '33333333-3333-4333-8333-333333333331', 'JAVA', 'java-25'
    ),
    '23503', 'attempt tenant must match its snapshot');
  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO execution_attempts (tenant_id, student_id, action, problem_version_id, code_snapshot_id, language, runtime_version) VALUES (%L, %L, %L, %L, %L, %L, %L)',
      v_tenant, '99999999-9999-4999-8999-999999999999', 'RUN', v_problem,
      '33333333-3333-4333-8333-333333333331', 'JAVA', 'java-25'
    ),
    '23503', 'attempt student must match its snapshot');
  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO submissions (attempt_id, tenant_id, student_id, problem_version_id, action) VALUES (%L, %L, %L, %L, %L)',
      '44444444-4444-4444-8444-444444444443',
      '99999999-9999-4999-8999-999999999999', v_student, v_problem, 'SUBMIT'
    ),
    '23503', 'submission tenant must match its attempt');

  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO execution_attempts (tenant_id, student_id, action, problem_version_id, code_snapshot_id, language, runtime_version) VALUES (%L, %L, %L, %L, %L, %L, %L)',
      v_tenant, v_student, 'RUN', v_other_version,
      '33333333-3333-4333-8333-333333333331', 'JAVA', 'java-25'
    ),
    '23503', 'attempt problem version must match its snapshot');

  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO execution_jobs (attempt_id, execution_id) VALUES (%L, %L)',
      v_attempt_job, gen_random_uuid()
    ),
    '23503', 'job execution ID must match its attempt');

  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO execution_jobs (attempt_id, execution_id, state) VALUES (%L, %L, %L)',
      v_attempt_job, v_execution_job, 'RUNNING'
    ),
    '23514', 'M1 job state is restricted to QUEUED');

  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO submissions (attempt_id, tenant_id, student_id, problem_version_id, action) VALUES (%L, %L, %L, %L, %L)',
      v_attempt_submit_student, v_tenant,
      '99999999-9999-4999-8999-999999999999', v_problem, 'SUBMIT'
    ),
    '23503', 'submission student must match its attempt');

  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO submissions (attempt_id, tenant_id, student_id, problem_version_id, action) VALUES (%L, %L, %L, %L, %L)',
      v_attempt_submit_version, v_tenant, v_student, v_other_version, 'SUBMIT'
    ),
    '23503', 'submission problem version must match its attempt');

  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO idempotency_keys (tenant_id, student_id, action, problem_version_id, client_key, fingerprint_version, request_fingerprint, attempt_id) VALUES (%L, %L, %L, %L, %L, 1, %L, %L)',
      '99999999-9999-4999-8999-999999999999', v_student, 'RUN', v_problem,
      'wrong-idem-tenant', decode(repeat('ab', 32), 'hex'), v_attempt_idem
    ),
    '23503', 'idempotency tenant must match its attempt');

  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO idempotency_keys (tenant_id, student_id, action, problem_version_id, client_key, fingerprint_version, request_fingerprint, attempt_id) VALUES (%L, %L, %L, %L, %L, 1, %L, %L)',
      v_tenant, v_student, 'RUN', v_other_version,
      'wrong-idem-version', decode(repeat('ac', 32), 'hex'), v_attempt_idem
    ),
    '23503', 'idempotency problem version must match its attempt');
  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO code_snapshots (tenant_id, student_id, problem_version_id, source_bytes, source_sha256) VALUES (%L, %L, %L, %L, %L)',
      v_tenant, v_student, v_problem, convert_to('digest-width-check', 'UTF8'), decode(repeat('aa', 31), 'hex')
    ),
    '23514', 'snapshot digest must be exactly 32 bytes');
  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO idempotency_keys (tenant_id, student_id, action, problem_version_id, client_key, fingerprint_version, request_fingerprint, attempt_id) VALUES (%L, %L, %L, %L, %L, 1, %L, %L)',
      v_tenant, v_student, 'RUN', v_problem, '   ', decode(repeat('99', 32), 'hex'),
      '44444444-4444-4444-8444-444444444441'
    ),
    '23514', 'whitespace-only idempotency key rejected');
  PERFORM pg_temp.assert_sqlstate(
    format(
      'INSERT INTO idempotency_keys (tenant_id, student_id, action, problem_version_id, client_key, fingerprint_version, request_fingerprint, attempt_id) VALUES (%L, %L, %L, %L, %L, 1, %L, %L)',
      v_tenant, v_student, 'RUN', v_problem, 'bad-fingerprint', decode(repeat('aa', 31), 'hex'),
      '44444444-4444-4444-8444-444444444441'
    ),
    '23514', 'idempotency fingerprint must be exactly 32 bytes');

  INSERT INTO code_snapshots
    (id, tenant_id, student_id, problem_version_id, source_bytes, source_sha256)
  VALUES
    (v_new_snapshot, v_tenant, v_student, v_problem,
     decode(repeat('ab', 200000), 'hex'), decode(repeat('bb', 32), 'hex'));
  RAISE NOTICE 'PASS: exactly 200,000 source bytes accepted';

  INSERT INTO idempotency_keys
    (tenant_id, student_id, action, problem_version_id, client_key,
     fingerprint_version, request_fingerprint, attempt_id)
  VALUES
    (v_tenant, v_student, 'RUN', v_problem, 'k', 1,
     decode(repeat('cc', 32), 'hex'), '44444444-4444-4444-8444-444444444441'),
    (v_tenant, v_student, 'RUN', v_problem, repeat('z', 255), 1,
     decode(repeat('dd', 32), 'hex'), '44444444-4444-4444-8444-444444444441');
  RAISE NOTICE 'PASS: 1-byte and 255-byte idempotency keys accepted';

  PERFORM pg_temp.assert_sqlstate(
    format('UPDATE code_snapshots SET source_bytes = source_bytes WHERE id = %L', '33333333-3333-4333-8333-333333333331'),
    '55000', 'snapshot no-op UPDATE remains rejected');
  PERFORM pg_temp.assert_sqlstate(
    format('DELETE FROM code_snapshots WHERE id = %L', '33333333-3333-4333-8333-333333333331'),
    '55000', 'snapshot DELETE rejected');
  PERFORM pg_temp.assert_sqlstate(
    format('UPDATE execution_attempts SET action = action WHERE id = %L', '44444444-4444-4444-8444-444444444441'),
    '55000', 'attempt no-op UPDATE rejected');
  PERFORM pg_temp.assert_sqlstate(
    format('DELETE FROM execution_attempts WHERE id = %L', '44444444-4444-4444-8444-444444444441'),
    '55000', 'attempt DELETE remains rejected');
  PERFORM pg_temp.assert_sqlstate(
    format('UPDATE submissions SET action = action WHERE id = %L', '66666666-6666-4666-8666-666666666661'),
    '55000', 'submission no-op UPDATE remains rejected');
  PERFORM pg_temp.assert_sqlstate(
    format('DELETE FROM submissions WHERE id = %L', '66666666-6666-4666-8666-666666666661'),
    '55000', 'submission DELETE rejected');
  PERFORM pg_temp.assert_sqlstate(
    format('UPDATE idempotency_keys SET client_key = client_key WHERE client_key = %L', 'run-key-1'),
    '55000', 'idempotency no-op UPDATE rejected');
  PERFORM pg_temp.assert_sqlstate(
    format('DELETE FROM idempotency_keys WHERE client_key = %L', 'run-key-1'),
    '55000', 'idempotency DELETE remains rejected');
  PERFORM pg_temp.assert_sqlstate(
    format('UPDATE outbox_events SET event_type = event_type WHERE aggregate_id = %L', '44444444-4444-4444-8444-444444444441'),
    '55000', 'outbox no-op UPDATE remains rejected');
  PERFORM pg_temp.assert_sqlstate(
    format('DELETE FROM outbox_events WHERE aggregate_id = %L', '44444444-4444-4444-8444-444444444441'),
    '55000', 'outbox DELETE rejected');
END;
$m1$;

DO $m1$
DECLARE
  v_tenant uuid := '11111111-1111-4111-8111-111111111111';
  v_student uuid := '22222222-2222-4222-8222-222222222222';
  v_problem uuid := 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1';
  v_snapshot uuid := gen_random_uuid();
  v_attempt uuid := gen_random_uuid();
  v_execution uuid := gen_random_uuid();
  v_submission uuid := gen_random_uuid();
  v_key text := 'rollback-' || gen_random_uuid()::text;
  before_snapshots bigint;
  before_attempts bigint;
  before_jobs bigint;
  before_submissions bigint;
  before_keys bigint;
  before_outbox bigint;
BEGIN
  SELECT count(*) INTO before_snapshots FROM code_snapshots;
  SELECT count(*) INTO before_attempts FROM execution_attempts;
  SELECT count(*) INTO before_jobs FROM execution_jobs;
  SELECT count(*) INTO before_submissions FROM submissions;
  SELECT count(*) INTO before_keys FROM idempotency_keys;
  SELECT count(*) INTO before_outbox FROM outbox_events;

  BEGIN
    INSERT INTO code_snapshots
      (id, tenant_id, student_id, problem_version_id, source_bytes, source_sha256)
    VALUES
      (v_snapshot, v_tenant, v_student, v_problem,
       convert_to('six-table-rollback-check', 'UTF8'),
       decode(repeat('88', 32), 'hex'));

    INSERT INTO execution_attempts
      (id, execution_id, tenant_id, student_id, action, problem_version_id,
       code_snapshot_id, language, runtime_version)
    VALUES
      (v_attempt, v_execution, v_tenant, v_student, 'SUBMIT', v_problem,
       v_snapshot, 'JAVA', 'java-25');

    INSERT INTO execution_jobs (attempt_id, execution_id)
    VALUES (v_attempt, v_execution);

    INSERT INTO submissions
      (id, attempt_id, tenant_id, student_id, problem_version_id, action)
    VALUES
      (v_submission, v_attempt, v_tenant, v_student, v_problem, 'SUBMIT');

    INSERT INTO outbox_events (event_type, aggregate_type, aggregate_id)
    VALUES ('execution.requested', 'execution_attempt', v_attempt);

    INSERT INTO idempotency_keys
      (tenant_id, student_id, action, problem_version_id, client_key,
       fingerprint_version, request_fingerprint, attempt_id, submission_id)
    VALUES
      (v_tenant, v_student, 'SUBMIT', v_problem, v_key, 1,
       decode(repeat('99', 32), 'hex'), v_attempt, v_submission);

    RAISE EXCEPTION 'intentional six-table validation rollback';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM <> 'intentional six-table validation rollback' THEN
      RAISE;
    END IF;
  END;

  IF EXISTS (SELECT 1 FROM code_snapshots WHERE id = v_snapshot)
     OR EXISTS (SELECT 1 FROM execution_attempts WHERE id = v_attempt)
     OR EXISTS (SELECT 1 FROM execution_jobs WHERE attempt_id = v_attempt)
     OR EXISTS (SELECT 1 FROM submissions WHERE id = v_submission)
     OR EXISTS (SELECT 1 FROM idempotency_keys WHERE client_key = v_key)
     OR EXISTS (SELECT 1 FROM outbox_events WHERE aggregate_id = v_attempt) THEN
    RAISE EXCEPTION 'Six-table rollback test failed: one or more inserted rows remained';
  END IF;

  IF (SELECT count(*) FROM code_snapshots) <> before_snapshots
     OR (SELECT count(*) FROM execution_attempts) <> before_attempts
     OR (SELECT count(*) FROM execution_jobs) <> before_jobs
     OR (SELECT count(*) FROM submissions) <> before_submissions
     OR (SELECT count(*) FROM idempotency_keys) <> before_keys
     OR (SELECT count(*) FROM outbox_events) <> before_outbox THEN
    RAISE EXCEPTION 'Six-table rollback test failed: table row counts changed';
  END IF;

  RAISE NOTICE 'PASS: failure after outbox and completed idempotency inserts rolls back all six M1 tables';
END;
$m1$;

SELECT 'M1 PostgreSQL DDL and relational invariant checks passed' AS result;
