#!/usr/bin/env bash
set -euo pipefail

psql -v ON_ERROR_STOP=1 <<'SQL'
DROP TABLE IF EXISTS m1_lock_observations;
DROP TABLE IF EXISTS m1_concurrency_outcomes;
DROP TABLE IF EXISTS m1_concurrency_probe;
CREATE TABLE m1_lock_observations (
  scope text PRIMARY KEY,
  acquired_at timestamptz NOT NULL,
  released_at timestamptz
);
CREATE TABLE m1_concurrency_probe (
  scope text PRIMARY KEY,
  payload text NOT NULL
);
CREATE TABLE m1_concurrency_outcomes (
  scope text PRIMARY KEY,
  outcome text NOT NULL
);
SQL

# Synchronize on PostgreSQL's lock catalog rather than relying on scheduler
# timing. A successful poll proves the first connection owns the requested key.
wait_for_advisory_lock() {
  local key="$1"
  local attempt held
  for attempt in $(seq 1 100); do
    held="$(psql -v ON_ERROR_STOP=1 -Atc "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = 0 AND objid = ${key} AND objsubid = 1 AND granted")"
    if [[ "$held" -ge 1 ]]; then return 0; fi
    sleep 0.05
  done
  echo "Timed out waiting for advisory lock ${key}"
  return 1
}

wait_for_advisory_waiter() {
  local key="$1"
  local attempt waiting
  for attempt in $(seq 1 100); do
    waiting="$(psql -v ON_ERROR_STOP=1 -Atc "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = 0 AND objid = ${key} AND objsubid = 1 AND NOT granted")"
    if [[ "$waiting" -ge 1 ]]; then return 0; fi
    sleep 0.05
  done
  echo "Timed out waiting for a blocked advisory-lock waiter ${key}"
  return 1
}

# Two independent connections serialize on the same advisory key. The second
# statement snapshot (after the lock wait) must observe the committed winner.
(
  psql -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
SELECT pg_advisory_xact_lock(910001);
INSERT INTO m1_concurrency_probe(scope, payload)
VALUES ('same-replay', 'payload-v1');
SELECT pg_sleep(1);
COMMIT;
SQL
) &
same_pid=$!
wait_for_advisory_lock 910001
psql -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
SELECT pg_advisory_xact_lock(910001);
DO $m1$
DECLARE
  existing_payload text;
BEGIN
  SELECT payload INTO existing_payload
  FROM m1_concurrency_probe WHERE scope = 'same-replay';
  IF NOT FOUND THEN
    INSERT INTO m1_concurrency_probe(scope, payload)
    VALUES ('same-replay', 'payload-v1');
  ELSIF existing_payload <> 'payload-v1' THEN
    RAISE EXCEPTION 'same-key replay observed a different payload';
  END IF;
END;
$m1$;
COMMIT;
SQL
wait "$same_pid"

same_count="$(psql -v ON_ERROR_STOP=1 -Atc "SELECT count(*) FROM m1_concurrency_probe WHERE scope = 'same-replay' AND payload = 'payload-v1'")"
[[ "$same_count" == "1" ]] || { echo "Expected one same-key row, found $same_count"; exit 1; }
echo "PASS: independent same-key connections create one row and replay the winner"

# Same key, different payload: the later transaction observes the winner and
# records the conflict outcome rather than creating a second logical row.
(
  psql -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
SELECT pg_advisory_xact_lock(910002);
INSERT INTO m1_concurrency_probe(scope, payload)
VALUES ('same-conflict', 'winner-payload');
SELECT pg_sleep(1);
COMMIT;
SQL
) &
conflict_pid=$!
wait_for_advisory_lock 910002
psql -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET TRANSACTION ISOLATION LEVEL READ COMMITTED;
SELECT pg_advisory_xact_lock(910002);
DO $m1$
DECLARE
  existing_payload text;
BEGIN
  SELECT payload INTO existing_payload
  FROM m1_concurrency_probe WHERE scope = 'same-conflict';
  IF NOT FOUND THEN
    INSERT INTO m1_concurrency_probe(scope, payload)
    VALUES ('same-conflict', 'loser-payload');
    INSERT INTO m1_concurrency_outcomes(scope, outcome)
    VALUES ('same-conflict', 'CREATED');
  ELSIF existing_payload = 'loser-payload' THEN
    INSERT INTO m1_concurrency_outcomes(scope, outcome)
    VALUES ('same-conflict', 'REPLAY');
  ELSE
    INSERT INTO m1_concurrency_outcomes(scope, outcome)
    VALUES ('same-conflict', 'CONFLICT_409');
  END IF;
END;
$m1$;
COMMIT;
SQL
wait "$conflict_pid"

conflict_outcome="$(psql -v ON_ERROR_STOP=1 -Atc "SELECT outcome FROM m1_concurrency_outcomes WHERE scope = 'same-conflict'")"
conflict_count="$(psql -v ON_ERROR_STOP=1 -Atc "SELECT count(*) FROM m1_concurrency_probe WHERE scope = 'same-conflict'")"
[[ "$conflict_outcome" == "CONFLICT_409" && "$conflict_count" == "1" ]] || {
  echo "Expected one winner and CONFLICT_409, got outcome=$conflict_outcome rows=$conflict_count"
  exit 1
}
echo "PASS: independent same-key conflicting payloads preserve one winner and detect conflict"

# Deliberately collide unrelated scopes on one advisory key. They serialize,
# but the lock collision must not merge their database uniqueness scopes.
(
  psql -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SELECT pg_advisory_xact_lock(910003);
INSERT INTO m1_lock_observations(scope, acquired_at)
VALUES ('collision-a', clock_timestamp());
INSERT INTO m1_concurrency_probe(scope, payload) VALUES ('collision-a', 'a');
SELECT pg_sleep(0.7);
UPDATE m1_lock_observations SET released_at = clock_timestamp()
WHERE scope = 'collision-a';
COMMIT;
SQL
) &
collision_a_pid=$!
wait_for_advisory_lock 910003
(
  psql -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SELECT pg_advisory_xact_lock(910003);
INSERT INTO m1_lock_observations(scope, acquired_at)
VALUES ('collision-b', clock_timestamp());
INSERT INTO m1_concurrency_probe(scope, payload) VALUES ('collision-b', 'b');
SELECT pg_sleep(0.7);
UPDATE m1_lock_observations SET released_at = clock_timestamp()
WHERE scope = 'collision-b';
COMMIT;
SQL
) &
collision_b_pid=$!
wait_for_advisory_waiter 910003
wait "$collision_a_pid"
wait "$collision_b_pid"
collision_count="$(psql -v ON_ERROR_STOP=1 -Atc "SELECT count(*) FROM m1_concurrency_probe WHERE scope IN ('collision-a', 'collision-b')")"
collision_serialized="$(psql -v ON_ERROR_STOP=1 -Atc "SELECT (b.acquired_at >= a.released_at)::text FROM m1_lock_observations a CROSS JOIN m1_lock_observations b WHERE a.scope = 'collision-a' AND b.scope = 'collision-b'")"
[[ "$collision_count" == "2" && "$collision_serialized" == "true" ]] || {
  echo "Advisory collision did not serialize or merged/lost unrelated scopes"
  exit 1
}
echo "PASS: forced advisory-key collision waits for release and preserves distinct scopes"

# A non-cooperating writer bypasses the advisory lock. The unique scope
# constraint rejects the loser; a fresh transaction then reads the winner.
(
  PGAPPNAME=m1-noncoop-winner psql -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
INSERT INTO m1_concurrency_probe(scope, payload)
VALUES ('non-cooperating', 'winner');
SELECT pg_sleep(1);
COMMIT;
SQL
) &
noncoop_pid=$!
# Wait until the winner has inserted its uncommitted unique key and entered
# pg_sleep; only then start the non-cooperating duplicate writer.
winner_ready=""
for attempt in $(seq 1 100); do
  winner_ready="$(psql -v ON_ERROR_STOP=1 -Atc "SELECT count(*) FROM pg_stat_activity WHERE application_name = 'm1-noncoop-winner' AND state = 'active' AND query LIKE '%pg_sleep%'")"
  if [[ "$winner_ready" -ge 1 ]]; then break; fi
  sleep 0.05
done
[[ "$winner_ready" -ge 1 ]] || { echo "Timed out waiting for non-cooperating winner insert"; exit 1; }
if psql -v ON_ERROR_STOP=1 -c "INSERT INTO m1_concurrency_probe(scope, payload) VALUES ('non-cooperating', 'loser')" >/tmp/m1-noncoop-loser.log 2>&1; then
  echo "Expected non-cooperating duplicate insert to fail"
  wait "$noncoop_pid"
  exit 1
fi
wait "$noncoop_pid"
retry_payload="$(psql -v ON_ERROR_STOP=1 -Atc "SELECT payload FROM m1_concurrency_probe WHERE scope = 'non-cooperating'")"
[[ "$retry_payload" == "winner" ]] || { echo "Fresh retry did not observe committed winner"; exit 1; }
echo "PASS: non-cooperating unique conflict is rejected and fresh retry reads winner"

# Confirm the isolation level required by the design is available and active.
isolation="$(psql -v ON_ERROR_STOP=1 -Atc "SELECT current_setting('transaction_isolation')")"
[[ "$isolation" == "read committed" ]] || { echo "Unexpected default isolation level: $isolation"; exit 1; }
echo "PASS: concurrency scenarios execute under READ COMMITTED"

psql -v ON_ERROR_STOP=1 -c "DROP TABLE m1_lock_observations, m1_concurrency_outcomes, m1_concurrency_probe;"
echo "M1 independent-connection PostgreSQL concurrency primitive checks passed"
