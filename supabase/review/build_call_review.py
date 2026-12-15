"""File-only Phase 2A review assembly. No database client or database I/O."""
from hashlib import sha256
from pathlib import Path
import re
import sys

root = Path(__file__).resolve().parents[2]
review = root / "supabase/review"
migration = (root / "supabase/sql/blid_call_phase2a_test.sql").read_text()
baseline = (review / "blid_call_baseline.sql").read_text()
tests = (review / "blid_call_phase2a_test.sql").read_text()
disable = (review / "blid_call_disable.sql").read_text()
# Phase 1C device_keys.proof is a UUID. Neither hex operation may bind to it.
proof_fn = migration.split("create function blid_call_test.device_proof(", 1)[1].split("$$;", 1)[0]
assert proof_fn.startswith("d uuid,v uuid,msg text,p_proof text)")
assert "device_proof.p_proof ~ '^[a-f0-9]{64}$'" in proof_fn
assert "decode(device_proof.p_proof,'hex')" in proof_fn
assert not re.search(r"\bproof\b", proof_fn)
assert tests.count("\nbegin;\n") == 1 and tests.endswith("\nrollback;\n")
assert not re.search(r"(?im)^\s*(commit|end transaction|abort|drop|delete|truncate)\b", migration+baseline+tests)
assert not re.search(r"(?im)^\s*(grant|revoke).*?(blid_v2_api_owner|schema public)", migration)
assert migration.count("alter function ") == 1
assert migration.count("granted by postgres;") == 2
assert migration.count("create role blid_call_runtime ") == 1
body = tests.split("\nbegin;\n",1)[1].removesuffix("rollback;\n")
bundle = f"""-- TEST ONLY fsdusofbpwdrdvgexxyw. Separate approval required.
-- Entire file in a single session with stop-on-error. Never submit as a migration.
begin;
{baseline}
savepoint before_phase2a;
{migration}
select pg_temp.assert_preserved(false);
savepoint before_synthetic_rows;
{body}
rollback to savepoint before_synthetic_rows;
select pg_temp.assert_preserved(false);
rollback to savepoint before_phase2a;
select pg_temp.assert_preserved(true);
select 'RESTORED' as state, count(*) as matched_categories from pg_temp.phase2a_before;
rollback;
"""
doc = root / "docs/BLID-2A-SQL-REVIEW.md"
intro = doc.read_text().split("## Complete migration")[0].rstrip()
content = f"""{intro}

## Complete migration including transaction boundary

SHA-256 of the [migration body](../supabase/sql/blid_call_phase2a_test.sql) is `{sha256(migration.encode()).hexdigest()}`. One transaction only. The outer boundary shown here is for review. A transactional migration runner supplies it.

~~~sql
begin;
{migration}commit;
~~~

## Separate emergency disable after activation

Abort on any unexpected result before commit. After commit, stop writers and disable entry points only under separate approval. This retains the private records, runtime role and audit trail. Verify client denial and compare the baseline. Wait for outstanding grants to expire before any reviewed reopening. No schema or role destruction is proposed.

~~~sql
{disable}~~~
"""
for target, expected in [(review / "blid_call_stage2_rollback.sql", bundle), (doc, content)]:
    if "--check" in sys.argv:
        if target.read_text() != expected:
            raise SystemExit(f"Stale file: {target}")
    else:
        target.write_text(expected)
    print(target.name, sha256(expected.encode()).hexdigest())
