"""
Benchmark for the tamper-evident audit log.

Builds a fresh log, then makes 500 separate tampering edits. After each
edit it runs the integrity check, records whether the edit was caught and
how long the check took, then restores the row.

Run it with SQLite (no setup needed):
    DB_BACKEND=sqlite python3 benchmark_audit.py

Run it with PostgreSQL (set the usual PG* environment variables first):
    DB_BACKEND=postgres python3 benchmark_audit.py
"""

import os
import statistics
import tempfile
import time

if os.getenv("DB_BACKEND", "postgres").lower() == "sqlite":
    os.environ.setdefault(
        "SQLITE_PATH", os.path.join(tempfile.mkdtemp(), "benchmark.db")
    )

from db import init_db, run  # noqa: E402
from services.audit_service import log_action, verify_log_integrity  # noqa: E402

LOG_SIZE = 500
EDITS = 500


def main():
    init_db()
    run("DELETE FROM audit_log")

    for i in range(LOG_SIZE):
        log_action(f"user{i}", "BENCH_ACTION", f"entry={i}")

    ok, bad_id = verify_log_integrity()
    assert ok, f"Fresh log should be intact, got tamper alert at id {bad_id}"

    ids = [r[0] for r in run("SELECT id FROM audit_log ORDER BY id", fetch="all")]

    caught = 0
    timings = []

    for n in range(EDITS):
        target = ids[n % len(ids)]
        original = run(
            "SELECT actor FROM audit_log WHERE id = %s", (target,), fetch="one"
        )[0]

        # Tamper: change the actor on one row.
        run("UPDATE audit_log SET actor = %s WHERE id = %s", ("tampered", target))

        start = time.perf_counter()
        ok, bad_id = verify_log_integrity()
        timings.append(time.perf_counter() - start)

        if (not ok) and bad_id == target:
            caught += 1

        # Restore the row so the next edit starts from an intact log.
        run("UPDATE audit_log SET actor = %s WHERE id = %s", (original, target))

    ok, _ = verify_log_integrity()
    assert ok, "Log should be intact again after restoring every row"

    avg_ms = statistics.mean(timings) * 1000
    worst_ms = max(timings) * 1000

    print(f"Backend:            {os.getenv('DB_BACKEND', 'postgres')}")
    print(f"Log size:           {LOG_SIZE} entries")
    print(f"Edits caught:       {caught} of {EDITS}")
    print(f"Average check time: {avg_ms:.1f} ms")
    print(f"Slowest check:      {worst_ms:.1f} ms")
    print(f"Under 0.1 seconds:  {'yes' if worst_ms < 100 else 'no'}")


if __name__ == "__main__":
    main()
