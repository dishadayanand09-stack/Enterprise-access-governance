"""
Tamper-evident audit log.

Every entry stores a hash of itself PLUS the previous entry's hash
(a hash chain, same idea used in blockchains / git commits). If anyone
edits or deletes a past log row directly in the database, the chain
breaks and verify_log_integrity() will detect exactly where.
"""

import hashlib
from datetime import datetime, timezone
from db import run

GENESIS_HASH = "0" * 64  # hash of the very first entry's "previous" pointer


def _normalize_ts(ts):
    """
    Always return the same string for the same moment in time.
    PostgreSQL hands back datetime objects (and may change the time zone
    or the format), while the writer uses a string. Normalizing both
    sides to one format is what keeps the hash stable.
    """
    if isinstance(ts, str):
        ts = datetime.fromisoformat(ts)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _compute_hash(prev_hash, ts, actor, action, details):
    payload = (
        f"{prev_hash}|{_normalize_ts(ts)}|{actor}|{action}|{details or ''}"
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _get_last_hash():
    row = run(
        "SELECT curr_hash FROM audit_log ORDER BY id DESC LIMIT 1",
        fetch="one",
    )
    return row[0] if row else GENESIS_HASH


def log_action(actor, action, details=""):
    """Append a new tamper-evident entry to the audit log."""
    ts = _normalize_ts(datetime.now(timezone.utc))
    prev_hash = _get_last_hash()
    curr_hash = _compute_hash(prev_hash, ts, actor, action, details)

    run(
        """INSERT INTO audit_log (ts, actor, action, details, prev_hash, curr_hash)
           VALUES (%s, %s, %s, %s, %s, %s)""",
        (ts, actor, action, details, prev_hash, curr_hash),
    )


def get_log(limit=100):
    rows = run(
        """SELECT id, ts, actor, action, details, prev_hash, curr_hash
           FROM audit_log ORDER BY id ASC LIMIT %s""",
        (limit,),
        fetch="all",
    )
    return rows


def verify_log_integrity():
    """
    Recompute the hash chain from scratch and compare it against what's
    stored. Returns (True, None) if the log is intact, or
    (False, entry_id) pointing at the first entry where tampering
    was detected.
    """
    rows = run(
        """SELECT id, ts, actor, action, details, prev_hash, curr_hash
           FROM audit_log ORDER BY id ASC""",
        fetch="all",
    )

    expected_prev = GENESIS_HASH
    for row in rows:
        entry_id, ts, actor, action, details, stored_prev, stored_curr = row
        if stored_prev != expected_prev:
            return False, entry_id
        recomputed = _compute_hash(stored_prev, ts, actor, action, details)
        if recomputed != stored_curr:
            return False, entry_id
        expected_prev = stored_curr

    return True, None
