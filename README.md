# Enterprise Access Governance System

A Role-Based Access Control (RBAC) system that simulates how enterprises manage
user access across the employee lifecycle — onboarding, role changes, and
offboarding — built with Python and PostgreSQL.

Unlike a basic RBAC CRUD demo, this system models three things real IAM
systems actually do:

1. **Approval workflow** — users request access; only ADMIN/MANAGER roles can approve or deny.
2. **Time-bound access** — grants can auto-expire (e.g. contractor access expires after N days).
3. **Tamper-evident audit log** — every action is recorded in a SHA-256 hash chain, so editing a past log entry is detectable.

## Architecture

```
enterprise-access-governance/
├── db.py                  # DB connection layer (Postgres primary, SQLite fallback)
├── services/
│   ├── user_service.py    # Onboarding / offboarding
│   ├── role_service.py    # Roles, permissions, approver checks
│   ├── request_service.py # Access request → approval → time-bound grant → expiry
│   └── audit_service.py   # Hash-chained audit log
├── cli.py                 # Command-line interface
├── api.py                 # Flask REST API
├── seed.py                # Sample data (roles, permissions, users)
├── tests/test_core.py     # Automated test suite (16 tests)
├── requirements.txt
└── .env.example
```

### Data model
- `users` — accounts, active/deactivated
- `roles`, `permissions`, `role_permissions` — RBAC definitions
- `user_roles` — active grants, each with `granted_by`, `expires_at`, `is_active`
- `access_requests` — pending/approved/denied requests with review metadata
- `audit_log` — every action, hash-chained (`prev_hash` → `curr_hash`)

### Business rules enforced
- Only users holding ADMIN or MANAGER can approve/deny access requests.
- Deactivated users cannot request access or receive grants.
- Offboarding a user immediately revokes all their active role grants.
- A request/grant can't be reviewed twice.
- Expired grants are automatically deactivated by `check_and_expire_grants()` (call this on a schedule, e.g. cron, in production).

## Setup

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Set up PostgreSQL
Create a database:
```bash
createdb access_governance
```
Copy `.env.example` to `.env` and adjust credentials, or export the variables directly:
```bash
cp .env.example .env
export $(cat .env | xargs)
```

### 3. Initialize the schema + seed sample data
```bash
python3 seed.py
```
This creates ADMIN/MANAGER/ENGINEER/CONTRACTOR roles, a handful of permissions,
and four sample users (`alice_admin`, `mike_manager`, `erin_engineer`, `cody_contractor`).

### 4. Run it
**CLI:**
```bash
python3 cli.py
```

**API:**
```bash
python3 api.py
# then, e.g.:
curl http://localhost:5000/users
curl -X POST http://localhost:5000/requests \
  -H "Content-Type: application/json" \
  -d '{"user_id": 3, "role_id": 3, "justification": "Need deploy access", "duration_days": 30}'
```

## Running without PostgreSQL (local testing / no server available)

Set `DB_BACKEND=sqlite` and the exact same code runs against a local SQLite
file — useful for quick testing or CI without standing up a Postgres server:
```bash
export DB_BACKEND=sqlite
export SQLITE_PATH=access_governance.db
python3 seed.py
python3 cli.py
```

## Tests
```bash
python3 -m unittest discover -s tests -v
```
16 tests covering: user lifecycle, role/permission management, the full
approval/denial workflow, expiring access, and audit log tamper detection.

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/users` | List all users |
| POST | `/users` | Create user (onboard) |
| GET | `/users/<id>` | Get user + active roles |
| POST | `/users/<id>/deactivate` | Deactivate user (offboard) |
| GET | `/roles` | List roles |
| POST | `/roles` | Create role |
| GET | `/permissions` | List permissions |
| POST | `/permissions` | Create permission |
| POST | `/roles/<id>/permissions` | Assign permission to role |
| GET | `/requests` | List pending access requests |
| POST | `/requests` | Submit access request |
| POST | `/requests/<id>/approve` | Approve request |
| POST | `/requests/<id>/deny` | Deny request |
| POST | `/expire-check` | Run the expiry job manually |
| GET | `/audit-log` | View audit log |
| GET | `/audit-log/verify` | Verify hash chain integrity |

## Design notes / talking points (useful for interviews)

- **Why a hash chain for the audit log?** A plain log table can be edited by
  anyone with DB write access. Chaining each entry's hash into the next
  makes tampering *detectable* even if not *preventable* — the same
  principle used by git commits and blockchains, applied to a compliance log.
- **Why separate `access_requests` from `user_roles`?** Requests are a
  workflow/history table (pending/approved/denied); grants are the current
  source of truth for "what can this user actually do right now." Keeping
  them separate mirrors how real IAM/ITSM systems (e.g. ServiceNow, Okta)
  model access requests vs. entitlements.
- **Why is expiry a pollable function instead of automatic?** Real systems
  run this as a scheduled job (cron, Airflow, etc.), not inline on every
  read — it's cheaper and matches production patterns.

## Tamper detection benchmark

The audit log is a hash chain: each entry stores the hash of the previous one, so editing any past row breaks the chain.

`benchmark_audit.py` builds a log of 500 entries, then makes 500 separate edits. After each edit it runs the integrity check and records whether the edit was caught and how long the check took.

Result on SQLite, on a laptop:

- Edits caught: 500 of 500
- Average check time: 0.6 ms
- Slowest check: 0.8 ms

Run it yourself:

    DB_BACKEND=sqlite python3 benchmark_audit.py

The default backend is PostgreSQL. To run the benchmark there, set the usual PGHOST, PGUSER, PGPASSWORD and PGDATABASE variables and use DB_BACKEND=postgres.
