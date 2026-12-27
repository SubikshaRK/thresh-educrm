
# THRESH — Every connection has a boundary.

**Security-first admissions CRM | Built for Indian higher education**

Admissions counsellors should not need unrestricted access
to student contact data to do their jobs.

THRESH replaces fragmented admissions workflows with one
controlled institutional workspace.

## The problem we solve

- Student contact information moves outside institutional systems.
- Communication histories are fragmented.
- Lead allocation creates uneven counsellor workloads.
- Institutions lack unified operational visibility.

## Our solution

| Module | Purpose |
|---|---|
| BOUNDARY | Controlled access and contact protection |
| FLOW | Admissions pipeline and lead allocation |
| THREAD | Unified student interaction history |
| RELAY | Simulated institutional communication gateway |
| LENS | Rules-based lead intelligence |
| TRACE | Accountability and audit architecture |

## What we demonstrated

- Authenticated counsellor workspace.
- Student-specific masked contact display.
- Synthetic lead creation and duplicate rejection.
- Workload-based allocation result.
- Persistent admissions-stage changes.
- Unified student timeline.
- Simulated outbound WhatsApp interaction.

## Seven-channel architecture

Calls, WhatsApp, SMS, email, web chat, video and walk-ins
are represented through a shared interaction model.
Live provider integrations are not part of this prototype.

## Security-first architecture

THRESH is designed around office-network restrictions,
registered device credentials, role-based record access,
encrypted contacts, masked responses, export denial and
auditable operations.

Production deployment requires managed-device attestation,
enterprise identity, externally anchored audit integrity
and independent security validation.

## Affordable deployment

Illustrative shared infrastructure estimate:

**INR 150 per counsellor per month for 20 counsellors.**

Excludes real communication charges, taxes and enterprise
identity licensing. See COST.md for assumptions.

## Core principle

**One pipeline. One timeline. One institutional boundary.**

---

# THRESH.
Every connection has a boundary.

Milestone 01: runnable security-first admissions CRM prototype.

## Run locally (Python 3.10+)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r backend/requirements.txt
python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000

Demo accounts are selectable at login. Password: `thresh-demo`; device key: `demo-office-device`. All records are synthetic. Security account has audit access, not student access.

## Docker alternative

```bash
docker compose up --build
```

Open http://127.0.0.1:8000. The Docker network allowlist is for local demo only; use a trusted proxy and managed network for deployment.

## Implemented
- Role and record-level access; registered demo device secret; office CIDR checks.
- Server-side masked contact responses, encrypted SQLite contact storage, HMAC lookup keys.
- Seven-channel common interaction model with synthetic events.
- Simulated Relay actions (no real messages or calls).
- Export denial and SHA-256 audit chaining with integrity verification.
- Read-only pipeline and unified inbox.

## Not yet implemented
- Real channel providers, actual voice calls, video meetings, webhooks or queues.
- Production device attestation/mTLS, CSRF tokens, MFA, session revocation admin, rate limits, provider consent workflows.
- PostgreSQL, production deployment, retention/deletion, legal compliance certification.
- Lead creation/allocation, pipeline mutations, AI Lens, dashboards beyond simple visible counts.

## Tests
```bash
python -m pip install pytest httpx
python -m pytest backend/tests -q
```

## Reset demo
Stop the server and remove `data/` to regenerate the database and demo vault key. Do not do this with real data. Demo encryption key is local to this prototype, not a production KMS.

## Security caveat
The demo uses a shared device secret and direct client IP. Do not expose it to the internet. Production requires device-bound credentials, a trusted reverse proxy, proper key management and a full threat review. The audit chain detects changes but is not externally anchored and cannot alone prove against full privileged rewriting or tail truncation.

## THRESH v1.0 upgrade
- Premium interface refresh with Flow, Lens and Pulse.
- Synthetic lead capture with duplicate checks and least-active-workload allocation (all active counsellors are currently eligible for all supported programmes; no availability or skill matching).
- Editable stages with timeline and audit events.
- Lens deterministic engagement score and next-action guidance, no external AI.
- Pulse role-restricted funnel and workload metrics.
- Run tests: `python -m pytest -q` (install pytest/httpx separately if needed).
- Prototype only: no live providers, production device attestation or remote-review deployment configuration.
