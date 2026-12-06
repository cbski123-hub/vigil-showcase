# Vigil — self-hosted SIEM with evidence-grounded AI triage

**Showcase repository.** The source code is private; this page shows what the project
does, how it's built, and what was measured. Code is available to employers on request:
christian.burke.work@gmail.com.

Vigil ingests Windows and Linux security telemetry, normalises it into one event schema,
evaluates declarative detection rules mapped to MITRE ATT&CK, and puts findings in a
triage-first console. A local language model explains a finding **from its evidence only**
(the events behind it, nothing else), and nothing the model says closes an alert. Every state
change is attributed to a signed-in analyst and written to an audit log. No telemetry leaves
the machine.

This is a solo project. It covers the FastAPI backend, the PostgreSQL schema and migrations,
the detection engine, the React console, the deployment stack and the test suites.

---

## Status (as of 2026-11-13)

| | |
|---|---|
| Backend | 802 tests, 85.5% coverage (gate 80%), `mypy --strict` clean, `ruff` clean |
| Frontend | 78 tests, `tsc --noEmit` clean, `eslint` clean, no bundle chunk over 400 kB |
| CI | 5/5 jobs green, including a security workflow (gitleaks, trivy, pip-audit, semgrep) |
| Detection | 10 rules → 10 alerts from a 70-event corpus, **0 alerts on the 8 benign look-alikes** |
| Performance | measured at 100,000 events (below) |
| Deployment | production stack written and config-verified; **not deployed publicly** |

All nine console screens work: ingest → detect → triage → explain → case → export is a working
path, not a mockup. The corpus is synthetic, so it shows that each rule fires on its scenario.
It does not show a detection rate on a real network.

---

## Screenshots

All data shown is synthetic.

| | |
|---|---|
| ![Overview](screenshots/overview.png) | ![Alert queue with AI assessment](screenshots/alerts-ai.png) |
| **Overview:** a widget grid the analyst can resize, reorder and hide; the layout and a high-contrast mode are saved per browser. | **AI triage:** a verdict, the model's self-reported confidence, reasoning and next steps, labelled advisory and naming the model that produced it. |
| ![ATT&CK coverage](screenshots/coverage.png) | ![Investigations](screenshots/investigations.png) |
| **ATT&CK coverage:** fired, quiet and *no rule* are kept distinct, so blind spots are named. | **Investigations:** alert evidence and analyst notes merged into one timeline. |
| ![Detection rules](screenshots/rules.png) | ![System health](screenshots/system-health.png) |
| **Detection rules:** what the engine actually loaded, with each rule's mode and ATT&CK mapping. | **System health:** checks whether each dependency actually works, not just whether a container is up. |

More: [alert evidence detail](screenshots/alerts-detail.png)

---

## How a finding flows

```text
Windows / Linux telemetry
        │  collector key per source (fails closed if unset)
        ▼
   Ingest API ──► events (dedupe key · BRIN + GIN indexes)
        │
        ▼
  Detection engine ──► alerts (evidence event ids · idempotent key)
        │
        ├──► Triage (status, assignee) ──► audit log
        ├──► AI assessment (evidence-bounded) ──► cached per alert/model/prompt
        └──► Case (merged timeline of evidence + notes) ──► report export
```

---

## Measured, not asserted

100,000 synthetic events across 222 hosts and 48 accounts over seven days, loaded through the
**public ingest API** (the same path a collector uses), on an isolated benchmark stack.

| Path | Median |
|---|---|
| Ingest, sustained | **2,983 events/s** (100k in 33.5 s, 0 rejected, 0 duplicates) |
| Events, first page (50) | 37 ms |
| Second page, keyset cursor | 47 ms |
| Filtered by host / by severity | 17 ms / 8 ms |
| Text search | 104 ms |
| Dashboard aggregate (one round trip) | 157 ms |
| Alert queue | 15 ms |
| Detection scan, newest 50,000 of 100,000 events, 10 rules | 2.5 s |

Two things the benchmark changed:

- **Detection scans newest-first.** The first version ordered events oldest-first and cut at a
  50,000-event cap, so at 100k it kept week-old telemetry and discarded the last day, which is
  the opposite of what a detection window is for. I found this by running the benchmark, not by
  reading the code.
- **Truncation is visible.** A capped scan reports `truncated: true`, and the console shows a
  `SCAN TRUNCATED` badge instead of quietly reporting a partial result.

A backup and restore drill was also run rather than assumed. The restored database matched the
live one row for row across events, alerts, users, audit log and AI explanations.

---

## Detection

Rules are YAML files grouped by ATT&CK tactic, so adding a detection is a reviewable file
change, not a code change:

```yaml
id: DET-001
title: Repeated failed authentication
level: medium
logsource:
  source: windows
  event_codes: ["4625"]
mode: threshold
conditions:
  - field: outcome
    equals: failure
group_by: [host.name, actor.user]
timeframe: 5m
threshold: 5
mitre:
  techniques: ["T1110.001"]
  tactics: ["credential-access"]
falsepositives:
  - A service account with a stale cached credential retrying in a loop
```

The loader **refuses** a rule with no ATT&CK mapping or no false-positive profile. A refused
rule never fails silently: the other rules keep running, and System health, the Rules page and
every detection run name the refused file and the reason.

The engine has four modes:

- **`any`**: one alert per matching event, for activity that is wrong on its own, such as a
  cleared audit log.
- **`threshold`**: counts matching events for one group inside a timeframe.
- **`sequence`**: ordered steps joined on shared values. For example, five failed logons and
  then a success for the same account and host.
- **`periodic`**: events arriving at a steady interval, such as beaconing to one external
  address.

The incident modes raise one alert per incident, not one per event.

| Rule | Detects | Technique |
|---|---|---|
| DET-001 | Failed-logon burst (5 in 5 min per host + account) | T1110.001 |
| DET-002 | Successful logon after five or more failures, same account and host (10 min) | T1078 |
| DET-003 | Local account added to a privileged group | T1098 |
| DET-004 | Scheduled task registered | T1053.005 |
| DET-005 | Encoded PowerShell, excluding the SCCM parent | T1059.001 |
| DET-006 | Security audit log cleared | T1070.001 |
| DET-007 | Service installed from a user-writable path | T1543.003 |
| DET-008 | Sudo by an account within an hour of `usermod` adding it to a privileged group | T1548.003 |
| DET-009 | Steady outbound connections to one external address and port | T1071 |
| DET-010 | Unsigned process reading LSASS memory | T1003.001 |

The acceptance test replays a 70-event corpus: seven attack scenarios and eight benign
look-alikes. It must produce ten alerts, each a labelled attack, and none for the look-alikes.
Each rule documents its own blind spots. DET-002, for example, misses a guess slower than five
failures in ten minutes, and DET-009 loses the rhythm to jitter above ten percent.

---

## Security decisions

The interesting part of a security product is what it refuses to do.

- **No runtime egress.** The AI provider defaults to a local Ollama model. A hosted provider
  needs three separate settings to agree before a single event can leave the machine.
- **The model gets evidence, not the log store.** It sees one alert plus at most 40 evidence
  events, capped at 8 KB. Command-line text is attacker-controlled, so evidence sits inside a
  block whose delimiter is **random per request**: a log line containing `</evidence>` can't
  close the block and start speaking as the system.
- **Schema or nothing.** The model's reply is validated against a contract before it's stored
  or shown. If the model is unavailable, the console says so instead of showing an answer that
  only looks like one.
- **Confidence is labelled uncalibrated.** A 3B model reports confidence, but the number is its
  own self-report, so the console labels it that way rather than as a product score.
- **Secrets from files, one source each.** Production refuses to start if any secret is still
  a sample value from the repository.
- **Idempotent everywhere it matters.** Replaying the corpus twice yields `70 inserted`, then
  `0 inserted / 70 duplicates`. Re-running detection creates and updates nothing.
- **Authentication:**
  - Sessions are HttpOnly, SameSite=Strict cookies, and passwords are hashed with scrypt.
  - There are three roles (viewer, analyst, admin), and changing a password ends every
    existing session.
  - Unknown account and wrong password are indistinguishable, including timing. I measured a
    median of 40.6 ms vs 39.1 ms over 30 cycles; before the fix the ratio was 2.12.
  - Sign-in throttling lives in PostgreSQL, so it's shared across workers and survives
    restarts.
- **Production stack:**
  - Only the reverse proxy (Caddy) publishes a port, and secrets are mounted files.
  - The API and web containers have read-only root filesystems with `no-new-privileges`.
  - A `doctor` script exits non-zero when anything the console depends on is broken.

---

## Stack

| Layer | Choice | Why |
|---|---|---|
| Backend | Python 3.12, FastAPI, SQLAlchemy 2.0, Alembic | Typed boundary, async I/O, generated OpenAPI contract |
| Storage | PostgreSQL 16 (JSONB, GIN, BRIN, keyset pagination) | Real indexing without a second engine |
| Frontend | React 19, TypeScript, Vite, Tailwind | Control over a dense data UI |
| AI | Ollama + `qwen2.5:3b-instruct` | Local and free; about 1.9 s per explanation on an 8 GB GPU |
| Quality | ruff, mypy, pytest, eslint, vitest, gitleaks, trivy, pip-audit, semgrep | All free, all runnable locally |

I designed it within a **16 GB RAM, 8-core workstation with an 8 GB GPU**. That budget is why
there's no Elasticsearch in the critical path and why AI bundles are capped at 40 events.

## Known limitations

- Detection scans are capped (50,000 events per run by default); the cap is reported, not
  silent.
- Rule values are compared as recorded when grouping, so `WEB01` and `web01` count separately.
- It hasn't been deployed publicly: the production stack is written and config-verified, but it
  needs a host and a domain.

## Safety

No offensive tooling is included or executed. The corpus is synthetic event data. Vigil is
defensive: it reads telemetry, records findings and explains them.
