# EscortX

**An evidence-first incident investigator for security logs.**

EscortX ingests logs, detects suspicious behaviour, groups related events into incident
candidates, and weighs competing explanations for each one. Every detection, graph edge,
hypothesis and report claim cites the raw log events behind it, so an analyst can check any
conclusion against the original record.

> **Status: MVP.** Ingestion, detection, correlation, evidence graph, hypothesis generation,
> reports, API and dashboard work. There is no LLM layer yet. The detection rules and
> scenarios were written together, so the included evaluation shows the pipeline behaves as
> designed, not real-world accuracy. Test on independent data before relying on it.

## Features

- **Ingestion.** Parsers for Linux auth logs, Sysmon (JSON lines), generic JSON and CSV.
  Events are normalized to one schema, deduplicated by file hash, and linked to the immutable
  raw record (`file:line` plus SHA-256). Malformed records are reported, never silently dropped.
- **Detection.** Seven transparent, parameterised rules mapped to MITRE ATT&CK:
  multiple failed logins, success after failures, suspicious PowerShell, Office spawning
  script hosts, scheduled-task creation, unusual outbound connections, privilege changes.
  Analysts can mark detections as confirmed or false positive.
- **Correlation.** Detections are grouped into incident candidates only through scored,
  explained relationships (same process, parent/child, shared file, same account or source).
  Time proximity alone never links events. A time-window baseline is included for comparison.
- **Evidence graph.** Users, hosts, IPs, processes, files and events as nodes. Each edge says
  whether it was *observed* in the logs or *inferred* by correlation, and cites its events.
- **Hypotheses and adaptive evidence collection.** For each detection, competing explanations
  (for example "credential guessing" vs "user mistyped their password") are scored by checks
  that query the whole event store, not only the incident's events. Findings are marked
  supporting, contradicting or *not found in stored logs*. Scores are a heuristic ranking, not
  probabilities.
- **Reports.** Per-incident Markdown or standalone HTML (print to PDF from a browser) with
  timeline, ATT&CK context, hypotheses and an evidence appendix of raw references and hashes.
  Log content is escaped, and HTML is served with a strict Content-Security-Policy.
- **Dashboard.** Next.js UI for overview, event search, detection review, and an incident
  workspace with timeline, evidence graph, hypotheses and report export.

Everything is deterministic and rule-based. Nothing from the logs is executed or sent to
external services.

## Architecture

```
logs ──► ingest ──► events (SQLite + raw store)
                       │
              detect ◄─┤
                 │     │
            correlate ─┴─► incidents ──► graph ──► investigate ──► report
                                           │            │             │
                                           └────── FastAPI /api/v1 ───┴──► Next.js dashboard
```

```
backend/app/ingest       parsers (Linux auth, Sysmon, generic JSON, CSV)
backend/app/detect       rules, ATT&CK catalogue, engine, evaluation
backend/app/correlate    relationships, incident candidates, time-window baseline, evaluation
backend/app/graph        evidence graph builder (NetworkX)
backend/app/investigate  hypotheses and evidence-collection checks
backend/app/reports      Markdown / HTML incident reports
backend/app/api          FastAPI routers
backend/app/synthetic    deterministic scenario generator with ground truth
frontend/                Next.js + TypeScript + Tailwind + shadcn/ui dashboard
```

## Quick start

Requirements: Python 3.11+, [uv](https://docs.astral.sh/uv/), Node 20+.

Backend (API on port 8000, interactive docs at `/docs`):

```powershell
cd backend
uv sync
uv run uvicorn app.api.main:create_app --factory --port 8000
```

Frontend (dashboard on http://localhost:3000, proxies `/api/*` to the backend):

```powershell
cd frontend
npm install
npm run dev
```

Open the dashboard and click **Load demo data**, or import your own file on the Events page.
Then open an incident to see the timeline, evidence graph, **Hypotheses** tab and report export.

### Configuration

| Variable | Where | Default | Purpose |
|---|---|---|---|
| `ESCORTX_DATA_DIR` | backend | `backend/var/` | SQLite database and raw evidence location |
| `ESCORTX_API_URL` | frontend | `http://127.0.0.1:8000` | Backend address used by the proxy |

## API

All endpoints are under `/api/v1`. Errors have the shape `{"error": {"code", "message", "details"}}`.

| Method and path | Purpose |
|---|---|
| `POST /events/ingest` | Upload a log file (`file`, `source`, optional `default_year`) |
| `GET /events`, `GET /events/{id}` | Search and fetch normalized events |
| `POST /detections/run` | Run all detection rules |
| `GET /detections`, `GET /detections/{id}` | List and fetch detections |
| `PATCH /detections/{id}/review` | Mark confirmed or false positive |
| `GET /detection-rules` | Rule metadata, parameters and ATT&CK mappings |
| `POST /correlation/run` | Rebuild incident candidates (analyst status and notes survive) |
| `GET /incidents`, `GET /incidents/{id}` | List and fetch incidents |
| `PATCH /incidents/{id}` | Set status and notes |
| `GET /incidents/{id}/graph` | Evidence graph |
| `GET /incidents/{id}/investigation` | Hypotheses with cited evidence |
| `GET /incidents/{id}/report?format=md\|html\|json` | Incident report (`&download=true` to save) |
| `POST /demo/load` | Load the synthetic demo scenarios |
| `GET /overview` | Dashboard counters |

Example, ingesting a Linux auth log from the command line:

```powershell
curl -F "file=@auth.log" -F "source=linux_auth" -F "default_year=2026" http://127.0.0.1:8000/api/v1/events/ingest
curl -X POST http://127.0.0.1:8000/api/v1/detections/run
curl -X POST http://127.0.0.1:8000/api/v1/correlation/run
```

Supported `source` values: `linux_auth`, `sysmon`, `generic_json`, `csv`.

## Development

```powershell
cd backend
uv run pytest        # test suite
uv run ruff check .  # lint

cd ../frontend
npm run lint
npx tsc --noEmit
```

### Experiments

```powershell
cd backend
uv run python -m app.synthetic          # write labelled scenarios to data/scenarios/
uv run python -m app.detect.evaluate    # detection precision/recall vs ground truth
uv run python -m app.correlate.evaluate # entity-graph vs time-window correlation
```

## Limitations

- Detection rules and scenarios are synthetic and co-designed; results do not measure
  real-world accuracy.
- Hypothesis templates cover five detection types. Other detections appear as unexplained.
- "Not found" means not present in the ingested logs, not that it did not happen.
- ATT&CK mappings are context for the analyst, not proof of an attack. Re-check technique IDs
  against attack.mitre.org before publishing.
- SQLite is used for simplicity; swap in PostgreSQL for multi-user or large-scale use.
- No authentication: run it locally or behind your own access control.

## Roadmap

- Optional LLM layer that narrates existing findings and cites event IDs (no new detection or
  scoring), with explicit controls on what log content leaves the machine.
- More log sources and hypothesis templates.
- Evaluation on independent, real-world data.

## License

No license has been chosen yet. Add a `LICENSE` file before publishing if you want others to
reuse the code.
