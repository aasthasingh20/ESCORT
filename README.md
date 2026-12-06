# EscortX

**An evidence-first incident investigator for security logs.**

EscortX takes raw security logs, finds suspicious behaviour, groups related events into
incidents, and helps an analyst understand what happened. Every finding points back to the
original log records it came from, so conclusions can always be checked.

> **Status:** early MVP, under active development. Not production-ready, and not yet
> validated on real-world data.

## What it does

- Ingests security logs and normalizes them into one format
- Detects suspicious activity and maps it to MITRE ATT&CK
- Groups related events into incident candidates
- Shows each incident as a timeline and an evidence graph
- Weighs competing explanations for what happened
- Exports an incident report

## Run it

Requirements: Python 3.11+, [uv](https://docs.astral.sh/uv/), Node 20+.

```powershell
# backend (API on :8000)
cd backend
uv sync
uv run uvicorn app.api.main:create_app --factory --port 8000

# frontend (dashboard on :3000), in a second terminal
cd frontend
npm install
npm run dev
```

Open http://localhost:3000 and click **Load demo data**.

## Contributing

Issues and ideas are welcome.

## License

No license has been chosen yet.
