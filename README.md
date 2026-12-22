# HarborCart Email Intelligence & Workflow Orchestration

A **customer-support inbox for a mid-sized e-commerce company** (`support@harborcart.example`) built with:

- **Web App:** Next.js 15 (App Router), React 19, TypeScript, Tailwind CSS (`web/`)
- **Processing API:** Python FastAPI, Pydantic v2, SQLAlchemy 2.0, `scikit-learn` (`api/`)
- **Database:** PostgreSQL 16 (email records, threads, attachments, predictions, human reviews, immutable append-only audit logs)
- **Queue & Deduplication:** Redis 7 (processing queue + SHA-256 deduplication)
- **Dataset:** 360 labelled synthetic emails (`data/sample_emails.json`)

See [ARCHITECTURE.md](ARCHITECTURE.md) for the full stack specification, data flow, and constraints.

## Repository Layout

```text
email_ai/
├── ARCHITECTURE.md      # Concrete stack spec, ports, data flow, constraints
├── docker-compose.yml   # PostgreSQL 16 + Redis 7
├── .env.example         # Shared local configuration
├── data/                # 360 labelled synthetic emails + train/test splits
├── api/                 # Python FastAPI service, ORM models, audit & queue helpers
│   ├── sql/init.sql     # PostgreSQL schema + immutable audit triggers
│   ├── app/             # Config, DB, models, schemas, audit, queue, FastAPI app
│   ├── scripts/         # Seeded dataset generator (generate_dataset.py)
│   └── tests/           # Stdlib validation tests
└── web/                 # Next.js 15 + TypeScript + Tailwind CSS app
```

## Local Setup (Windows PowerShell)

### 1. Copy environment files
```powershell
Copy-Item .env.example .env
Copy-Item web/.env.example web/.env.local
```

### 2. Start PostgreSQL 16 & Redis 7
Requires Docker Desktop:
```powershell
docker compose up -d
```
`api/sql/init.sql` runs automatically on first PostgreSQL boot.

### 3. Run the Python FastAPI service (`localhost:8000`)
```powershell
python -m venv api/.venv
api/.venv/Scripts/Activate.ps1
pip install -r api/requirements.txt
uvicorn app.main:app --app-dir api --reload --port 8000
```
Health check: `http://localhost:8000/health`  
API docs: `http://localhost:8000/docs`

### 4. Run the Next.js web app (`localhost:3000`)
> Note: if PowerShell blocks `npm.ps1`, use `npm.cmd`.
```powershell
cd web
npm.cmd install
npm.cmd run dev
```

### 5. Regenerate or verify the sample dataset (stdlib-only)
```powershell
python api/scripts/generate_dataset.py
python -m unittest discover -s api/tests -v
```
