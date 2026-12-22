# Architecture & Concrete Stack Specification

## Domain Definition

**HarborCart Customer-Support Inbox** — an intelligent triage, priority prediction, and workflow orchestration system for a mid-sized e-commerce company receiving emails at `support@harborcart.example`.

| Dimension | Concrete Scope |
|---|---|
| Sender types (3) | `customer`, `employee`, `vendor` |
| Categories (7) | `orders`, `delivery`, `refunds`, `payments`, `account_access`, `complaints`, `product_issues` |
| Priority levels (4) | `critical`, `high`, `medium`, `low` |
| Target queues | `order_ops`, `logistics_support`, `billing_refunds`, `payments_desk`, `security_access`, `customer_advocacy`, `quality_assurance`, `vendor_procurement`, `internal_ops`, `escalation_desk` |
| Sample data | **360 labelled synthetic emails** in `data/sample_emails.json` (290 train / 58 test thread-grouped splits + 12 duplicates) |

## Concrete Technology Stack

| Layer | Technology | Version / Target | Local Port | Role |
|---|---|---|---|---|
| **Web App** | Next.js (App Router) + React + TypeScript + Tailwind CSS | Next `15.1.x`, React `19.x`, TS `5.7.x`, Tailwind `3.4.x` | `3000` | Operations dashboard, single-email review & explainability screen, audit log viewer, live ingest sandbox |
| **Processing API** | Python FastAPI + Uvicorn + Pydantic v2 | Python `3.12+` (tested locally on `3.15`), FastAPI `0.115+` | `8000` | Ingestion, PII redaction, thread linking, hybrid ML classification, explainability, workflow routing, review actions, audit verification |
| **ML & Rules** | `scikit-learn` (TF-IDF + Calibrated Logistic Regression) + deterministic rules | `scikit-learn 1.5+` | in-process | Fast, locally explainable predictions with zero external LLM dependency |
| **Primary Database** | PostgreSQL + SQLAlchemy 2.0 + `psycopg` v3 | PostgreSQL `16-alpine` | `5432` | Emails (redacted only), threads, attachments, predictions, workflows, human reviews, immutable append-only `audit_logs` |
| **Queue & Dedup** | Redis | Redis `7-alpine` | `6379` | SHA-256 content deduplication (`SET NX EX`, 7-day TTL) and background processing queue (`email_ai:processing_queue`) |

## System Data Flow

```text
Incoming Email (JSON / Sample Seed / Live Form)
        │
        ▼
  Next.js Web App (localhost:3000)
        │  HTTP JSON
        ▼
  FastAPI Service (localhost:8000)
        ├──► 1. Redis Dedup Check (content_hash + message_id)  [~2 ms]
        ├──► 2. PII Redactor (regex + Luhn validation)         [~5–15 ms]
        ├──► 3. Thread Linker & Attachment Safety Scan         [~5–20 ms]
        ├──► 4. Hybrid Classifier + Rules + Explanations       [~10–50 ms]
        ├──► 5. Workflow Router (auto-route vs human review)   [~5–15 ms]
        └──► 6. PostgreSQL Write + Hash-Chained Audit Log      [~10–40 ms]
                                                               ───────────
                                                  Target:      < 2000 ms
                                                  Expected:    ~40–200 ms
```

## Non-Negotiable Constraints & How the Stack Enforces Them

1. **Human-in-the-loop:** Emails with `overall_confidence < 0.75`, critical/fraud/safety rules, or flagged attachments are held in `pending_review`. Humans approve or override with a mandatory `reason_note`.
2. **Explainable decisions:** Every row in `predictions` stores calibrated probabilities, top contributing terms, triggered rules, context signals, and a plain-English summary.
3. **PII-safe by default:** Raw PII is scrubbed before classification, logging, persistence, or UI display. `audit_logs` enforces a recursive raw-PII key guard (`api/app/audit.py`), allowing integer counts only inside `pii_counts` / `pii_summary`.
4. **Thread & attachment support:** Messages link via `In-Reply-To` / `References` into `threads`. Attachments store SHA-256, MIME type, size, safe preview text, and `scan_status` (`.exe`/`.zip`/`.js` etc. and files `> 10 MB` are flagged for review).
5. **Immutable audit trail:** PostgreSQL triggers (`trg_audit_logs_no_update`, `trg_audit_logs_no_delete`, `trg_audit_logs_no_truncate`) block mutation, paired with SHA-256 hash chaining verified via `verify_audit_chain()`.
6. **Sub-2-second latency:** Every email records `latency_breakdown_ms` and `total_processing_ms` against the `2000 ms` budget.

## Layer Roadmap

- [x] **Data model & sample data** (`api/sql/init.sql`, SQLAlchemy models, audit hash-chain, Redis helpers, 360 synthetic emails + tests)
- [x] **Concrete stack specification & service skeletons** (`ARCHITECTURE.md`, `README.md`, `api/app/main.py`, `web/` Next.js TypeScript scaffold)
- [x] **Input-quality & normalization layer** (`api/app/normalize.py` — 11 problems: pleasantries, boilerplate/pixels, reply/forward chains, long context, HTML/image-only, slang/emojis, missing fields, multilingual/Hinglish, attachments, S/MIME/PGP, mojibake, Aadhaar/card/SSN/email/phone/address PII masking)
- [x] **Security & authenticity layer** (`api/app/auth_abuse.py` — 10 phishing/fraud/BEC/malware/ATO/Reply-To checks, 0–100 risk score, tiered `allow/flag/quarantine/block`, backscatter guard, 8-email benchmark)
- [x] **Traffic control / dedupe / flood layer** (`api/app/dedupe_flood.py` — 64-bit SimHash, template clustering, rotating-domain campaign detection, 4-scope rate limiting, CC-storm collapse, RFC 3834 loop-breaker, newsletters/mailing lists, persistent sender reputation)
- [x] **Core ML intelligence & explainability** (`api/app/understand.py`, `api/app/priority.py`, `api/app/explain.py` — 12 ML problems, 6-factor priority fusion, temperature scaling, jargon expansion, OOV drift monitor, sarcasm/negation/deadlines, bias-safe features)
- [x] **AI safety & governance** (`api/app/safety.py` — prompt-injection defence, `<untrusted_email_data>` framing, static action/recipient allowlists, grounded-summary citations, value-level PII leak scanner, override→training exporter, 10-input red-team suite)
- [x] **Workflow orchestration** (`api/app/workflow.py` — idempotency key, finite-state machine, SLA timers/escalation, exponential-backoff retry + DLQ reconciliation, conflict resolver, fraud-action blocker)
- [x] **Next.js UI** (`/` dashboard, `/emails/[id]` single-email review & explainability, `/audit` immutable audit verifier, `/ingest` live sandbox)
- [x] **End-to-end verification** (79/79 backend tests OK, `tsc --noEmit` 0 errors, `next build` succeeded, live HTTP E2E verified, 356 emails seeded)
