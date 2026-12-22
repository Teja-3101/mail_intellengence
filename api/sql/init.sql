# PostgreSQL 16 schema for the Intelligent Email Intelligence,
# Priority Prediction, and Workflow Orchestration System.
# Automatically loaded by docker-compose on first database initialization.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ---------------------------------------------------------------------------
-- 1. Threads
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS threads (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    thread_key          VARCHAR(128) NOT NULL UNIQUE,
    subject_normalized  VARCHAR(512) NOT NULL,
    participants        JSONB NOT NULL DEFAULT '[]'::jsonb,
    message_count       INTEGER NOT NULL DEFAULT 0 CHECK (message_count >= 0),
    first_message_at    TIMESTAMPTZ,
    latest_message_at   TIMESTAMPTZ,
    status              VARCHAR(32) NOT NULL DEFAULT 'open'
                        CHECK (status IN ('open', 'awaiting_review', 'resolved', 'closed')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threads_status ON threads (status);
CREATE INDEX IF NOT EXISTS idx_threads_latest_message_at ON threads (latest_message_at DESC);

-- ---------------------------------------------------------------------------
-- 2. Emails (PII-redacted working copy only; raw PII is never persisted here)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS emails (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    message_id              VARCHAR(255) NOT NULL UNIQUE,
    content_hash            CHAR(64) NOT NULL,
    thread_id               UUID NOT NULL REFERENCES threads(id) ON DELETE RESTRICT,
    in_reply_to             VARCHAR(255),
    references_header       JSONB NOT NULL DEFAULT '[]'::jsonb,

    sender_email_masked     VARCHAR(255) NOT NULL,
    sender_name_masked      VARCHAR(255),
    sender_domain           VARCHAR(255) NOT NULL,
    recipient_email         VARCHAR(255) NOT NULL,

    subject_redacted        TEXT NOT NULL,
    body_redacted           TEXT NOT NULL,

    -- Aggregate counts per PII type (e.g. {"email": 1, "phone": 2, "card": 1})
    pii_summary             JSONB NOT NULL DEFAULT '{}'::jsonb,
    has_pii                 BOOLEAN NOT NULL DEFAULT FALSE,
    has_attachments         BOOLEAN NOT NULL DEFAULT FALSE,

    received_at             TIMESTAMPTZ NOT NULL,
    ingested_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status                  VARCHAR(32) NOT NULL DEFAULT 'queued'
                            CHECK (status IN (
                                'queued',
                                'processing',
                                'auto_routed',
                                'pending_review',
                                'reviewed',
                                'resolved',
                                'duplicate',
                                'failed'
                            )),
    is_duplicate            BOOLEAN NOT NULL DEFAULT FALSE,
    duplicate_of_email_id   UUID REFERENCES emails(id) ON DELETE SET NULL,

    -- Per-stage latency telemetry for the < 2000 ms SLA target
    latency_breakdown_ms    JSONB NOT NULL DEFAULT '{}'::jsonb,
    total_processing_ms     DOUBLE PRECISION CHECK (total_processing_ms IS NULL OR total_processing_ms >= 0),

    -- Optional labels for synthetic dataset evaluation only (never used at inference time)
    ground_truth_labels     JSONB,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_emails_content_hash ON emails (content_hash);
CREATE INDEX IF NOT EXISTS idx_emails_thread_id ON emails (thread_id, received_at ASC);
CREATE INDEX IF NOT EXISTS idx_emails_status ON emails (status);
CREATE INDEX IF NOT EXISTS idx_emails_received_at ON emails (received_at DESC);
CREATE INDEX IF NOT EXISTS idx_emails_has_pii ON emails (has_pii) WHERE has_pii = TRUE;
CREATE INDEX IF NOT EXISTS idx_emails_duplicates ON emails (is_duplicate) WHERE is_duplicate = TRUE;

-- ---------------------------------------------------------------------------
-- 3. Attachments (metadata + PII-scrubbed preview, with safety scan status)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS attachments (
    id                          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email_id                    UUID NOT NULL REFERENCES emails(id) ON DELETE CASCADE,
    filename                    VARCHAR(255) NOT NULL,
    mime_type                   VARCHAR(127) NOT NULL,
    size_bytes                  BIGINT NOT NULL CHECK (size_bytes >= 0),
    sha256                      CHAR(64) NOT NULL,
    scan_status                 VARCHAR(32) NOT NULL DEFAULT 'clean'
                                CHECK (scan_status IN ('clean', 'flagged_extension', 'oversized', 'quarantined')),
    scan_notes                  TEXT,
    extracted_preview_redacted  TEXT,
    storage_path                VARCHAR(512),
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_attachments_email_id ON attachments (email_id);
CREATE INDEX IF NOT EXISTS idx_attachments_scan_status ON attachments (scan_status);

-- ---------------------------------------------------------------------------
-- 4. Predictions & Structured Explainability
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS predictions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email_id                UUID NOT NULL REFERENCES emails(id) ON DELETE CASCADE,
    model_version           VARCHAR(64) NOT NULL,

    sender_type             VARCHAR(32) NOT NULL
                            CHECK (sender_type IN ('customer', 'employee', 'vendor')),
    sender_type_confidence  DOUBLE PRECISION NOT NULL CHECK (sender_type_confidence >= 0 AND sender_type_confidence <= 1),

    category                VARCHAR(32) NOT NULL
                            CHECK (category IN (
                                'orders',
                                'delivery',
                                'refunds',
                                'payments',
                                'account_access',
                                'complaints',
                                'product_issues'
                            )),
    category_confidence     DOUBLE PRECISION NOT NULL CHECK (category_confidence >= 0 AND category_confidence <= 1),

    priority                VARCHAR(16) NOT NULL
                            CHECK (priority IN ('critical', 'high', 'medium', 'low')),
    priority_confidence     DOUBLE PRECISION NOT NULL CHECK (priority_confidence >= 0 AND priority_confidence <= 1),

    overall_confidence      DOUBLE PRECISION NOT NULL CHECK (overall_confidence >= 0 AND overall_confidence <= 1),
    requires_human_review   BOOLEAN NOT NULL DEFAULT FALSE,
    review_reasons          JSONB NOT NULL DEFAULT '[]'::jsonb,

    recommended_action      VARCHAR(128) NOT NULL,
    recommended_queue       VARCHAR(64) NOT NULL,

    -- Full calibrated class probability distributions
    probabilities           JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- {summary, top_terms, triggered_rules, context_signals}
    explanation             JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_predictions_email_id ON predictions (email_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_predictions_category ON predictions (category);
CREATE INDEX IF NOT EXISTS idx_predictions_priority ON predictions (priority);
CREATE INDEX IF NOT EXISTS idx_predictions_sender_type ON predictions (sender_type);
CREATE INDEX IF NOT EXISTS idx_predictions_needs_review ON predictions (requires_human_review)
    WHERE requires_human_review = TRUE;

-- ---------------------------------------------------------------------------
-- 5. Workflow Runs
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS workflow_runs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email_id        UUID NOT NULL REFERENCES emails(id) ON DELETE CASCADE,
    prediction_id   UUID REFERENCES predictions(id) ON DELETE SET NULL,
    target_queue    VARCHAR(64) NOT NULL,
    action_type     VARCHAR(128) NOT NULL,
    execution_mode  VARCHAR(32) NOT NULL
                    CHECK (execution_mode IN ('auto', 'human_approved', 'human_overridden')),
    status          VARCHAR(32) NOT NULL DEFAULT 'pending_review'
                    CHECK (status IN ('pending_review', 'executed', 'cancelled', 'failed')),
    payload         JSONB NOT NULL DEFAULT '{}'::jsonb,
    executed_by     VARCHAR(128),
    executed_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_workflow_runs_email_id ON workflow_runs (email_id);
CREATE INDEX IF NOT EXISTS idx_workflow_runs_status ON workflow_runs (status);
CREATE INDEX IF NOT EXISTS idx_workflow_runs_target_queue ON workflow_runs (target_queue);

-- ---------------------------------------------------------------------------
-- 6. Human-in-the-Loop Review Decisions
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS review_decisions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email_id            UUID NOT NULL REFERENCES emails(id) ON DELETE CASCADE,
    prediction_id       UUID REFERENCES predictions(id) ON DELETE SET NULL,
    reviewer_id         VARCHAR(128) NOT NULL,
    decision            VARCHAR(32) NOT NULL
                        CHECK (decision IN ('approved', 'overridden', 'escalated', 'dismissed')),
    final_sender_type   VARCHAR(32) NOT NULL
                        CHECK (final_sender_type IN ('customer', 'employee', 'vendor')),
    final_category      VARCHAR(32) NOT NULL
                        CHECK (final_category IN (
                            'orders',
                            'delivery',
                            'refunds',
                            'payments',
                            'account_access',
                            'complaints',
                            'product_issues'
                        )),
    final_priority      VARCHAR(16) NOT NULL
                        CHECK (final_priority IN ('critical', 'high', 'medium', 'low')),
    final_action        VARCHAR(128) NOT NULL,
    final_queue         VARCHAR(64) NOT NULL,
    reason_note         TEXT NOT NULL,
    decided_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_review_decisions_email_id ON review_decisions (email_id, decided_at DESC);
CREATE INDEX IF NOT EXISTS idx_review_decisions_reviewer_id ON review_decisions (reviewer_id);

-- ---------------------------------------------------------------------------
-- 7. Immutable Append-Only Audit Log (hash-chained + DB mutation triggers)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    event_id    UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    event_type  VARCHAR(64) NOT NULL,
    actor_type  VARCHAR(32) NOT NULL
                CHECK (actor_type IN ('system', 'model', 'worker', 'human')),
    actor_id    VARCHAR(128) NOT NULL,
    -- Intentionally no foreign-key CASCADE so audit history survives archival/deletion
    email_id    UUID,
    thread_id   UUID,
    payload     JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash   CHAR(64) NOT NULL,
    event_hash  CHAR(64) NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_email_id ON audit_logs (email_id, id ASC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_event_type ON audit_logs (event_type);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs (created_at DESC);

CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only: % operation is forbidden', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_no_update ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_update
    BEFORE UPDATE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_logs_no_delete ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_delete
    BEFORE DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_truncate
    BEFORE TRUNCATE ON audit_logs
    FOR EACH STATEMENT EXECUTE FUNCTION prevent_audit_log_mutation();
