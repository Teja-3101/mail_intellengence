#!/usr/bin/env python3
"""Train explainable TF-IDF + LogisticRegression models on PII-redacted train_emails.json.

Evaluates on the thread-grouped holdout set (test_emails.json) with zero leakage
and saves:
- api/models/harborcart_models.pkl
- api/models/model_metrics.json
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import pickle
import sys
from typing import Any

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score
from sklearn.pipeline import Pipeline

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "api"))

from app.normalize import clean_text, redact_pii, normalize_subject, split_quoted_reply  # noqa: E402
from app.understand import build_feature_text  # noqa: E402


def _prepare_row(raw: dict[str, Any]) -> str:
    """Strictly redact PII before training so models never memorize personal data."""
    subj_clean, _ = normalize_subject(raw["subject"])
    subj_red, _ = redact_pii(subj_clean)
    body_clean, _ = clean_text(raw["body"])
    body_latest, _q, _n = split_quoted_reply(body_clean)
    body_red, _ = redact_pii(body_latest)
    domain = raw["sender_email"].rsplit("@", 1)[1].strip().lower()
    return build_feature_text(domain, subj_red, body_red)


def _train_target(X_train: list[str], y_train: list[str], X_test: list[str], y_test: list[str]) -> tuple[Pipeline, dict[str, Any]]:
    pipe = Pipeline(
        [
            (
                "tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    min_df=1,
                    max_features=4000,
                    sublinear_tf=True,
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    C=4.0,
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=42,
                ),
            ),
        ]
    )
    pipe.fit(X_train, y_train)
    preds = pipe.predict(X_test)
    return pipe, {
        "accuracy": round(float(accuracy_score(y_test, preds)), 4),
        "macro_f1": round(float(f1_score(y_test, preds, average="macro")), 4),
        "test_count": len(y_test),
        "classes": [str(c) for c in pipe.classes_],
    }


def main() -> None:
    train_rows = json.loads((REPO_ROOT / "data" / "train_emails.json").read_text(encoding="utf-8"))
    test_rows = json.loads((REPO_ROOT / "data" / "test_emails.json").read_text(encoding="utf-8"))

    X_train = [_prepare_row(r) for r in train_rows]
    X_test = [_prepare_row(r) for r in test_rows]

    model_version = "hybrid-tfidf-lr-v1"
    bundle: dict[str, Any] = {
        "model_version": model_version,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    metrics: dict[str, Any] = {
        "model_version": model_version,
        "trained_at": bundle["trained_at"],
        "train_count": len(train_rows),
        "test_count": len(test_rows),
        "targets": {},
    }

    for target in ("sender_type", "category", "priority"):
        y_train = [r["labels"][target] for r in train_rows]
        y_test = [r["labels"][target] for r in test_rows]
        pipe, m = _train_target(X_train, y_train, X_test, y_test)
        bundle[target] = pipe
        metrics["targets"][target] = m

    out_dir = REPO_ROOT / "api" / "models"
    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "harborcart_models.pkl").open("wb") as fh:
        pickle.dump(bundle, fh)
    (out_dir / "model_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
