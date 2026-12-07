"""Time-bucketed Isolation Forest anomaly detector with Z-score statistical fallback."""

from __future__ import annotations

import math
from datetime import datetime, timedelta, timezone
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest
from sqlalchemy.orm import Session

from app.models import SecurityEvent
from app.schemas import AnomalyBucketOut, AnomalyDetectionResponse

MIN_BUCKETS_FOR_ISOLATION_FOREST = 15


def _floor_bucket(ts: datetime, bucket_minutes: int) -> datetime:
    utc_ts = ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts.astimezone(timezone.utc)
    floored_minute = (utc_ts.minute // bucket_minutes) * bucket_minutes
    return utc_ts.replace(minute=floored_minute, second=0, microsecond=0)


def _aggregate_buckets(
    events: list[SecurityEvent],
    bucket_minutes: int,
) -> list[dict[str, Any]]:
    if not events:
        return []

    delta = timedelta(minutes=bucket_minutes)
    bucket_map: dict[datetime, dict[str, Any]] = {}

    min_bucket: datetime | None = None
    max_bucket: datetime | None = None

    for ev in events:
        b_start = _floor_bucket(ev.timestamp, bucket_minutes)
        if min_bucket is None or b_start < min_bucket:
            min_bucket = b_start
        if max_bucket is None or b_start > max_bucket:
            max_bucket = b_start

        entry = bucket_map.setdefault(
            b_start,
            {
                "bucket_start": b_start,
                "bucket_end": b_start + delta,
                "total_events": 0,
                "failed_logins": 0,
                "ips": set(),
                "high_severity_events": 0,
            },
        )
        entry["total_events"] += 1
        if ev.event_type == "login_failed":
            entry["failed_logins"] += 1
        if ev.source_ip:
            entry["ips"].add(ev.source_ip)
        if ev.severity in {"HIGH", "CRITICAL"}:
            entry["high_severity_events"] += 1

    assert min_bucket is not None and max_bucket is not None

    # Cap empty backfill span so sparse historical gaps don't exceed memory/chart limits
    max_span_buckets = 1440
    total_span_steps = int((max_bucket - min_bucket) // delta) + 1
    if total_span_steps > max_span_buckets:
        min_bucket = max_bucket - delta * (max_span_buckets - 1)

    ordered: list[dict[str, Any]] = []
    cursor = min_bucket
    while cursor <= max_bucket:
        existing = bucket_map.get(cursor)
        if existing is not None:
            ordered.append(
                {
                    "bucket_start": existing["bucket_start"],
                    "bucket_end": existing["bucket_end"],
                    "total_events": existing["total_events"],
                    "failed_logins": existing["failed_logins"],
                    "unique_ips": len(existing["ips"]),
                    "high_severity_events": existing["high_severity_events"],
                }
            )
        else:
            ordered.append(
                {
                    "bucket_start": cursor,
                    "bucket_end": cursor + delta,
                    "total_events": 0,
                    "failed_logins": 0,
                    "unique_ips": 0,
                    "high_severity_events": 0,
                }
            )
        cursor += delta

    return ordered


def _score_with_zscore(
    buckets: list[dict[str, Any]], feature_matrix: np.ndarray
) -> tuple[list[float], list[bool]]:
    n = len(buckets)
    if n < 2:
        return [0.0] * n, [False] * n

    means = np.mean(feature_matrix, axis=0)
    stds = np.std(feature_matrix, axis=0)

    # Samuelson's inequality limits max population Z-score to sqrt(n - 1) for small n
    z_threshold = 2.0 if n >= 6 else max(1.2, 0.9 * math.sqrt(max(n - 1, 1)))

    scores: list[float] = []
    flags: list[bool] = []
    for idx in range(n):
        row = feature_matrix[idx]
        max_upward_z = 0.0
        for col in range(row.shape[0]):
            if stds[col] > 1e-9:
                z = float((row[col] - means[col]) / stds[col])
                if z > max_upward_z:
                    max_upward_z = z

        is_spike = (
            max_upward_z >= z_threshold
            and buckets[idx]["total_events"] >= 3
            and (
                buckets[idx]["total_events"] > means[0]
                or buckets[idx]["high_severity_events"] > means[3]
            )
        )
        scores.append(round(max_upward_z, 4))
        flags.append(bool(is_spike))

    return scores, flags


def _score_with_isolation_forest(
    buckets: list[dict[str, Any]],
    feature_matrix: np.ndarray,
    contamination: float,
) -> tuple[list[float], list[bool]]:
    # If all feature vectors are identical, skip fitting noise
    if np.all(np.std(feature_matrix, axis=0) < 1e-9):
        return [0.0] * len(buckets), [False] * len(buckets)

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
    )
    predictions = model.fit_predict(feature_matrix)
    raw_decision = model.decision_function(feature_matrix)

    scores: list[float] = []
    flags: list[bool] = []
    for idx, pred in enumerate(predictions):
        # Invert decision_function so positive values represent higher anomaly severity
        anomaly_score = round(float(-raw_decision[idx]), 4)
        is_anomaly = bool(pred == -1 and buckets[idx]["total_events"] > 0)
        scores.append(anomaly_score)
        flags.append(is_anomaly)

    return scores, flags


def detect_anomalies(
    db: Session,
    bucket_minutes: int = 5,
    hours: int = 24,
    contamination: float = 0.1,
) -> AnomalyDetectionResponse:
    """Aggregate recent telemetry into time buckets and detect traffic anomalies."""
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    events = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.timestamp >= cutoff)
        .order_by(SecurityEvent.timestamp.asc(), SecurityEvent.id.asc())
        .all()
    )

    buckets = _aggregate_buckets(events, bucket_minutes=bucket_minutes)
    if not buckets:
        return AnomalyDetectionResponse(
            method="z_score",
            bucket_minutes=bucket_minutes,
            hours_analyzed=hours,
            total_buckets=0,
            anomaly_count=0,
            buckets=[],
        )

    matrix = np.array(
        [
            [
                float(b["total_events"]),
                float(b["failed_logins"]),
                float(b["unique_ips"]),
                float(b["high_severity_events"]),
            ]
            for b in buckets
        ],
        dtype=float,
    )

    if len(buckets) >= MIN_BUCKETS_FOR_ISOLATION_FOREST:
        method = "isolation_forest"
        scores, flags = _score_with_isolation_forest(buckets, matrix, contamination)
    else:
        method = "z_score"
        scores, flags = _score_with_zscore(buckets, matrix)

    bucket_models = [
        AnomalyBucketOut(
            bucket_start=b["bucket_start"],
            bucket_end=b["bucket_end"],
            total_events=b["total_events"],
            failed_logins=b["failed_logins"],
            unique_ips=b["unique_ips"],
            high_severity_events=b["high_severity_events"],
            anomaly_score=scores[idx],
            is_anomaly=flags[idx],
        )
        for idx, b in enumerate(buckets)
    ]

    return AnomalyDetectionResponse(
        method=method,
        bucket_minutes=bucket_minutes,
        hours_analyzed=hours,
        total_buckets=len(bucket_models),
        anomaly_count=sum(1 for b in bucket_models if b.is_anomaly),
        buckets=bucket_models,
    )
