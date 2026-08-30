import json
from types import SimpleNamespace

from servers import deeptempo_findings


def test_list_findings_threshold_excludes_unscored_values(monkeypatch):
    findings = [
        {"finding_id": "unscored", "anomaly_score": None},
        {"finding_id": "missing-score"},
        {"finding_id": "zero-score", "anomaly_score": 0.0},
        {"finding_id": "scored", "anomaly_score": 0.75},
    ]
    monkeypatch.setattr(deeptempo_findings, "load_findings", lambda: findings)

    result = json.loads(deeptempo_findings.list_findings(min_anomaly_score=0.0))

    assert result["total"] == 2
    assert [finding["finding_id"] for finding in result["findings"]] == [
        "zero-score",
        "scored",
    ]


def test_nearest_neighbors_preserves_null_and_zero_scores(monkeypatch):
    findings = [
        {"finding_id": "seed", "embedding": [1.0, 0.0]},
        {
            "finding_id": "unscored",
            "embedding": [0.9, 0.1],
            "anomaly_score": None,
        },
        {
            "finding_id": "zero-score",
            "embedding": [0.8, 0.2],
            "anomaly_score": 0.0,
        },
    ]
    monkeypatch.setattr(deeptempo_findings, "load_findings", lambda: findings)

    result = json.loads(deeptempo_findings.nearest_neighbors("seed"))
    neighbors = {item["finding_id"]: item for item in result["neighbors"]}

    assert neighbors["unscored"]["anomaly_score"] is None
    assert neighbors["zero-score"]["anomaly_score"] == 0.0


def test_get_case_preserves_null_and_zero_scores(monkeypatch):
    findings = [
        SimpleNamespace(
            finding_id="unscored",
            severity="unknown",
            data_source="generic",
            anomaly_score=None,
            timestamp="2026-01-01T00:00:00Z",
            status="new",
        ),
        SimpleNamespace(
            finding_id="zero-score",
            severity="informational",
            data_source="generic",
            anomaly_score=0.0,
            timestamp="2026-01-01T00:01:00Z",
            status="new",
        ),
    ]
    case = SimpleNamespace(
        case_id="case-1",
        title="Generic case",
        description="Synthetic fixture",
        status="new",
        priority="low",
        assignee=None,
        tags=[],
        notes=[],
        timeline=[],
        activities=[],
        resolution_steps=[],
        mitre_techniques=[],
        created_at="2026-01-01T00:00:00Z",
        updated_at="2026-01-01T00:01:00Z",
        findings=findings,
    )
    database = SimpleNamespace(get_case=lambda *args, **kwargs: case)
    monkeypatch.setattr(deeptempo_findings, "get_db", lambda: database)

    result = json.loads(deeptempo_findings.get_case("case-1"))

    assert result["findings"][0]["anomaly_score"] is None
    assert result["findings"][1]["anomaly_score"] == 0.0
