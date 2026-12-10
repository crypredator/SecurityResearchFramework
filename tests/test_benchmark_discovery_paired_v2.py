"""Independent tests for the paired-world benchmark and workload accounting."""

import copy
import json

import pytest

from scripts import benchmark_discovery_paired_v2 as v2


def test_frozen_corpus_and_worlds_share_same_har():
    doc = v2.load_corpus()
    traces = doc["traces"]
    assert len(traces) == len({t["id"] for t in traces}) == 15
    assert sum(len(t["entries"]) for t in traces) == 57
    assert sum(len(t["oracle"]["worlds"]) == 2 for t in traces) == 12
    for trace in traces:
        original = v2.make_har(trace)
        changed = copy.deepcopy(trace)
        changed["oracle"] = {"target_position": 0, "worlds": []}
        for item in changed["entries"]:
            item["label"] = "PRIVATE_ORACLE_MARKER"
        assert v2.make_har(changed) == original
        assert b'"label"' not in original and b'"oracle"' not in original
        assert b"PRIVATE_ORACLE_MARKER" not in original
        entries = json.loads(original)["log"]["entries"]
        assert len(entries) == len(trace["entries"])
        for entry, item in zip(entries, trace["entries"], strict=True):
            assert entry["request"]["url"] == "https://" + trace["host"] + item["path"]
            assert entry["request"]["method"] == item["method"]
            assert entry["response"]["status"] == item["status"]
            content = entry["response"]["content"]
            if item["body"] is None:
                assert "text" not in content
            else:
                assert json.loads(content["text"]) == item["body"]


def test_modified_oracle_rejected(tmp_path, monkeypatch):
    raw = v2.CORPUS.read_bytes()
    altered = raw.replace(b'"violation"', b'"benign"', 1)
    assert altered != raw
    path = tmp_path / "altered.json"
    path.write_bytes(altered)
    monkeypatch.setattr(v2, "CORPUS", path)
    with pytest.raises(ValueError, match="^frozen_corpus_mismatch$"):
        v2.load_corpus()


def test_checkout_line_endings_preserve_frozen_corpus(tmp_path, monkeypatch):
    expected = v2.load_corpus()
    raw = v2.CORPUS.read_bytes().replace(b"\r\n", b"\n")
    path = tmp_path / "corpus.json"
    monkeypatch.setattr(v2, "CORPUS", path)
    for payload in (raw, raw.replace(b"\n", b"\r\n")):
        path.write_bytes(payload)
        assert v2.load_corpus() == expected


def test_pair_accounting_does_not_double_count_physical_work():
    target = {"label": "paired_target", "combined": True}
    background = {"label": "benign", "combined": False}
    unknown = {"label": "unknown", "combined": True}
    result = v2.summarize(
        [
            {
                "worlds": ["violation", "benign"],
                "target": target,
                "rows": [target, background],
            },
            {"worlds": ["unknown"], "target": unknown, "rows": [unknown]},
        ],
        "combined",
    )
    assert result["physical_exchanges"] == 3
    assert result["marked_exchanges"] == 2
    assert result["workload_fraction"] == pytest.approx(2 / 3)
    assert result["violation_worlds_marked"] == result["benign_worlds_marked"] == 1
    assert result["paired_target_yield"] == 0.5
    assert result["unknown_targets_marked"] == 1
    assert result["background_marked"] == 0
    assert v2.summarize([], "combined")["paired_target_yield"] is None


def test_workload_repeatability_and_exact_accounting():
    first = v2.run()
    assert first == v2.run()
    assert not first["representative"] and not first["external_labels"]
    assert len({t["har_sha256"] for t in first["traces"]}) == 15
    for key in ("baseline", "structural", "combined"):
        row = first[key]
        assert row["physical_exchanges"] == 57
        assert row["pairs"] == 12
        assert row["background_exchanges"] == 42
        assert row["unknown_targets"] == 3
        assert row["paired_violation_review_recall"] == row["paired_benign_review_rate"]
        assert row["marked_exchanges"] == (
            row["paired_targets_marked"]
            + row["background_marked"]
            + row["unknown_targets_marked"]
        )
    for trace in first["traces"]:
        for row in trace["rows"]:
            assert row["combined"] == (row["baseline"] or row["structural"])
    accounting = first["structural_accounting"]
    assert (
        accounting["assessed"] + accounting["unassessed"] + accounting["non_read"] == 57
    )
    assert accounting["assessed"] == (
        first["structural"]["marked_exchanges"]
        + accounting["ambiguous"]
        + accounting["no_match"]
        + accounting["omitted"]
    )
