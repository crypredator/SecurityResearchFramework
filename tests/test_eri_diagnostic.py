"""Additional self-authored ERI diagnostic, not independent validation."""

import json
from itertools import product

import pytest

from srf.integrations.local_contract_workflow import ReplayStatus
from srf.integrations.local_review_packet import (
    build_packet,
    packet_result,
    replay_packet,
)


def _json(value):
    return json.dumps(value, ensure_ascii=True).encode("ascii")


PC = _json(
    [
        {
            "name": "sample",
            "kind": "function",
            "docstring": False,
            "return_annotation": True,
        }
    ]
)
TC = _json([{"path": ["section", "quantity"], "equals": 12}])

# Freeze expected individual statuses before invoking the implementation.
SOURCE_CASES = [
    (b"def sample() -> int: return 12", PC, "match"),
    (b"def sample(): return 12", PC, "mismatch"),
    (b"if True:\n    def sample() -> int: return 12", PC, "not_declared"),
    (b"def sample() -> int: return 12\ndef sample(): return 13", PC, "ambiguous"),
    (b"# no declared requirements", b"[]", None),
]
CONFIG_CASES = [
    (b"[section]\nquantity=12", TC, "match"),
    (b"[section]\nquantity=13", TC, "value_mismatch"),
    (b"[section]\nquantity=true", TC, "type_mismatch"),
    (b"[section]\nother=12", TC, "not_declared"),
    (b"section=12", TC, "path_blocked"),
    (b"# no declared requirements", b"[]", None),
]

# Explicit expectation matrix: source rows x configuration columns.
EXPECTED = [
    [
        "declared_match",
        "review_required",
        "review_required",
        "review_required",
        "review_required",
        "incomplete_contracts",
    ],
    ["review_required"] * 6,
    ["review_required"] * 6,
    ["review_required"] * 6,
    [
        "incomplete_contracts",
        "review_required",
        "review_required",
        "review_required",
        "review_required",
        "no_requirements",
    ],
]


@pytest.mark.parametrize(("i", "j"), list(product(range(5), range(6))))
def test_cross_product(i, j):
    source, pc, source_status = SOURCE_CASES[i]
    config, tc, config_status = CONFIG_CASES[j]
    review = build_packet(source, pc, config, tc)
    result = packet_result(review, details=True)
    assert result["disposition"] == EXPECTED[i][j]
    observed = [
        (row["material_role"], row["status"]) for row in result["local_observations"]
    ]
    expected = []
    if source_status is not None:
        expected.append(("python", source_status))
    if config_status is not None:
        expected.append(("toml", config_status))
    assert observed == expected


def test_reordered_requirements_preserve_local_reference_order():
    source = b"def sample() -> int: return 12\ndef other(): return 1"
    values = json.loads(PC)
    values.append(
        {
            "name": "other",
            "kind": "function",
            "docstring": False,
            "return_annotation": True,
        }
    )
    original = _json(values)
    reordered = _json(values[::-1])
    config = b"[section]\nquantity=12"
    packet = build_packet(source, original, config, TC)
    first = packet_result(packet, details=True)["local_observations"]
    second = packet_result(build_packet(source, reordered, config, TC), details=True)[
        "local_observations"
    ]
    assert [row["status"] for row in first[:2]] == ["match", "mismatch"]
    assert [row["status"] for row in second[:2]] == ["mismatch", "match"]
    assert replay_packet(packet, source, reordered, config, TC).python is (
        ReplayStatus.INPUT_MISMATCH
    )


def test_equivalent_declarations_are_not_identical_evidence():
    source = b"def sample() -> int: return 12"
    config = b"[section]\nquantity=12"
    packet = build_packet(source, PC, config, TC)
    rewritten = config + b"\n# formatting only"
    fresh = build_packet(source, PC, rewritten, TC)
    assert packet_result(packet) == packet_result(fresh)
    assert packet.toml_review.config_receipt != fresh.toml_review.config_receipt
    assert replay_packet(packet, source, PC, rewritten, TC).toml is (
        ReplayStatus.INPUT_MISMATCH
    )


def test_match_is_not_runtime_behavior():
    source = b"def sample() -> int: return 12\nsample = None"
    config = b"[section]\nquantity=12"
    result = packet_result(build_packet(source, PC, config, TC))
    assert result["disposition"] == "declared_match"
    assert "runtime behavior or security conclusion" in result["limitations"]
    assert "verified" not in result
