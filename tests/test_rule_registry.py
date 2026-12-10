"""Independent acceptance of the inert rule registry; synthetic metadata only."""

import json

import pytest
from pydantic import ValidationError

from srf.engines.guided_verification import _RULES
from srf.knowledge import (
    RuleRegistry,
    RuleRegistryError,
    descriptor_digest,
)
from srf.knowledge.rule_registry import MAX_BATCH, MAX_IMPORT_BYTES


def descriptor(rule_id="local.example.v1", revision=1, **fields):
    return {
        "rule_id": rule_id,
        "revision": revision,
        "title": "Synthetic rule",
        "family": "business_logic",
        **fields,
    }


def bundle(*descriptors):
    return json.dumps(
        {
            "schema_version": "srf-rule-bundle.v1",
            "rules": descriptors,
        }
    ).encode()


def test_builtin_registry_exactly_covers_existing_guided_catalog():
    records = RuleRegistry().records()
    assert len(records) == 7
    assert {r.native_rule_id for r in records} == set(_RULES)
    for record in records:
        d = record.descriptor
        native = _RULES[d.rule_id]
        assert d.revision == 2
        assert d.method == native.method
        assert d.exchange_count == native.members
        assert d.security_property == native.policy
        assert record.digest == descriptor_digest(d)
        assert record.review == "reviewed_builtin"
        assert record.provenance == "compiled_native_catalog"
        assert record.dispatch_enabled is False
        assert d.capability == "existing_evidence_gate"
        assert "accepted_independent_context" in d.requirements
        assert "explicit_analyst_assessment" not in d.requirements
        assert d.post_readiness_gates == ("explicit_analyst_assessment",)


def test_builtin_digest_deterministic_and_metadata_immutable():
    left, right = RuleRegistry(), RuleRegistry()
    assert left.records() == right.records()
    r = left.records()[0]
    with pytest.raises(ValidationError):
        r.review = "unreviewed"
    with pytest.raises(ValidationError):
        r.descriptor.revision = 2
    assert left.lookup(r.descriptor.rule_id, r.descriptor.revision) == r
    assert left.latest(r.descriptor.rule_id) == r


def test_import_is_inert_even_with_matching_evidence_labels():
    r = RuleRegistry()
    (rec,) = r.import_bundle(
        bundle(
            descriptor(
                security_property="owner_only_read",
                requirements=["source_binding", "subject_binding"],
                alternatives=["authorized_owner"],
                cwes=["CWE-639"],
                owasp=["API1:2023"],
            )
        )
    )
    assert rec.review == "unreviewed"
    assert rec.provenance == "local_unreviewed_import"
    assert rec.native_rule_id is None
    assert not rec.dispatch_enabled
    assert rec.descriptor.capability == "metadata_only"
    assert rec.digest == descriptor_digest(rec.descriptor)
    assert r.lookup("local.example.v1", 1) == rec


@pytest.mark.parametrize(
    "record", RuleRegistry().records(), ids=lambda r: r.descriptor.rule_id
)
def test_reserved_ids_cannot_be_imported_even_as_metadata(record):
    r = RuleRegistry()
    for rule_id in (record.descriptor.rule_id, record.descriptor.rule_id.upper()):
        for revision in (1, 2):
            with pytest.raises(RuleRegistryError, match="^reserved_rule_id$"):
                r.import_bundle(bundle(descriptor(rule_id, revision)))
    assert r.records() == RuleRegistry().records()


def test_exact_builtin_descriptor_copy_cannot_confer_review():
    r = RuleRegistry()
    record = r.records()[0]
    with pytest.raises(RuleRegistryError, match="^reserved_rule_id$"):
        r.import_bundle(bundle(record.descriptor.model_dump(mode="json")))


@pytest.mark.parametrize(
    "field,value",
    [
        ("review", "reviewed_builtin"),
        ("provenance", "compiled_native_catalog"),
        ("native_rule_id", "I01.owner-only-read.v1"),
        ("dispatch_enabled", True),
        ("digest", "0" * 64),
        ("approved", True),
        ("code", "print(1)"),
        ("predicate", "arbitrary"),
        ("url", "https://example.invalid"),
        ("capability", "finding"),
        ("schema_version", "other"),
        ("rule_id", "bad id"),
        ("title", "invalid\ntext"),
        ("title", "a" * 121),
        ("family", "unknown"),
        ("security_property", "arbitrary"),
        ("revision", True),
        ("revision", "1"),
        ("revision", 0),
        ("revision", 2**31),
        ("exchange_count", True),
        ("exchange_count", 1.0),
        ("method", "POST"),
        ("requirements", ["unknown"]),
        ("requirements", ["source_binding", "source_binding"]),
        ("requirements", "source_binding"),
        ("alternatives", ["unknown"]),
        ("abstentions", ["unknown"]),
        ("cwes", ["CWE-0"]),
        ("owasp", ["API11:2023"]),
    ],
)
def test_invalid_or_authority_bearing_descriptor_fields(field, value):
    r = RuleRegistry()
    with pytest.raises(RuleRegistryError, match="^invalid_descriptor$"):
        r.import_bundle(bundle({**descriptor(), field: value}))
    assert r.records() == RuleRegistry().records()


def test_native_capability_not_importable():
    r = RuleRegistry()
    with pytest.raises(RuleRegistryError, match="^untrusted_capability$"):
        r.import_bundle(bundle(descriptor(capability="existing_evidence_gate")))


def test_canonical_set_order_and_json_whitespace_do_not_change_digest():
    r = RuleRegistry()
    (first,) = r.import_bundle(
        bundle(
            descriptor(
                requirements=["subject_binding", "source_binding"],
                cwes=["CWE-863", "CWE-639"],
            )
        )
    )
    obj = descriptor(
        requirements=["source_binding", "subject_binding"], cwes=["CWE-639", "CWE-863"]
    )
    raw = json.dumps(
        {"rules": [obj], "schema_version": "srf-rule-bundle.v1"},
        indent=2,
        sort_keys=True,
    ).encode()
    (second,) = r.import_bundle(raw)
    assert first == second
    assert len(r.records()) == 8


def test_revision_history_no_conflicts_or_silent_rollback():
    r = RuleRegistry()
    one, two = r.import_bundle(bundle(descriptor(revision=3), descriptor()))
    assert one.descriptor.revision == 1
    assert two.descriptor.revision == 3
    assert r.latest("local.example.v1") == two
    assert r.lookup("local.example.v1", 1) == one
    assert one.digest != two.digest
    assert r.import_bundle(bundle(descriptor())) == (one,)
    with pytest.raises(RuleRegistryError, match="^revision_rollback$"):
        r.import_bundle(bundle(descriptor(revision=2)))
    with pytest.raises(RuleRegistryError, match="^revision_conflict$"):
        r.import_bundle(bundle(descriptor(title="Changed metadata")))
    assert r.lookup("local.example.v1", 2) is None


def test_conflicting_batch_is_atomic():
    r = RuleRegistry()
    baseline = r.records()
    with pytest.raises(RuleRegistryError, match="^revision_conflict$"):
        r.import_bundle(
            bundle(
                descriptor("local.a"),
                descriptor("local.z"),
                descriptor("local.z", title="Conflicting"),
            )
        )
    assert r.records() == baseline
    with pytest.raises(RuleRegistryError, match="^untrusted_capability$"):
        r.import_bundle(
            bundle(
                descriptor("local.a"),
                descriptor("local.z", capability="existing_evidence_gate"),
            )
        )
    assert r.records() == baseline


def test_duplicate_exact_revision_is_idempotent():
    r = RuleRegistry()
    a, b = r.import_bundle(bundle(descriptor(), descriptor()))
    assert a == b
    assert len(r.records()) == 8


@pytest.mark.parametrize(
    "raw,code",
    [
        (None, "invalid_input"),
        ("{}", "invalid_input"),
        (b"x" * (MAX_IMPORT_BYTES + 1), "input_limit"),
        (b"{}", "invalid_bundle"),
        (b'{"schema_version":"srf-rule-bundle.v1","rules":[]}', "invalid_bundle"),
        (b'{"schema_version":"wrong","rules":[{}]}', "invalid_bundle"),
        (
            b'{"schema_version":"srf-rule-bundle.v1","rules":[{}],"extra":true}',
            "invalid_bundle",
        ),
        (b'{"schema_version":"srf-rule-bundle.v1","rules":{}}', "invalid_bundle"),
        (b'{"rules":[],"rules":[]}', "duplicate_json_key"),
        (
            b'{"schema_version":"srf-rule-bundle.v1","rules":[{"title":"x","title":"y"}]}',
            "duplicate_json_key",
        ),
        (
            b'{"schema_version":"srf-rule-bundle.v1","rules":[{"revision":NaN}]}',
            "invalid_json",
        ),
        (
            b'{"schema_version":"srf-rule-bundle.v1","rules":[{"revision":Infinity}]}',
            "invalid_json",
        ),
        (b"\xff", "invalid_descriptor"),
        (b"{" * 2000, "invalid_descriptor"),
        (
            bundle(*[descriptor(f"local.{i}") for i in range(MAX_BATCH + 1)]),
            "invalid_bundle",
        ),
    ],
)
def test_bounded_decoder(raw, code):
    r = RuleRegistry()
    with pytest.raises(RuleRegistryError, match=f"^{code}$"):
        r.import_bundle(raw)
    assert len(r.records()) == 7


def test_total_registry_limit_and_rollback_at_limit(monkeypatch):
    monkeypatch.setattr("srf.knowledge.rule_registry.MAX_REVISIONS", 9)
    r = RuleRegistry()
    r.import_bundle(bundle(descriptor("local.a")))
    before = r.records()
    with pytest.raises(RuleRegistryError, match="^registry_limit$"):
        r.import_bundle(bundle(descriptor("local.b"), descriptor("local.c")))
    assert r.records() == before
    r.import_bundle(bundle(descriptor("local.b")))
    assert len(r.records()) == 9
    assert r.import_bundle(bundle(descriptor("local.a")))
    with pytest.raises(RuleRegistryError, match="^registry_limit$"):
        r.import_bundle(bundle(descriptor("local.a", 2)))


def test_exact_lookup_and_deterministic_order():
    r = RuleRegistry()
    r.import_bundle(bundle(descriptor("local.z"), descriptor("local.a", 2)))
    keys = [(x.descriptor.rule_id, x.descriptor.revision) for x in r.records()]
    assert keys == sorted(keys)
    assert r.lookup("LOCAL.A", 2) is None
    assert r.lookup("local.a", True) is None
    assert r.lookup([], 2) is None
    assert r.latest([]) is None
    assert r.latest("missing") is None


def test_digest_rejects_non_descriptor():
    with pytest.raises(RuleRegistryError, match="^invalid_descriptor$"):
        descriptor_digest({})


def test_no_io_or_native_dispatch_on_import(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("unexpected external action")

    monkeypatch.setattr("builtins.open", forbidden)
    monkeypatch.setattr("socket.socket", forbidden)
    monkeypatch.setattr("subprocess.Popen", forbidden)
    monkeypatch.setattr(
        "srf.engines.evidence_decision.evaluate_owner_only_read", forbidden
    )
    r = RuleRegistry()
    result = r.import_bundle(bundle(descriptor()))
    assert result[0].dispatch_enabled is False


def test_error_message_does_not_echo_input():
    with pytest.raises(RuleRegistryError) as exc:
        RuleRegistry().import_bundle(bundle(descriptor(title="invalid secret\nmarker")))
    assert str(exc.value) == "invalid_descriptor"
