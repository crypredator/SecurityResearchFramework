"""Independent source-integration acceptance; synthetic records and inventory."""

import hashlib
import json
import socket
from copy import deepcopy

import pytest

from srf.knowledge import (
    AdvisoryError,
    CpeApplicability,
    CpeAsset,
    CpeInventory,
    CpeVersionScheme,
    Outcome,
    Reason,
    SoftwareIdentity,
    SourceIssue,
    SourceKind,
    evaluate,
    evaluate_advisory_cpe,
    parse_cve,
    parse_cve_cpe_sources,
    parse_nvd_cpe_sources,
)

CVE = "CVE-2099-12345"
ORG = "00000000-0000-4000-9000-000000000001"
ORG2 = "00000000-0000-4000-9000-000000000002"
APP = "cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*"
APP_VERSION = "cpe:2.3:a:example:widget:1.5.0:*:*:*:*:*:*:*"
OS = "cpe:2.3:o:example:os:*:*:*:*:*:*:*:*"
OS_VERSION = "cpe:2.3:o:example:os:3.0.0:*:*:*:*:*:*:*"
INVENTORY = CpeInventory(
    (CpeAsset(APP_VERSION, CpeVersionScheme.SEMVER), CpeAsset(OS_VERSION)), True
)


def leaf(criteria=APP, vulnerable=True, **kwargs):
    return {"criteria": criteria, "vulnerable": vulnerable, **kwargs}


def tree(*leaves):
    return [{"nodes": [{"operator": "AND", "cpeMatch": list(leaves)}]}]


def record(*, configurations=None, status="PUBLISHED", version="5.2"):
    cna = {
        "providerMetadata": {"orgId": ORG},
        "affected": [
            {"vendor": "example", "product": "widget", "defaultStatus": "affected"}
        ],
        "descriptions": [{"lang": "en", "value": "ignored free text"}],
    }
    if configurations is not None:
        cna["cpeApplicability"] = configurations
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": version,
        "cveMetadata": {"cveId": CVE, "state": status},
        "containers": {"cna": cna},
    }


def raw(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


def nvd(*, configurations=None, status="Analyzed", identifier=CVE):
    cve = {"id": identifier}
    if status is not None:
        cve["vulnStatus"] = status
    if configurations is not None:
        cve["configurations"] = configurations
    return {"format": "NVD_CVE", "version": "2.0", "vulnerabilities": [{"cve": cve}]}


def parsed(configurations):
    return parse_cve_cpe_sources(raw(record(configurations=configurations))).sources[0]


def test_cve_normalized_advisory_gate_and_source_only_result():
    payload = raw(
        record(
            configurations=tree(
                leaf(versionStartIncluding="1.0.0", versionEndExcluding="2.0.0"),
                leaf(OS, False),
            )
        )
    )
    result = parse_cve_cpe_sources(payload)
    advisory = parse_cve(payload)
    assert result == advisory.cpe_sources
    assert result.digest == hashlib.sha256(payload).hexdigest()
    assert result.source_authenticated is False
    source = result.sources[0]
    assert source.kind is SourceKind.CNA
    assert source.provider_org_id == ORG
    assert source.source_authenticated is False
    assert source.issue is None
    status = evaluate(
        advisory, SoftwareIdentity(vendor="example", product="widget", version="1.5.0")
    )
    assert status.outcome is Outcome.UNKNOWN
    assert status.reason is Reason.CPE_CONTEXT_REQUIRED
    outcome = evaluate_advisory_cpe(source, INVENTORY)
    assert outcome.status is CpeApplicability.APPLICABLE
    assert outcome.advisory_match_only and not outcome.source_authenticated
    assert outcome.proof.vulnerable_assets == (0,)
    assert outcome.proof.environmental_assets == (1,)
    assert outcome.digest == result.digest
    assert "ignored free text" not in advisory.model_dump_json()
    assert "cpeApplicability" not in advisory.model_dump_json()


def test_cna_and_multiple_adps_are_independent_even_when_disagreeing():
    obj = record(configurations=tree(leaf()))
    obj["containers"]["adp"] = [
        {
            "providerMetadata": {"orgId": ORG2},
            "cpeApplicability": tree(leaf("cpe:2.3:a:example:other:*:*:*:*:*:*:*:*")),
        },
        {"cpeApplicability": tree(leaf(OS, False))},
    ]
    sources = parse_cve_cpe_sources(raw(obj)).sources
    assert [(s.kind, s.source_index, s.provider_org_id) for s in sources] == [
        (SourceKind.CNA, 0, ORG),
        (SourceKind.ADP, 0, ORG2),
        (SourceKind.ADP, 1, None),
    ]
    assert [evaluate_advisory_cpe(s, INVENTORY).status for s in sources] == [
        CpeApplicability.APPLICABLE,
        CpeApplicability.NOT_APPLICABLE,
        CpeApplicability.UNKNOWN,
    ]


def test_prose_configurations_are_not_treated_as_a_cpe_tree():
    obj = record()
    obj["containers"]["cna"]["configurations"] = [{"lang": "en", "value": "ignore"}]
    payload = raw(obj)
    assert not parse_cve_cpe_sources(payload).sources
    assert parse_cve(payload).cpe_sources is None
    assert (
        evaluate(
            parse_cve(payload),
            SoftwareIdentity(vendor="example", product="widget", version="1.5.0"),
        ).outcome
        is Outcome.UNKNOWN
    )


@pytest.mark.parametrize(
    ("status", "version"),
    [
        ("REJECTED", "5.2"),
        ("RESERVED", "5.2"),
        ("PUBLISHED", "5.1.0"),
    ],
)
def test_cve_ineligible_state_and_schema_abstain(status, version):
    obj = record(configurations=tree(leaf()), status=status, version=version)
    source = parse_cve_cpe_sources(raw(obj)).sources[0]
    assert source.issue is SourceIssue.SOURCE_STATE
    assert not source.configurations
    assert evaluate_advisory_cpe(source, INVENTORY).status is CpeApplicability.UNKNOWN


@pytest.mark.parametrize(
    "configurations",
    [
        [],
        {},
        [{"nodes": []}],
        [{"nodes": [{"operator": "AND", "cpeMatch": []}]}],
        [{"operator": "XOR", "nodes": [{"operator": "AND", "cpeMatch": [leaf()]}]}],
        [{"negate": 1, "nodes": [{"operator": "AND", "cpeMatch": [leaf()]}]}],
        [{"nodes": [{"operator": "AND", "children": [], "cpeMatch": [leaf()]}]}],
        tree({"criteria": APP}),
        tree(leaf(vulnerable=1)),
        tree(leaf(criteria="bad-cpe")),
        tree(leaf(matchCriteriaId="not-a-uuid")),
        tree(leaf(versionEndIncluding=None)),
        tree(leaf(versionEndIncluding="x" * 1025)),
        tree(leaf(versionEndIncluding=" 2.0")),
        tree(leaf(extraCondition=True)),
        tree(*([leaf()] * 129)),
        tree(leaf()) * 65,
    ],
)
def test_malformed_tree_is_retained_as_unknown_not_flattened(configurations):
    source = parsed(configurations)
    assert source.issue is SourceIssue.INVALID_TREE
    assert not source.configurations
    result = evaluate_advisory_cpe(source, INVENTORY)
    assert result.status is CpeApplicability.UNKNOWN
    assert result.reasons == ("INVALID_SOURCE_TREE",)
    assert result.proof is None


def test_valid_match_uuid_is_validated_not_used_as_evidence():
    source = parsed(tree(leaf(matchCriteriaId=ORG2)))
    assert source.issue is None
    assert ORG2 not in source.model_dump_json()
    assert (
        evaluate_advisory_cpe(source, INVENTORY).status is CpeApplicability.APPLICABLE
    )


def test_invalid_provider_uuid_is_unknown():
    obj = record(configurations=tree(leaf()))
    obj["containers"]["cna"]["providerMetadata"]["orgId"] = "private-invalid-input"
    source = parse_cve_cpe_sources(raw(obj)).sources[0]
    assert source.issue is SourceIssue.INVALID_TREE
    assert "private-invalid-input" not in source.model_dump_json()


def test_unknown_source_fields_do_not_poison_other_provider():
    obj = record(configurations=tree(leaf()))
    obj["containers"]["cna"]["futureConstraint"] = True
    obj["containers"]["adp"] = [{"cpeApplicability": tree(leaf())}]
    cna, adp = parse_cve_cpe_sources(raw(obj)).sources
    assert cna.issue is SourceIssue.UNKNOWN_FIELDS
    assert evaluate_advisory_cpe(adp, INVENTORY).status is CpeApplicability.APPLICABLE
    obj["futureRoot"] = True
    assert all(
        s.issue is SourceIssue.UNKNOWN_FIELDS
        for s in parse_cve_cpe_sources(raw(obj)).sources
    )


@pytest.mark.parametrize(
    "status",
    [
        "Awaiting Analysis",
        "Undergoing Analysis",
        "Deferred",
        "Rejected",
        "Modified",
        None,
    ],
)
def test_nvd_not_analyzed_abstains(status):
    source = parse_nvd_cpe_sources(
        raw(nvd(configurations=tree(leaf()), status=status)), CVE
    ).sources[0]
    assert source.issue is SourceIssue.SOURCE_STATE
    assert evaluate_advisory_cpe(source, INVENTORY).status is CpeApplicability.UNKNOWN


def test_nvd_selection_and_proof_metadata():
    obj = nvd(configurations=tree(leaf(versionEndExcluding="2.0.0")))
    obj["vulnerabilities"].insert(
        0, {"cve": {"id": "CVE-2099-12346", "vulnStatus": "Analyzed"}}
    )
    payload = raw(obj)
    result = parse_nvd_cpe_sources(
        payload, CVE, expected_digest=hashlib.sha256(payload).hexdigest()
    )
    source = result.sources[0]
    assert source.kind is SourceKind.NVD and source.cve_id == CVE
    assert source.issue is None
    proof = evaluate_advisory_cpe(source, INVENTORY)
    assert proof.status is CpeApplicability.APPLICABLE
    assert proof.proof.vulnerable_assets == (0,)
    with pytest.raises(AdvisoryError, match="cve_selection_failed"):
        parse_nvd_cpe_sources(payload, "CVE-2099-12347")
    obj["vulnerabilities"].append(deepcopy(obj["vulnerabilities"][-1]))
    with pytest.raises(AdvisoryError, match="cve_selection_failed"):
        parse_nvd_cpe_sources(raw(obj), CVE)


def test_nvd_missing_configuration_and_unknown_record_fields():
    source = parse_nvd_cpe_sources(raw(nvd()), CVE).sources[0]
    assert source.issue is SourceIssue.NO_CONFIGURATION
    obj = nvd(configurations=tree(leaf()))
    obj["vulnerabilities"][0]["cve"]["futureConstraint"] = {}
    source = parse_nvd_cpe_sources(raw(obj), CVE).sources[0]
    assert source.issue is SourceIssue.UNKNOWN_FIELDS


@pytest.mark.parametrize(
    "bad",
    [
        b"{}",
        b'{"a":1,"a":2}',
        b'{"a":NaN}',
        b"\xff",
        b"[" * 70 + b"]" * 70,
        b"x" * ((8 << 20) + 1),
    ],
)
def test_public_parsers_reject_invalid_or_unbounded_json(bad):
    for parser in (
        parse_cve_cpe_sources,
        lambda data: parse_nvd_cpe_sources(data, CVE),
    ):
        with pytest.raises(AdvisoryError):
            parser(bad)


def test_digest_pin_and_nvd_format():
    payload = raw(record(configurations=tree(leaf())))
    with pytest.raises(AdvisoryError, match="digest_mismatch"):
        parse_cve_cpe_sources(payload, expected_digest="0" * 64)
    obj = nvd()
    obj["version"] = "1.1"
    with pytest.raises(AdvisoryError):
        parse_nvd_cpe_sources(raw(obj), CVE)


def test_total_node_and_leaf_limits():
    one_node = {"operator": "AND", "cpeMatch": [leaf()]}
    assert (
        parsed([{"nodes": [one_node] * 256}, {"nodes": [one_node]}]).issue
        is SourceIssue.INVALID_TREE
    )
    many_leaves = {"operator": "OR", "cpeMatch": [leaf()] * 128}
    assert parsed([{"nodes": [many_leaves] * 5}]).issue is SourceIssue.INVALID_TREE


def test_normalization_and_evaluation_do_not_need_files_or_network(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("unexpected external access")

    payload = raw(record(configurations=tree(leaf())))
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    advisory = parse_cve(payload)
    result = evaluate_advisory_cpe(advisory.cpe_sources.sources[0], INVENTORY)
    assert result.status is CpeApplicability.APPLICABLE


@pytest.mark.parametrize("affected_status", ["affected", "unaffected", "unknown"])
def test_nvd_additional_affected_data_preserves_only_cpe_statement_proof(
    affected_status,
):
    obj = nvd(configurations=tree(leaf(versionEndExcluding="2.0.0")))
    obj["vulnerabilities"][0]["cve"]["affected"] = [
        {
            "source": "synthetic@example.invalid",
            "affectedData": [
                {
                    "vendor": "example",
                    "product": "widget",
                    "versions": [{"version": "1.5.0", "status": affected_status}],
                }
            ],
        }
    ]
    source = parse_nvd_cpe_sources(raw(obj), CVE).sources[0]
    assert source.issue is None
    assert source.additional_affected_present
    result = evaluate_advisory_cpe(source, INVENTORY)
    assert result.status is CpeApplicability.UNKNOWN
    assert result.proof.status is CpeApplicability.APPLICABLE
    assert result.proof.vulnerable_assets == (0,)
    assert result.proof_scope == "CPE_STATEMENT_ONLY"
    assert result.additional_affected_present
    assert result.reasons[0] == "NVD_AFFECTED_NOT_EVALUATED"
    assert "synthetic@example.invalid" not in source.model_dump_json()
    assert "affectedData" not in source.model_dump_json()


def test_nvd_affected_presence_does_not_override_source_state_or_unknown_fields():
    obj = nvd(configurations=tree(leaf()), status="Modified")
    cve = obj["vulnerabilities"][0]["cve"]
    cve["affected"] = []
    result = evaluate_advisory_cpe(
        parse_nvd_cpe_sources(raw(obj), CVE).sources[0], INVENTORY
    )
    assert result.status is CpeApplicability.UNKNOWN
    assert result.proof is None
    assert "SOURCE_STATE" in result.reasons
    cve["vulnStatus"] = "Analyzed"
    cve["futureConstraint"] = True
    result = evaluate_advisory_cpe(
        parse_nvd_cpe_sources(raw(obj), CVE).sources[0], INVENTORY
    )
    assert result.proof is None
    assert "UNKNOWN_SOURCE_FIELDS" in result.reasons


@pytest.mark.parametrize(
    "affected", [None, {}, [None], [{}], [{"source": "x", "affectedData": {}}]]
)
def test_malformed_nvd_affected_envelope_is_rejected(affected):
    obj = nvd(configurations=tree(leaf()))
    obj["vulnerabilities"][0]["cve"]["affected"] = affected
    with pytest.raises(AdvisoryError):
        parse_nvd_cpe_sources(raw(obj), CVE)


def test_nvd_additional_affected_never_claims_definitive_absence():
    obj = nvd(configurations=tree(leaf()))
    obj["vulnerabilities"][0]["cve"]["affected"] = []
    source = parse_nvd_cpe_sources(raw(obj), CVE).sources[0]
    result = evaluate_advisory_cpe(source, CpeInventory((), True))
    assert result.status is CpeApplicability.UNKNOWN
    assert result.proof.status is CpeApplicability.NOT_APPLICABLE
