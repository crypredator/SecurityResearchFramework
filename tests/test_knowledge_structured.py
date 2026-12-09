"""Synthetic-only tests for structured advisory parsing and applicability."""

import builtins
import hashlib
import json
import socket
from pathlib import Path

import pytest

from srf.knowledge import (
    AdvisoryError,
    Outcome,
    SoftwareIdentity,
    evaluate,
    parse_cve,
    parse_ghsa,
)
from srf.knowledge.structured import MAX_BYTES


def cve_record(
    *,
    version_type="semver",
    lower="1.0.0",
    upper="2.0.0",
    upper_inclusive=False,
    status="affected",
    changes=None,
    default_status="unaffected",
    product="default",
    data_version="5.2.0",
    state="PUBLISHED",
):
    if product == "default":
        affected = {
            "vendor": "Example Vendor",
            "product": "Example Product",
            "packageURL": "pkg:npm/example-product",
            "versions": [
                {
                    "version": lower,
                    "versionType": version_type,
                    ("lessThanOrEqual" if upper_inclusive else "lessThan"): upper,
                    "status": status,
                    **({"changes": changes} if changes is not None else {}),
                }
            ],
            "defaultStatus": default_status,
        }
    else:
        affected = product
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": data_version,
        "cveMetadata": {
            "cveId": "CVE-2025-12345",
            "state": state,
            "datePublished": "2025-01-01T00:00:00Z",
            "dateUpdated": "2025-01-02T00:00:00Z",
        },
        "containers": {
            "cna": {
                "affected": [affected] if affected is not None else [],
                "problemTypes": [
                    {
                        "descriptions": [
                            {
                                "lang": "en",
                                "description": "synthetic",
                                "cweId": "CWE-79",
                            },
                            {
                                "lang": "en",
                                "description": "other",
                                "cweId": "CWE-Other",
                            },
                        ]
                    }
                ],
            }
        },
    }


def raw(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def cve_identity(version, **kwargs):
    return SoftwareIdentity(
        vendor="Example Vendor",
        product="Example Product",
        version=version,
        **kwargs,
    )


def ghsa_record(
    *,
    ecosystem="npm",
    package="@scope/widget",
    vulnerable_range=">=1.0.0, <2.0.0",
    first_patched="2.0.0",
    kind="reviewed",
    withdrawn_at=None,
    include_withdrawn=True,
):
    result = {
        "ghsa_id": "GHSA-2345-6789-cfgh",
        "cve_id": "CVE-2025-12345",
        "type": kind,
        "published_at": "2025-01-01T00:00:00Z",
        "updated_at": "2025-01-02T00:00:00Z",
        "vulnerabilities": [
            {
                "package": {"ecosystem": ecosystem, "name": package},
                "vulnerable_version_range": vulnerable_range,
                "first_patched_version": first_patched,
            }
        ],
        "cwes": [{"cwe_id": "CWE-79"}],
    }
    if include_withdrawn:
        result["withdrawn_at"] = withdrawn_at
    return result


def ghsa_identity(version, *, ecosystem="npm", package="@scope/widget", **kwargs):
    return SoftwareIdentity(
        ecosystem=ecosystem, package_name=package, version=version, **kwargs
    )


def test_cve_semver_range_changes_are_inclusive_and_default_status_applies():
    advisory = parse_cve(
        raw(
            cve_record(
                changes=[
                    {"at": "1.5.0", "status": "unaffected"},
                ]
            )
        )
    )
    affected = evaluate(advisory, cve_identity("1.4.9"))
    changed = evaluate(advisory, cve_identity("1.5.0"))
    upper = evaluate(advisory, cve_identity("2.0.0"))
    assert affected.outcome is Outcome.AFFECTED
    assert affected.advisory_match_only is True
    assert changed.outcome is Outcome.UNAFFECTED
    assert changed.change_index == 0
    assert upper.outcome is Outcome.UNAFFECTED
    assert advisory.source_authenticated is False
    assert advisory.cwes == ("CWE-79",)


def test_cve_less_than_or_equal_includes_upper_boundary():
    advisory = parse_cve(raw(cve_record(upper="2.0.0", upper_inclusive=True)))
    assert evaluate(advisory, cve_identity("2.0.0")).outcome is Outcome.AFFECTED
    assert evaluate(advisory, cve_identity("2.0.1")).outcome is Outcome.UNAFFECTED


def test_cve_exact_rule_without_version_type_is_literal():
    product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [{"version": "release-1", "status": "affected"}],
    }
    advisory = parse_cve(raw(cve_record(product=product)))
    assert evaluate(advisory, cve_identity("release-1")).outcome is Outcome.AFFECTED
    assert (
        evaluate(advisory, cve_identity("release-1+build")).outcome is Outcome.UNKNOWN
    )


def test_cve_semver_prerelease_order_and_build_metadata():
    product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "1.0.0-alpha.2",
                "versionType": "semver",
                "lessThan": "1.0.0",
                "status": "affected",
            }
        ],
        "defaultStatus": "unaffected",
    }
    advisory = parse_cve(raw(cve_record(product=product)))
    assert (
        evaluate(advisory, cve_identity("1.0.0-alpha.10")).outcome is Outcome.AFFECTED
    )
    assert (
        evaluate(advisory, cve_identity("1.0.0-alpha.1")).outcome is Outcome.UNAFFECTED
    )
    broad = parse_cve(raw(cve_record()))
    assert evaluate(broad, cve_identity("1.2.3+build.7")).outcome is Outcome.AFFECTED
    assert evaluate(broad, cve_identity("1.2.3-01")).outcome is Outcome.UNKNOWN


def test_cve_pep440_epoch_prerelease_post_dev_and_local_versions():
    advisory = parse_cve(
        raw(
            cve_record(
                version_type="python",
                lower="1!1.0.dev0",
                upper="2!0.0",
            )
        )
    )
    assert evaluate(advisory, cve_identity("1!1.0rc1")).outcome is Outcome.AFFECTED
    assert (
        evaluate(advisory, cve_identity("1!1.0.post1+vendor.2")).outcome
        is Outcome.AFFECTED
    )
    assert evaluate(advisory, cve_identity("2!0.0")).outcome is Outcome.UNAFFECTED
    assert evaluate(advisory, cve_identity("not-a-version")).outcome is Outcome.UNKNOWN


def test_cve_unsupported_schemes_and_open_range_changes_are_unknown():
    unsupported = parse_cve(raw(cve_record(version_type="maven")))
    assert evaluate(unsupported, cve_identity("1.2.3")).outcome is Outcome.UNKNOWN

    open_product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "1.0.0",
                "versionType": "semver",
                "status": "affected",
                "changes": [{"at": "1.5.0", "status": "unaffected"}],
            }
        ],
    }
    open_advisory = parse_cve(raw(cve_record(product=open_product)))
    assert evaluate(open_advisory, cve_identity("1.6.0")).outcome is Outcome.UNKNOWN


def test_cve_ambiguous_overlapping_ranges_are_unknown():
    product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "1.0.0",
                "versionType": "semver",
                "lessThan": "2.0.0",
                "status": "affected",
            },
            {
                "version": "1.5.0",
                "versionType": "semver",
                "lessThan": "2.5.0",
                "status": "unaffected",
            },
        ],
    }
    advisory = parse_cve(raw(cve_record(product=product)))
    assert evaluate(advisory, cve_identity("1.7.0")).outcome is Outcome.UNKNOWN


def test_cve_collection_url_and_package_name_are_exact_identity():
    product = {
        "collectionURL": "https://registry.example.invalid",
        "packageName": "widget",
        "versions": [
            {
                "version": "1.0.0",
                "versionType": "semver",
                "lessThan": "2.0.0",
                "status": "affected",
            }
        ],
    }
    advisory = parse_cve(raw(cve_record(product=product, data_version="5.1.0")))
    assert (
        evaluate(
            advisory,
            SoftwareIdentity(
                collection_url="https://registry.example.invalid",
                package_name="widget",
                version="1.5.0",
            ),
        ).outcome
        is Outcome.AFFECTED
    )
    assert (
        evaluate(
            advisory,
            SoftwareIdentity(
                collection_url="https://registry.example.invalid.evil",
                package_name="widget",
                version="1.5.0",
            ),
        ).outcome
        is Outcome.NO_MATCH
    )
    assert (
        evaluate(
            advisory,
            SoftwareIdentity(
                collection_url="https://registry.example.invalid",
                version="1.5.0",
            ),
        ).outcome
        is Outcome.UNKNOWN
    )


def test_cve_purl_is_secondary_exact_identity_and_requires_52():
    advisory = parse_cve(raw(cve_record()))
    assert (
        evaluate(
            advisory,
            SoftwareIdentity(
                purl="pkg:npm/example-product",
                version="1.5.0",
            ),
        ).outcome
        is Outcome.AFFECTED
    )
    old = cve_record(data_version="5.1.0")
    with pytest.raises(AdvisoryError):
        parse_cve(raw(old))
    versioned = cve_record()
    versioned["containers"]["cna"]["affected"][0]["packageURL"] = (
        "pkg:npm/example-product@1.5.0"
    )
    with pytest.raises(AdvisoryError):
        parse_cve(raw(versioned))


def test_cve_platform_and_module_constraints_are_not_flattened():
    product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "platforms": ["Linux"],
        "versions": [
            {
                "version": "1.0.0",
                "versionType": "semver",
                "lessThan": "2.0.0",
                "status": "affected",
            }
        ],
    }
    advisory = parse_cve(raw(cve_record(product=product)))
    assert evaluate(advisory, cve_identity("1.5.0")).outcome is Outcome.UNKNOWN
    assert (
        evaluate(advisory, cve_identity("1.5.0", platform="Windows")).outcome
        is Outcome.NO_MATCH
    )
    assert (
        evaluate(advisory, cve_identity("1.5.0", platform="Linux")).outcome
        is Outcome.AFFECTED
    )

    product["modules"] = ["module-a"]
    constrained = parse_cve(raw(cve_record(product=product)))
    assert (
        evaluate(constrained, cve_identity("1.5.0", platform="Linux")).outcome
        is Outcome.UNKNOWN
    )


def test_cve_rejected_state_is_withdrawn_and_unknown_state_stays_unknown():
    rejected = parse_cve(raw(cve_record(state="REJECTED", product=None)))
    assert evaluate(rejected, cve_identity("1.5.0")).outcome is Outcome.WITHDRAWN
    unknown = cve_record(state="RESERVED", product=None)
    assert (
        evaluate(parse_cve(raw(unknown)), cve_identity("1.5.0")).outcome
        is Outcome.UNKNOWN
    )


def test_ghsa_npm_range_and_boundary_semantics():
    advisory = parse_ghsa(raw(ghsa_record()))
    assert evaluate(advisory, ghsa_identity("1.0.0")).outcome is Outcome.AFFECTED
    assert (
        evaluate(advisory, ghsa_identity("1.9.9+build.1")).outcome is Outcome.AFFECTED
    )
    assert evaluate(advisory, ghsa_identity("2.0.0")).outcome is Outcome.UNAFFECTED
    assert evaluate(advisory, ghsa_identity("0.9.9")).outcome is Outcome.UNAFFECTED
    assert advisory.source_authenticated is False


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("1.0.0", Outcome.AFFECTED),
        ("1.0.0-rc.1", Outcome.UNAFFECTED),
        ("1.0.0+build.4", Outcome.AFFECTED),
        ("1.9.9", Outcome.AFFECTED),
        ("0.9.9", Outcome.UNAFFECTED),
    ],
)
def test_ghsa_single_lower_bound(version, expected):
    advisory = parse_ghsa(
        raw(ghsa_record(vulnerable_range=">=1.0.0", first_patched=None))
    )
    assert evaluate(advisory, ghsa_identity(version)).outcome is expected


def test_ghsa_pip_uses_pep440_and_pep503_name_normalization():
    advisory = parse_ghsa(
        raw(
            ghsa_record(
                ecosystem="pip",
                package="Example_Pkg",
                vulnerable_range=">=1!1.0rc1, <2!0.0",
                first_patched="2!0.0",
            )
        )
    )
    identity = ghsa_identity(
        "1!1.0.post1+vendor.2", ecosystem="pip", package="example-pkg"
    )
    assert evaluate(advisory, identity).outcome is Outcome.AFFECTED
    assert (
        evaluate(
            advisory, ghsa_identity("2!0.0", ecosystem="pip", package="example-pkg")
        ).outcome
        is Outcome.UNAFFECTED
    )


@pytest.mark.parametrize(
    "version_range",
    [
        "> 1.0.0",
        "^1.0.0",
        "~1.0.0",
        ">=1.0.0,<2.0.0",
        ">=1.0.0,  <2.0.0",
        ">= 1.0.0 || < 2.0.0",
        ">= 2.0.0, < 1.0.0",
        ">= 1.0.0, >= 2.0.0",
        ">= 1.0.0, < 2.0.0, < 3.0.0",
    ],
)
def test_ghsa_unsupported_or_malformed_ranges_are_unknown(version_range):
    advisory = parse_ghsa(raw(ghsa_record(vulnerable_range=version_range)))
    assert evaluate(advisory, ghsa_identity("1.5.0")).outcome is Outcome.UNKNOWN


def test_ghsa_documented_spacing_variants_are_accepted():
    for value in (">=1.0.0, <2.0.0", ">= 1.0.0, < 2.0.0"):
        advisory = parse_ghsa(raw(ghsa_record(vulnerable_range=value)))
        assert evaluate(advisory, ghsa_identity("1.5.0")).outcome is Outcome.AFFECTED


def test_ghsa_states_and_unsupported_ecosystems_never_confirm():
    assert (
        evaluate(
            parse_ghsa(raw(ghsa_record(kind="unreviewed"))),
            ghsa_identity("1.5.0"),
        ).outcome
        is Outcome.UNKNOWN
    )
    assert (
        evaluate(
            parse_ghsa(raw(ghsa_record(kind="malware"))),
            ghsa_identity("1.5.0"),
        ).outcome
        is Outcome.UNKNOWN
    )
    assert (
        evaluate(
            parse_ghsa(raw(ghsa_record(withdrawn_at="2025-02-01T00:00:00Z"))),
            ghsa_identity("1.5.0"),
        ).outcome
        is Outcome.WITHDRAWN
    )
    assert (
        evaluate(
            parse_ghsa(raw(ghsa_record(include_withdrawn=False))),
            ghsa_identity("1.5.0"),
        ).outcome
        is Outcome.UNKNOWN
    )
    assert (
        evaluate(
            parse_ghsa(raw(ghsa_record(ecosystem="maven"))),
            ghsa_identity("1.5.0", ecosystem="maven"),
        ).outcome
        is Outcome.UNKNOWN
    )


def test_identity_mismatch_alias_only_and_missing_version_are_not_affected():
    advisory = parse_ghsa(raw(ghsa_record()))
    assert (
        evaluate(advisory, ghsa_identity("1.5.0", package="@scope/widge")).outcome
        is Outcome.NO_MATCH
    )
    assert (
        evaluate(advisory, SoftwareIdentity(version="1.5.0")).outcome is Outcome.UNKNOWN
    )
    assert evaluate(advisory, ghsa_identity(None)).outcome is Outcome.UNKNOWN
    assert evaluate(advisory, None).outcome is Outcome.UNKNOWN
    assert evaluate(None, SoftwareIdentity()).outcome is Outcome.UNKNOWN
    assert evaluate(object(), SoftwareIdentity()).outcome is Outcome.UNKNOWN


def test_digest_and_fixed_diagnostics_do_not_echo_input():
    data = raw(cve_record())
    digest = hashlib.sha256(data).hexdigest()
    advisory = parse_cve(data, expected_digest=digest)
    assert advisory.digest == digest
    with pytest.raises(AdvisoryError) as error:
        parse_cve(data, expected_digest="0" * 64)
    assert str(error.value) == "digest_mismatch"
    malicious = b'{"secret":"never-echo-this","secret":"duplicate"}'
    with pytest.raises(AdvisoryError) as error:
        parse_cve(malicious)
    assert "never-echo-this" not in str(error.value)


@pytest.mark.parametrize(
    "data",
    [
        b'{"dataType":"CVE_RECORD","dataType":"CVE_RECORD"}',
        b'{"value":NaN}',
        b"[]",
        b"\xff",
    ],
)
def test_cve_parser_rejects_bad_json(data):
    with pytest.raises(AdvisoryError):
        parse_cve(data)


def test_json_size_and_depth_limits():
    with pytest.raises(AdvisoryError):
        parse_cve(b" " + b"x" * MAX_BYTES)
    deep = b'{"a":' * 66 + b"0" + b"}" * 66
    with pytest.raises(AdvisoryError):
        parse_cve(deep)


def test_cve_rejects_partial_or_missing_required_product_identity():
    partial = {
        "vendor": "Example Vendor",
        "versions": [{"version": "1.0.0", "status": "affected"}],
    }
    with pytest.raises(AdvisoryError):
        parse_cve(raw(cve_record(product=partial)))
    missing_status = {
        "vendor": "Example Vendor",
        "product": "Example Product",
    }
    with pytest.raises(AdvisoryError):
        parse_cve(raw(cve_record(product=missing_status)))


def test_parser_and_evaluator_do_not_touch_filesystem_or_network(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("unexpected I/O")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(Path, "open", forbidden)
    advisory = parse_cve(raw(cve_record()))
    result = evaluate(advisory, cve_identity("1.5.0"))
    assert result.outcome is Outcome.AFFECTED


def test_cve_default_status_without_version_rules_is_explicitly_applied():
    product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "defaultStatus": "affected",
    }
    advisory = parse_cve(raw(cve_record(product=product)))
    assert evaluate(advisory, cve_identity("99.0.0")).outcome is Outcome.AFFECTED


def test_cve_semver_series_upper_and_invalid_schema_version():
    product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "1.0.0",
                "versionType": "semver",
                "lessThan": "2.*",
                "status": "affected",
            }
        ],
        "defaultStatus": "unaffected",
    }
    advisory = parse_cve(raw(cve_record(product=product)))
    assert evaluate(advisory, cve_identity("1.5.0")).outcome is Outcome.AFFECTED
    assert evaluate(advisory, cve_identity("2.999.999")).outcome is Outcome.AFFECTED
    assert evaluate(advisory, cve_identity("3.0.0-0")).outcome is Outcome.UNAFFECTED
    with pytest.raises(AdvisoryError):
        parse_cve(raw(cve_record(data_version="5.02.0")))


def test_cve_collection_url_rejects_credentials_query_and_fragment():
    for value in (
        "https://user:pass@registry.example.invalid",
        "https://registry.example.invalid?x=1",
        "https://registry.example.invalid#fragment",
        "ftp://registry.example.invalid",
    ):
        product = {
            "collectionURL": value,
            "packageName": "widget",
            "defaultStatus": "affected",
        }
        with pytest.raises(AdvisoryError):
            parse_cve(raw(cve_record(product=product, data_version="5.1.0")))


def test_cve_cpe_is_exact_secondary_identity_only():
    cpe = "cpe:2.3:a:example:widget:1.5.0:update:edition:en:sw:target:hw:other"
    product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "cpes": [cpe],
        "versions": [
            {
                "version": "1.0.0",
                "versionType": "semver",
                "lessThan": "2.0.0",
                "status": "affected",
            }
        ],
    }
    advisory = parse_cve(raw(cve_record(product=product)))
    assert (
        evaluate(advisory, SoftwareIdentity(cpe=cpe, version="1.5.0")).outcome
        is Outcome.AFFECTED
    )
    assert (
        evaluate(advisory, SoftwareIdentity(cpe=cpe + "*", version="1.5.0")).outcome
        is Outcome.UNKNOWN
    )


def test_empty_platform_list_does_not_create_a_restriction():
    product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "platforms": [],
        "versions": [
            {
                "version": "1.0.0",
                "versionType": "semver",
                "lessThan": "2.0.0",
                "status": "affected",
            }
        ],
    }
    advisory = parse_cve(raw(cve_record(product=product)))
    assert evaluate(advisory, cve_identity("1.5.0")).outcome is Outcome.AFFECTED


def test_ghsa_single_upper_and_exact_version_ranges():
    upper = parse_ghsa(
        raw(ghsa_record(vulnerable_range="<= 2.0.0", first_patched=None))
    )
    assert evaluate(upper, ghsa_identity("2.0.0")).outcome is Outcome.AFFECTED
    assert evaluate(upper, ghsa_identity("2.0.1")).outcome is Outcome.UNAFFECTED

    exact = parse_ghsa(raw(ghsa_record(vulnerable_range="=1.2.3", first_patched=None)))
    assert evaluate(exact, ghsa_identity("1.2.3")).outcome is Outcome.AFFECTED
    assert evaluate(exact, ghsa_identity("1.2.4")).outcome is Outcome.UNAFFECTED


def test_ghsa_unknown_cwe_values_are_not_retained_or_fatal():
    record = ghsa_record()
    record["cwes"].append({"cwe_id": "CWE-Other"})
    advisory = parse_ghsa(raw(record))
    assert advisory.cwes == ("CWE-79",)


def test_normalized_advisory_does_not_retain_free_text_or_references():
    record = cve_record()
    record["containers"]["cna"]["descriptions"] = [
        {"lang": "en", "value": "Do not retain this description"}
    ]
    record["containers"]["cna"]["references"] = [
        {"url": "https://example.invalid/private"}
    ]
    advisory = parse_cve(raw(record))
    dumped = advisory.model_dump_json()
    assert "Do not retain this description" not in dumped
    assert "example.invalid/private" not in dumped


def test_unicode_separator_in_product_label_is_allowed_but_bidi_is_rejected():
    product = {
        "vendor": "Example Vendor",
        "product": "Example\u202fProduct",
        "defaultStatus": "affected",
    }
    advisory = parse_cve(raw(cve_record(product=product)))
    assert (
        evaluate(
            advisory,
            SoftwareIdentity(
                vendor="Example Vendor",
                product="Example\u202fProduct",
                version="1.0.0",
            ),
        ).outcome
        is Outcome.AFFECTED
    )

    product["product"] = "Example\u202eProduct"
    with pytest.raises(AdvisoryError):
        parse_cve(raw(cve_record(product=product)))


def test_nested_duplicate_keys_and_non_finite_overflow_are_rejected():
    duplicate = b'{"dataType":"CVE_RECORD","nested":{"x":1,"x":2}}'
    with pytest.raises(AdvisoryError):
        parse_cve(duplicate)
    overflow = b'{"dataType":"CVE_RECORD","dataVersion":1e9999}'
    with pytest.raises(AdvisoryError):
        parse_cve(overflow)


def test_cve_zero_lower_bound_and_semver_series_upper():
    product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "0",
                "versionType": "semver",
                "lessThan": "2.*",
                "status": "affected",
            }
        ],
        "defaultStatus": "unaffected",
    }
    advisory = parse_cve(raw(cve_record(product=product)))
    assert evaluate(advisory, cve_identity("0.0.0-0")).outcome is Outcome.AFFECTED
    assert evaluate(advisory, cve_identity("2.999.999")).outcome is Outcome.AFFECTED
    assert evaluate(advisory, cve_identity("3.0.0-0")).outcome is Outcome.UNAFFECTED
    assert (
        evaluate(advisory, cve_identity("3.0.0-alpha.1")).outcome is Outcome.UNAFFECTED
    )


def test_cve_zero_lower_bound_for_pep440():
    product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "0",
                "versionType": "python",
                "lessThan": "2.0",
                "status": "affected",
            }
        ],
        "defaultStatus": "unaffected",
    }
    advisory = parse_cve(raw(cve_record(product=product)))
    assert evaluate(advisory, cve_identity("0.dev0")).outcome is Outcome.AFFECTED
    assert evaluate(advisory, cve_identity("1.9.post1")).outcome is Outcome.AFFECTED
    assert evaluate(advisory, cve_identity("2.0")).outcome is Outcome.UNAFFECTED


def test_cve_infinite_upper_bound_allows_sorted_status_changes():
    product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "0",
                "versionType": "semver",
                "lessThan": "*",
                "status": "affected",
                "changes": [
                    {"at": "2.0.0", "status": "affected"},
                    {"at": "1.5.0", "status": "unaffected"},
                ],
            }
        ],
        "defaultStatus": "unknown",
    }
    advisory = parse_cve(raw(cve_record(product=product)))
    assert evaluate(advisory, cve_identity("1.4.9")).outcome is Outcome.AFFECTED
    assert evaluate(advisory, cve_identity("1.5.0")).outcome is Outcome.UNAFFECTED
    assert evaluate(advisory, cve_identity("2.0.0")).outcome is Outcome.AFFECTED
    assert evaluate(advisory, cve_identity("9.0.0")).outcome is Outcome.AFFECTED


def test_cve_duplicate_change_points_and_unsupported_wildcards_are_unknown():
    duplicate = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "0",
                "versionType": "semver",
                "lessThan": "*",
                "status": "affected",
                "changes": [
                    {"at": "1.5.0", "status": "unaffected"},
                    {"at": "1.5.0", "status": "affected"},
                ],
            }
        ],
    }
    advisory = parse_cve(raw(cve_record(product=duplicate)))
    assert evaluate(advisory, cve_identity("1.6.0")).outcome is Outcome.UNKNOWN

    inclusive_wildcard = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "0",
                "versionType": "semver",
                "lessThanOrEqual": "2.*",
                "status": "affected",
            }
        ],
    }
    advisory = parse_cve(raw(cve_record(product=inclusive_wildcard)))
    assert evaluate(advisory, cve_identity("2.0.0")).outcome is Outcome.UNKNOWN

    infinite_inclusive = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "0",
                "versionType": "semver",
                "lessThanOrEqual": "*",
                "status": "affected",
            }
        ],
    }
    advisory = parse_cve(raw(cve_record(product=infinite_inclusive)))
    assert evaluate(advisory, cve_identity("2.0.0")).outcome is Outcome.UNKNOWN

    pep_wildcard = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "0",
                "versionType": "python",
                "lessThan": "2.*",
                "status": "affected",
            }
        ],
    }
    advisory = parse_cve(raw(cve_record(product=pep_wildcard)))
    assert evaluate(advisory, cve_identity("1.5.0")).outcome is Outcome.UNKNOWN


def test_cve_real_world_zero_lower_bound_semver_patch_range():
    product = {
        "vendor": "Adobe",
        "product": "Adobe Commerce",
        "versions": [
            {
                "version": "0",
                "versionType": "semver",
                "lessThanOrEqual": "2.4.4-p15",
                "status": "affected",
            }
        ],
        "defaultStatus": "unaffected",
    }
    advisory = parse_cve(
        raw(
            cve_record(
                product=product,
                data_version="5.1.0",
            )
        )
    )
    assert (
        evaluate(
            advisory,
            SoftwareIdentity(
                vendor="Adobe",
                product="Adobe Commerce",
                version="2.4.4-p15",
                version_type="semver",
            ),
        ).outcome
        is Outcome.AFFECTED
    )
    assert (
        evaluate(
            advisory,
            SoftwareIdentity(
                vendor="Adobe",
                product="Adobe Commerce",
                version="2.4.4-p16",
                version_type="semver",
            ),
        ).outcome
        is Outcome.UNAFFECTED
    )


def test_cve_cpe_applicability_in_cna_or_adp_forces_unknown():
    record = cve_record()
    record["containers"]["cna"]["cpeApplicability"] = [
        {"operator": "OR", "nodes": [{"negate": True}]}
    ]
    advisory = parse_cve(raw(record))
    result = evaluate(advisory, cve_identity("1.5.0"))
    assert result.outcome is Outcome.UNKNOWN
    assert "cpeApplicability" not in advisory.model_dump_json()

    record = cve_record()
    record["containers"]["adp"] = [
        {
            "providerMetadata": {"orgId": "synthetic"},
            "cpeApplicability": [{"operator": "AND", "nodes": []}],
        }
    ]
    advisory = parse_cve(raw(record))
    assert evaluate(advisory, cve_identity("1.5.0")).outcome is Outcome.UNKNOWN


def test_cve_unknown_product_fields_are_conservative_by_schema_version():
    product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "1.0.0",
                "versionType": "semver",
                "lessThan": "2.0.0",
                "status": "affected",
            }
        ],
        "futureApplicabilityField": {"unknown": True},
    }
    old_schema = parse_cve(raw(cve_record(product=product, data_version="5.1.0")))
    assert evaluate(old_schema, cve_identity("1.5.0")).outcome is Outcome.UNKNOWN

    with pytest.raises(AdvisoryError):
        parse_cve(raw(cve_record(product=product, data_version="5.2.0")))


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r.update({"futureRootField": {"value": True}}),
        lambda r: r["cveMetadata"].update({"futureMetadataField": "x"}),
        lambda r: r["containers"].update({"futureContainer": {}}),
        lambda r: r["containers"]["cna"].update({"futureApplicability": {}}),
        lambda r: r["containers"].update(
            {"adp": [{"providerMetadata": {}, "futureApplicability": {}}]}
        ),
    ],
)
def test_cve_unknown_container_fields_force_unknown(mutate):
    record = cve_record()
    mutate(record)
    advisory = parse_cve(raw(record))
    assert evaluate(advisory, cve_identity("1.5.0")).outcome is Outcome.UNKNOWN


@pytest.mark.parametrize("target", ["entry", "package"])
def test_ghsa_unknown_vulnerability_identity_fields_force_unknown(target):
    record = ghsa_record()
    if target == "entry":
        record["vulnerabilities"][0]["futureConstraint"] = {"x": True}
    else:
        record["vulnerabilities"][0]["package"]["futureNamespace"] = "other"
    advisory = parse_ghsa(raw(record))
    assert evaluate(advisory, ghsa_identity("1.5.0")).outcome is Outcome.UNKNOWN


def test_cve_version_fields_use_schema_length_limits():
    long_version = "release-" + "x" * 300
    product = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [{"version": long_version, "status": "affected"}],
    }
    advisory = parse_cve(raw(cve_record(product=product)))
    assert evaluate(advisory, cve_identity(long_version)).outcome is Outcome.AFFECTED

    product["versions"][0]["versionType"] = "x" * 129
    with pytest.raises(AdvisoryError):
        parse_cve(raw(cve_record(product=product)))


def test_ghsa_empty_vulnerable_functions_is_compatible_nonempty_is_unknown():
    record = ghsa_record()
    record["vulnerabilities"][0]["vulnerable_functions"] = []
    advisory = parse_ghsa(raw(record))
    assert evaluate(advisory, ghsa_identity("1.5.0")).outcome is Outcome.AFFECTED

    record["vulnerabilities"][0]["vulnerable_functions"] = ["internal.parse"]
    advisory = parse_ghsa(raw(record))
    assert evaluate(advisory, ghsa_identity("1.5.0")).outcome is Outcome.UNKNOWN


def test_ghsa_first_patched_version_consistency_is_checked_not_inferred():
    consistent = parse_ghsa(
        raw(
            ghsa_record(
                vulnerable_range="<=1.0.2",
                first_patched="1.0.3",
            )
        )
    )
    assert evaluate(consistent, ghsa_identity("1.0.2")).outcome is Outcome.AFFECTED
    assert evaluate(consistent, ghsa_identity("1.0.3")).outcome is Outcome.UNAFFECTED

    inconsistent = parse_ghsa(
        raw(
            ghsa_record(
                vulnerable_range=">=1.0.0, <2.0.0",
                first_patched="1.5.0",
            )
        )
    )
    assert evaluate(inconsistent, ghsa_identity("1.4.0")).outcome is Outcome.UNKNOWN


def test_cve_change_at_inclusive_upper_is_applied_and_exclusive_is_ambiguous():
    inclusive = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "0",
                "versionType": "semver",
                "lessThanOrEqual": "2.0.0",
                "status": "affected",
                "changes": [{"at": "2.0.0", "status": "unaffected"}],
            }
        ],
    }
    advisory = parse_cve(raw(cve_record(product=inclusive)))
    assert evaluate(advisory, cve_identity("2.0.0")).outcome is Outcome.UNAFFECTED

    exclusive = {
        "vendor": "Example Vendor",
        "product": "Example Product",
        "versions": [
            {
                "version": "0",
                "versionType": "semver",
                "lessThan": "2.0.0",
                "status": "affected",
                "changes": [{"at": "2.0.0", "status": "unaffected"}],
            }
        ],
    }
    advisory = parse_cve(raw(cve_record(product=exclusive)))
    assert evaluate(advisory, cve_identity("1.9.9")).outcome is Outcome.UNKNOWN
