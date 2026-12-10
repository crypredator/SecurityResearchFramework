"""Independent acceptance tests for the fail-closed local scope matcher."""

import socket
import subprocess

import pytest
from pydantic import ValidationError

from srf.knowledge.scope_matcher import match_scope, scope_manifest_digest
from srf.knowledge.scope_models import ScopeError, ScopeManifest, ScopeRule


def rule(
    host="example.com",
    *,
    scheme="https",
    port=None,
    path_prefix="/",
    include_subdomains=False,
    methods=("GET", "POST"),
):
    return ScopeRule(
        scheme=scheme,
        host=host,
        port=port,
        path_prefix=path_prefix,
        include_subdomains=include_subdomains,
        methods=methods,
    )


def manifest(*, includes=None, excludes=()):
    return ScopeManifest(
        program="Synthetic Bug Bounty",
        source_reference="https://scope.invalid/program",
        includes=tuple(includes if includes is not None else (rule(),)),
        excludes=tuple(excludes),
    )


def check(scope, url, method="GET"):
    return match_scope(scope, url=url, method=method)


def test_exact_origin_matches_default_port_and_returns_only_digests():
    scope = manifest()
    result = check(scope, "https://example.com/")
    assert result.status == "IN_SCOPE"
    assert result.diagnostic == "INCLUDED_SCOPE_MATCH"
    assert result.scope_digest == scope_manifest_digest(scope)
    assert result.target_digest
    assert result.matched_rule_digest
    assert "example.com" not in repr(result)
    assert "https://example.com" not in str(result)


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/",
        "https://example.com:443/",
    ],
)
def test_https_default_port_is_equivalent(url):
    assert check(manifest(), url).status == "IN_SCOPE"


def test_non_default_port_requires_explicit_scope_port():
    assert check(manifest(), "https://example.com:8443/").status == "OUT_OF_SCOPE"
    scope = manifest(includes=(rule(port=8443),))
    assert check(scope, "https://example.com:8443/").status == "IN_SCOPE"


def test_http_and_https_are_not_interchangeable():
    scope = manifest(includes=(rule(scheme="https"),))
    result = check(scope, "http://example.com/")
    assert result.status == "OUT_OF_SCOPE"
    assert result.diagnostic == "NO_INCLUDED_SCOPE_MATCH"


def test_subdomains_are_exactly_opt_in():
    scope = manifest(includes=(rule(include_subdomains=False),))
    assert check(scope, "https://example.com/").status == "IN_SCOPE"
    assert check(scope, "https://api.example.com/").status == "OUT_OF_SCOPE"


def test_subdomain_rule_matches_apex_and_label_bounded_children():
    scope = manifest(includes=(rule(include_subdomains=True),))
    assert check(scope, "https://example.com/").status == "IN_SCOPE"
    assert check(scope, "https://api.example.com/").status == "IN_SCOPE"
    assert check(scope, "https://deep.api.example.com/").status == "IN_SCOPE"
    assert check(scope, "https://notexample.com/").status == "OUT_OF_SCOPE"
    assert check(scope, "https://example.com.evil.test/").status == "OUT_OF_SCOPE"


def test_path_prefix_matches_segment_boundaries_only():
    scope = manifest(includes=(rule(path_prefix="/api"),))
    assert check(scope, "https://example.com/api").status == "IN_SCOPE"
    assert check(scope, "https://example.com/api/").status == "IN_SCOPE"
    assert check(scope, "https://example.com/api/v1/items").status == "IN_SCOPE"
    assert check(scope, "https://example.com/apix").status == "OUT_OF_SCOPE"
    assert check(scope, "https://example.com/other/api").status == "OUT_OF_SCOPE"


def test_root_path_prefix_matches_all_paths():
    scope = manifest(includes=(rule(path_prefix="/"),))
    assert check(scope, "https://example.com/a/b").status == "IN_SCOPE"


def test_method_allowlist_is_enforced():
    scope = manifest(includes=(rule(methods=("GET",)),))
    assert check(scope, "https://example.com/", "GET").status == "IN_SCOPE"
    result = check(scope, "https://example.com/", "POST")
    assert result.status == "OUT_OF_SCOPE"
    assert result.diagnostic == "METHOD_NOT_ALLOWED"


def test_exclusion_overrides_matching_inclusion():
    scope = manifest(
        includes=(rule(path_prefix="/"),),
        excludes=(rule(path_prefix="/admin"),),
    )
    result = check(scope, "https://example.com/admin/users")
    assert result.status == "OUT_OF_SCOPE"
    assert result.diagnostic == "EXCLUDED_SCOPE_MATCH"
    assert result.matched_rule_digest


def test_exclusion_is_limited_by_its_method_set():
    scope = manifest(
        includes=(rule(methods=("GET", "POST")),),
        excludes=(rule(path_prefix="/admin", methods=("POST",)),),
    )
    assert check(scope, "https://example.com/admin", "POST").status == "OUT_OF_SCOPE"
    assert check(scope, "https://example.com/admin", "GET").status == "IN_SCOPE"


def test_idna_unicode_and_punycode_hosts_match():
    scope = manifest(includes=(rule(host="xn--bcher-kva.example"),))
    assert check(scope, "https://b\u00fccher.example/").status == "IN_SCOPE"


def test_trailing_dot_is_canonicalized():
    scope = manifest(includes=(rule(host="example.com."),))
    assert check(scope, "https://example.com./").status == "IN_SCOPE"
    assert check(scope, "https://example.com/").status == "IN_SCOPE"


def test_standard_ipv4_and_ipv6_literals_are_supported():
    ipv4 = manifest(includes=(rule(host="192.0.2.10"),))
    ipv6 = manifest(includes=(rule(host="2001:db8::10"),))
    assert check(ipv4, "https://192.0.2.10/").status == "IN_SCOPE"
    assert check(ipv6, "https://[2001:db8::10]/").status == "IN_SCOPE"


def test_legacy_or_ambiguous_numeric_host_is_rejected():
    result = check(manifest(includes=(rule(host="127.0.0.1"),)), "https://127.1/")
    assert result.status == "UNKNOWN"
    assert result.diagnostic == "INVALID_URL"


@pytest.mark.parametrize(
    "url",
    [
        "https://user:pass@example.com/",
        "https://example.com@evil.test/",
        "https://example.com\\@evil.test/",
        "https://example.com/%ZZ",
        "https://example.com/%2fadmin",
        "https://example.com/%5cadmin",
        "https://example.com/a/../admin",
        "https://example.com/%2e%2e/admin",
        "https://example.com:99999/",
        "https:///missing-host",
        "/relative/path",
    ],
)
def test_ambiguous_or_malformed_urls_fail_closed(url):
    result = check(manifest(), url)
    assert result.status == "UNKNOWN"
    assert result.diagnostic == "INVALID_URL"


def test_non_http_scheme_is_unknown_not_in_scope():
    result = check(manifest(), "ftp://example.com/file")
    assert result.status == "UNKNOWN"
    assert result.diagnostic == "UNSUPPORTED_SCHEME"


def test_missing_url_or_method_is_unknown():
    missing_url = check(manifest(), None, "GET")
    missing_method = check(manifest(), "https://example.com/", None)
    assert (missing_url.status, missing_url.diagnostic) == ("UNKNOWN", "MISSING_URL")
    assert (missing_method.status, missing_method.diagnostic) == (
        "UNKNOWN",
        "MISSING_METHOD",
    )


@pytest.mark.parametrize("method", ["get", "GET ", "BAD METHOD", "A" * 17])
def test_invalid_method_fails_closed(method):
    result = check(manifest(), "https://example.com/", method)
    assert result.status == "UNKNOWN"
    assert result.diagnostic == "INVALID_METHOD"


def test_query_and_fragment_do_not_change_server_scope_or_target_digest():
    scope = manifest()
    first = check(scope, "https://example.com/api?token=secret#client", "GET")
    second = check(scope, "https://example.com/api?different=value", "GET")
    assert first.status == second.status == "IN_SCOPE"
    assert first.target_digest == second.target_digest
    assert "secret" not in repr(first.model_dump())


def test_rule_order_does_not_change_manifest_digest_or_match():
    first = manifest(includes=(rule(host="a.example"), rule(host="b.example")))
    second = manifest(includes=(rule(host="b.example"), rule(host="a.example")))
    assert scope_manifest_digest(first) == scope_manifest_digest(second)
    assert check(first, "https://b.example/") == check(second, "https://b.example/")


def test_duplicate_scope_rules_and_methods_are_rejected():
    with pytest.raises(ValidationError):
        manifest(includes=(rule(), rule()))
    with pytest.raises(ValidationError):
        rule(methods=("GET", "GET"))


def test_empty_include_set_is_rejected():
    with pytest.raises(ValidationError):
        manifest(includes=())


def test_host_and_path_shape_are_validated_at_model_boundary():
    with pytest.raises(ValidationError):
        rule(host="example.com..")
    with pytest.raises(ValidationError):
        rule(path_prefix="api")
    with pytest.raises(ValidationError):
        rule(path_prefix="/api?query")


def test_deterministic_rule_selection_when_multiple_entries_match():
    scope = manifest(
        includes=(
            rule(include_subdomains=True),
            rule(path_prefix="/api", include_subdomains=True),
        )
    )
    first = check(scope, "https://api.example.com/api/v1")
    second = check(scope, "https://api.example.com/api/v1")
    assert first == second
    assert first.status == "IN_SCOPE"
    assert first.matched_rule_digest


def test_model_construct_bypass_is_revalidated():
    malformed_rule = ScopeRule.model_construct(
        scheme="https",
        host="*.example.com",
        port=None,
        path_prefix="/",
        include_subdomains=True,
        methods=("GET",),
    )
    malformed_manifest = ScopeManifest.model_construct(
        schema_version="srf-scope-manifest.v1",
        program="Synthetic",
        source_reference="local",
        includes=(malformed_rule,),
        excludes=(),
    )
    with pytest.raises(ScopeError, match="^invalid_scope$"):
        check(malformed_manifest, "https://api.example.com/")


def test_scope_manifest_entry_limit_is_enforced_after_construct_bypass():
    item = rule(host="example.com")
    malformed_manifest = ScopeManifest.model_construct(
        schema_version="srf-scope-manifest.v1",
        program="Synthetic",
        source_reference="local",
        includes=(item,) * 257,
        excludes=(),
    )
    with pytest.raises(ScopeError, match="^invalid_scope$"):
        check(malformed_manifest, "https://example.com/")


def test_scope_digest_rejects_non_manifest():
    with pytest.raises(ScopeError, match="^invalid_scope$"):
        scope_manifest_digest({})


def test_matcher_does_not_perform_io_or_network(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("unexpected external action")

    monkeypatch.setattr("builtins.open", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    result = check(manifest(), "https://example.com/")
    assert result.status == "IN_SCOPE"


# Independent acceptance: reject normalization that silently widens scope.


def test_idna_question_mark_is_a_query_delimiter_not_a_hostname_character():
    scope = manifest(includes=(rule(host="xn--bcher-kva.example"),))
    assert check(scope, "https://b?cher.example/").status == "OUT_OF_SCOPE"


def test_lossy_unicode_scope_host_is_not_rewritten_into_another_dns_name():
    # The standard-library IDNA codec maps this spelling lossily.
    # Preserve the input in the model and let the matcher reject it.
    item = rule(host="fa\u00df.example")
    assert item.host == "fa\u00df.example"
    scope = manifest(includes=(item,))
    with pytest.raises(ScopeError, match="^invalid_scope$"):
        check(scope, "https://fass.example/")


@pytest.mark.parametrize(
    "host",
    [
        " example.com",
        "example.com ",
        "example.com\t",
        "example.com..",
        "example.com\u3002.",
    ],
)
def test_scope_host_is_not_silently_trimmed(host):
    with pytest.raises(ValidationError):
        rule(host=host)


@pytest.mark.parametrize("path", ["/api ", " /api", "/api\t", "/api\u00a0"])
def test_scope_path_is_not_silently_trimmed(path):
    with pytest.raises(ValidationError):
        rule(path_prefix=path)


@pytest.mark.parametrize(
    "suffix",
    [
        ";x",
        "%3Bx",
        "%3bx",
        "%3Fx",
        "%23x",
        "%20",
        "%09",
        "%25",
        "%2B",
        "%3A",
    ],
)
def test_ambiguous_path_cannot_bypass_an_exclusion(suffix):
    scope = manifest(excludes=(rule(path_prefix="/admin"),))
    result = check(scope, "https://example.com/admin" + suffix)
    assert (result.status, result.diagnostic) == ("UNKNOWN", "INVALID_URL")
    assert result.target_digest is None
    assert result.matched_rule_digest is None


@pytest.mark.parametrize(
    "path",
    [
        "/admin;x",
        "/admin%3Bx",
        "/admin%3Fx",
        "/admin%23",
        "/admin%20",
        "/admin%25",
        "/admin%2B",
        "/admin%3A",
    ],
)
def test_ambiguous_scope_rule_path_is_rejected(path):
    scope = manifest(includes=(rule(path_prefix=path),))
    with pytest.raises(ScopeError, match="^invalid_scope$"):
        scope_manifest_digest(scope)


def test_unreserved_percent_encoding_still_matches_exclusion():
    scope = manifest(excludes=(rule(path_prefix="/admin"),))
    assert (
        check(scope, "https://example.com/%61dmin").diagnostic == "EXCLUDED_SCOPE_MATCH"
    )


def test_query_remains_outside_path_matching():
    scope = manifest(excludes=(rule(path_prefix="/admin"),))
    result = check(scope, "https://example.com/api?param=%3B%3F%23%20")
    assert result.status == "IN_SCOPE"
