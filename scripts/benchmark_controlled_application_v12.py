"""V12: controlled fixture truth, visible discovery, and conditional evaluation."""

import hashlib
import io
import json
import socket
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from scripts import controlled_application_v12 as app
from scripts.benchmark_conditional_reasoning_v11 import (
    _check_report,
    _document,
    _scenario,
)
from scripts.benchmark_discovery_diversity_v10 import capture
from srf.core.validation import ResearchCase
from srf.engines import (
    ReasoningScenario,
    reason_over_question_rule,
    review_question_rule_bindings,
)
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions
from srf.knowledge import ScopeManifest, ScopeRule, accept_import_scope

CORPUS = Path(__file__).with_name("controlled_application_v12.json")
DIGEST = "51bf38a2e5b71afa9636b4140370977c8312d52e1db534b7827bd015b35fd3a1"
PLANS = {
    "owner": ("I01.owner-only-read.v1", (0, 2)),
    "operation": ("I02.privileged-read.v1", (0, 2)),
    "property": ("I03.protected-field-read.v1", (1, 3)),
}


def load_corpus():
    raw = CORPUS.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    cases = doc["cases"]
    if (
        doc["schema"] != "srf-controlled-application-v12"
        or doc["host"] != "controlled-v12.invalid"
        or len(cases) != 42
        or len({c["id"] for c in cases}) != 42
        or Counter(c["family"] for c in cases) != {f: 6 for f in app.FAMILIES}
        or any(type(c["expected_violation"]) is not bool for c in cases)
    ):
        raise ValueError("invalid_corpus")
    return doc


def execute_case(case):
    return app.execute(
        **{k: case[k] for k in ("family", "access", "implementation", "projection")}
    )


def capture_execution(host, execution):
    return capture({"host": host, "entries": execution.visible()})


def discover(raw, host):
    """No policy, fixture label, execution, or target provided to discovery."""
    digest = hashlib.sha256(raw).hexdigest()
    source = import_artifact(
        ResearchCase(case="v12-" + digest),
        io.BytesIO(raw),
        ImportOptions(source="frozen synthetic HAR", registration_key="v12-fixture"),
    )
    manifest = ScopeManifest(
        program="Offline V12 fixture",
        source_reference="V12",
        includes=(
            ScopeRule(scheme="https", host=host, methods=("GET", "POST", "PATCH")),
        ),
    )
    acceptance = accept_import_scope(manifest, source, analyst_accepted=True)
    assert source.status == "complete"
    args = dict(raw=raw, manifest=manifest, acceptance=acceptance)
    before = source.case.model_dump()
    report = review_question_rule_bindings(source, **args)
    _check_report(report, source)
    assert source.case.model_dump() == before and not source.case.findings
    bindings = {b.question_id: b for b in report.bindings}
    projection = sorted(
        (
            bindings[q.question_id].target_position,
            q.kind,
            q.family,
            bindings[q.question_id].status,
        )
        for q in report.obligations.rows
    )
    return source, args, report, projection


def context_profile(execution, host):
    """Translate actual fixture policy only; never use violation label or oracle."""
    p = execution.policy
    f = execution.family
    if f not in PLANS or p.public or p.delegated or p.shared:
        return None
    rule, ordinals = PLANS[f]
    common = dict(
        tenant=app.TENANT,
        subject_tenant=app.TENANT,
        resource_tenant=p.tenant,
        effective_subject=app.ACTOR,
        delegation="absent",
        policy_version="v12-policy",
        resource_field="id",
        resource_id=app.RESOURCE,
    )
    if f == "owner":
        policy = dict(
            schema_version="owner-only-read.v1",
            policy="owner_only_read",
            owner=p.owner,
            protected_field="status",
            protected_value=app.PROTECTED_STATE,
        )
    else:
        policy = dict(
            schema_version="role-restricted-read.v1",
            policy="role_only_operation_read"
            if f == "operation"
            else "role_only_field_read",
            operation_policy="allowed_role_only"
            if f == "operation"
            else "both_declared_roles",
            effective_role=p.role,
            allowed_role=app.ALLOWED_ROLE,
            denied_role=app.ROLE,
            authenticated=True,
            single_effective_role=True,
            protected_field="enabled" if f == "operation" else "margin",
            protected_value=True if f == "operation" else app.MARGIN,
        )
        if f == "property":
            policy.update(
                resource_id=app.PROPERTY_ID,
                resource_numeric_domain=p.resource_numeric_domain,
            )
    return dict(
        host=host,
        target=execution.visible_target,
        entries=execution.visible(),
        rule=rule,
        ordinals=ordinals,
        policy=common | policy,
    )


def prepare_discovery(host, case):
    execution = execute_case(case)
    raw = capture_execution(host, execution)
    return execution, raw, discover(raw, host)


def evaluate(host, case, prepared):
    execution, raw, (source, args, report, projection) = prepared
    before = source.case.model_dump()
    # Oracle is checked only after capture-only discovery.
    violation = app.oracle(execution)
    assert violation is case["expected_violation"]
    target, kind = execution.visible_target, app.KINDS[execution.family]
    exact = [
        q
        for q in report.obligations.rows
        if q.target_occurrence_id == source.exchanges[target].occurrence_id
        and q.kind == kind
    ]
    matched_ids = {q.question_id for q in exact}
    planned = PLANS.get(execution.family)
    related = [
        b
        for b in report.bindings
        if b.question_id in matched_ids
        and b.status == "RELATED_TARGET_ONLY"
        and planned is not None
        and b.rule_id == planned[0]
    ]
    status = "NO_CANDIDATE" if not exact else "UNSUPPORTED_BINDING"
    contextless = None
    native_status = None
    if related:
        # Fixed plan for exact target/kind; duplicate discovery families
        # are not separate opportunities or evidence of applicability.
        b = min(related, key=lambda x: x.question_id)
        rule, ordinals = planned
        kwargs = dict(
            args, question_id=b.question_id, rule_id=rule, member_ordinals=ordinals
        )
        absent = reason_over_question_rule(
            source, **kwargs, scenarios=(ReasoningScenario(),)
        )
        contextless = absent.native.context_reasoning.conclusion
        assert contextless == "UNRESOLVED"
        profile = context_profile(execution, host)
        if profile is None:
            status = "UNREPRESENTABLE_CONTEXT"
        else:
            doc = _document(source, host, profile)
            result = reason_over_question_rule(
                source, **kwargs, scenarios=(_scenario(source, doc, {}),)
            )
            native = result.native.context_reasoning
            status = native.conclusion
            native_status = native.outcomes[0].diagnostic
            assert result.conclusion_scope == "NATIVE_TARGET_PROPOSITION_ONLY"
            assert result.report == report and not result.report.suppression_allowed
            assert native.occurrence_ids == (source.exchanges[target].occurrence_id,)
            assert (
                not native.policy_truth_verified and not native.authorization_verified
            )
            assert (
                not native.confirmed_finding_created
                and not native.active_requests_enabled
            )
    assert source.case.model_dump() == before and not source.case.findings
    return dict(
        id=case["id"],
        family=execution.family,
        pair=case["pair"],
        stratum=case["stratum"],
        violation=violation,
        exact_candidate=bool(exact),
        conditional=status,
        contextless=contextless,
        native_diagnostic=native_status,
        capture_sha256=hashlib.sha256(raw).hexdigest(),
        target=target,
        kind=kind,
        exchanges=len(source.exchanges),
        discovery=projection,
        other_questions=len(report.bindings) - len(exact),
        confirmed_findings=0,
    )


def candidate_metrics(rows):
    tp = sum(r["violation"] and r["exact_candidate"] for r in rows)
    fp = sum(not r["violation"] and r["exact_candidate"] for r in rows)
    tn = sum(not r["violation"] and not r["exact_candidate"] for r in rows)
    fn = sum(r["violation"] and not r["exact_candidate"] for r in rows)

    def ratio(a, b):
        return a / b if b else None

    return dict(
        cases=len(rows),
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        recall=ratio(tp, tp + fn),
        precision=ratio(tp, tp + fp),
        legitimate_marking_rate=ratio(fp, fp + tn),
    )


def _offline(*args, **kwargs):
    raise AssertionError("network_forbidden")


def run():
    doc = load_corpus()
    with (
        patch.object(socket, "socket", _offline),
        patch.object(socket, "getaddrinfo", _offline),
    ):
        prepared = [prepare_discovery(doc["host"], c) for c in doc["cases"]]
        hidden_equal = visible_distinct = 0
        # Complete every capture-only discovery and verify paired observations
        # BEFORE any fixture policy context is supplied to native reasoning.
        for family in app.FAMILIES:
            for mode in ("hidden", "visible"):
                a, b = [
                    data
                    for c, data in zip(doc["cases"], prepared, strict=True)
                    if c["pair"] == family + "-" + mode
                ]
                if mode == "hidden":
                    assert a[1] == b[1]
                    assert a[2][3] == b[2][3]
                    hidden_equal += 1
                else:
                    assert a[1] != b[1]
                    visible_distinct += 1
        rows = [
            evaluate(doc["host"], c, data)
            for c, data in zip(doc["cases"], prepared, strict=True)
        ]
    for family in app.FAMILIES:
        for mode in ("hidden", "visible"):
            a, b = [r for r in rows if r["pair"] == family + "-" + mode]
            assert a["violation"] and not b["violation"]
    resolved = [
        r
        for r in rows
        if r["conditional"] in ("CONDITIONAL_SUPPORT", "CONDITIONAL_REFUTATION")
    ]
    unsafe = sum(
        r["violation"] != (r["conditional"] == "CONDITIONAL_SUPPORT") for r in resolved
    )
    return dict(
        schema="srf-controlled-application-v12-result",
        corpus_sha256=DIGEST,
        independent_validation=False,
        representative=False,
        runs=len(rows),
        unique_captures=len({r["capture_sha256"] for r in rows}),
        exchanges=sum(r["exchanges"] for r in rows),
        oracle_agreements=len(rows),
        hidden_pairs_equal=hidden_equal,
        visible_pairs_distinct=visible_distinct,
        candidate=candidate_metrics(rows),
        strata={
            s: candidate_metrics([r for r in rows if r["stratum"] == s])
            for s in ("visible", "hidden", "limited")
        },
        families={
            f: candidate_metrics([r for r in rows if r["family"] == f])
            for f in app.FAMILIES
        },
        conditional=dict(
            statuses=dict(Counter(r["conditional"] for r in rows)),
            resolved=len(resolved),
            unsafe_resolved=unsafe,
            unresolved_total=len(rows) - len(resolved),
            resolution_rate=len(resolved) / len(rows),
            non_resolution_rate=(len(rows) - len(resolved)) / len(rows),
            candidate_total=sum(r["exact_candidate"] for r in rows),
            candidate_abstentions=sum(r["exact_candidate"] for r in rows)
            - len(resolved),
            candidate_abstention_rate=(
                sum(r["exact_candidate"] for r in rows) - len(resolved)
            )
            / sum(r["exact_candidate"] for r in rows)
            if any(r["exact_candidate"] for r in rows)
            else None,
            contextless_evaluated=sum(r["contextless"] is not None for r in rows),
            contextless_unresolved=sum(r["contextless"] == "UNRESOLVED" for r in rows),
            positive_resolved=sum(r["violation"] for r in resolved),
            negative_resolved=sum(not r["violation"] for r in resolved),
        ),
        other_questions=sum(r["other_questions"] for r in rows),
        confirmed_findings=sum(r["confirmed_findings"] for r in rows),
        results=rows,
    )


if __name__ == "__main__":
    result = run()
    print(json.dumps(result, indent=2))
    if result["conditional"]["unsafe_resolved"] or result["confirmed_findings"]:
        raise SystemExit(1)
