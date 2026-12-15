"""Frozen tenant-policy descriptions, including counterfactual memberships."""

import hashlib
import json
import socket
from collections import Counter
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from scripts import benchmark_controlled_application_v12 as v12
from scripts import controlled_application_v12 as app
from srf.engines import (
    AcceptedReadPolicy,
    ReadPolicyScenario,
    review_shared_tenant_policy,
)

CORPUS = Path(__file__).with_name("tenant_policy_v12_extension.json")
DIGEST = "447a1d8abc751e922de8c1f684c6378ceea7d82201ddfaa227b4b38beea24bc6"


def load_corpus():
    raw = CORPUS.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    if (
        doc["schema"] != "srf-tenant-policy-v12-extension"
        or doc["base_corpus_digest"] != v12.DIGEST
        or len(doc["cases"]) != 24
        or len({c["id"] for c in doc["cases"]}) != 24
    ):
        raise ValueError("invalid_extension")
    return doc


def document(source, args, q, policy):
    """Fixed fixture schema and policy description; no oracle or label input."""
    a, b = source.exchanges

    def member(e):
        return dict(
            occurrence_id=e.occurrence_id,
            request_id=e.messages[0].core.id,
            response_id=e.messages[1].core.id,
        )

    doc = dict(
        schema_version="tenant-read-policy.h13g2.v1",
        scope=args["acceptance"].model_dump(),
        question_id=q.question_id,
        anchor=member(a),
        target=member(b),
        method="GET",
        url=b.messages[0].url,
        protected_ordinal=1,
        protected_field="count",
        protected_scalar_type="integer",
        effective_subject=app.ACTOR,
        context_tenant=app.TENANT,
        resource_tenant=policy.tenant,
        tenant_namespace="fixture-tenant",
        policy_version="fixture-v12",
        authenticated=True,
        policy_complete=True,
        policy="tenant_partition_members_or_explicit_share",
        source_membership=dict(
            subject=app.ACTOR,
            tenant=app.TENANT,
            state="active",
            valid_at_observation=True,
        ),
        resource_membership=dict(
            subject=app.ACTOR,
            tenant=policy.tenant,
            state="absent",
            valid_at_observation=True,
        ),
        exception_state="none",
        grant=None,
    )
    if policy.shared:
        doc["exception_state"] = "granted"
        doc["grant"] = dict(
            audience_tenant=app.TENANT,
            grantor_tenant=policy.tenant,
            resource_tenant=policy.tenant,
            method="GET",
            url=doc["url"],
            protected_field="count",
            tenant_namespace="fixture-tenant",
            policy_version="fixture-v12",
            state="active",
            valid_at_observation=True,
            grantor_authority_declared=True,
        )
    return doc


def scenario(args, original, variant):
    if variant == "missing":
        return ReadPolicyScenario()
    doc = deepcopy(original)
    if variant == "target_member":
        doc["resource_membership"]["state"] = "active"
    elif variant == "member_unknown_grant":
        doc["resource_membership"]["state"] = "active"
        doc["exception_state"] = "unknown"
    elif variant == "unknown_membership":
        doc["resource_membership"]["state"] = "unknown"
    elif variant == "wrong_anchor":
        doc["anchor"]["response_id"] = "f" * 64
    elif variant == "wrong_response":
        doc["target"]["response_id"] = "f" * 64
    elif variant == "wrong_subject":
        doc["effective_subject"] = "different"
    elif variant == "wrong_partition":
        doc["resource_tenant"] = "different"
    elif variant == "wrong_audience":
        doc["grant"]["audience_tenant"] = "different"
    elif variant == "wrong_grantor":
        doc["grant"]["grantor_tenant"] = "different"
    elif variant == "wrong_field":
        doc["grant"]["protected_field"] = "different"
    elif variant == "wrong_url":
        doc["grant"]["url"] = "https://different.invalid/"
    elif variant == "wrong_version":
        doc["grant"]["policy_version"] = "different"
    elif variant == "expired":
        doc["grant"]["valid_at_observation"] = False
    elif variant == "unknown_grant":
        doc["grant"]["state"] = "unknown"
    elif variant == "incomplete":
        doc["policy_complete"] = False
    elif variant == "inactive_subject":
        doc["source_membership"]["state"] = "inactive"
    elif variant not in ("fixture", "alternate", "unaccepted", "wrong_digest"):
        raise ValueError("unknown_variant")
    raw = json.dumps(doc, sort_keys=True).encode()
    accepted = AcceptedReadPolicy(
        scope=args["acceptance"],
        document_digest="f" * 64
        if variant == "wrong_digest"
        else hashlib.sha256(raw).hexdigest(),
        authority="analyst_accepted_policy_description",
    )
    return ReadPolicyScenario(
        document_bytes=raw,
        accepted_policy=None if variant == "unaccepted" else accepted,
    )


def run():
    doc = load_corpus()
    base = v12.load_corpus()
    worlds = {c["id"]: c for c in base["cases"]}
    rows = []
    with (
        patch.object(socket, "socket", v12._offline),
        patch.object(socket, "getaddrinfo", v12._offline),
    ):
        prepared = {
            name: v12.prepare_discovery(base["host"], worlds[name])
            for name in sorted({c["world"] for c in doc["cases"]})
        }
        left, right = (
            prepared[name]
            for name in ("tenant-hidden-faulty", "tenant-hidden-authorized")
        )
        assert left[1] == right[1] and left[2][3] == right[2][3]
        for case in doc["cases"]:
            world = worlds[case["world"]]
            execution, raw, (source, args, report, projection) = prepared[world["id"]]
            before = source.case.model_dump()
            target = source.exchanges[execution.visible_target].occurrence_id
            q = next(
                q
                for q in report.obligations.rows
                if q.family == "response_identity"
                and q.kind == "tenant_policy"
                and q.target_occurrence_id == target
            )
            assert all(
                b.status == "UNSUPPORTED"
                for b in report.bindings
                if b.question_id == q.question_id
            )
            alternate_id = (
                "tenant-hidden-faulty"
                if world["id"].endswith("authorized")
                else "tenant-hidden-authorized"
            )
            alternate = prepared[alternate_id][0]
            current_doc = document(source, args, q, execution.policy)
            alternate_doc = document(source, args, q, alternate.policy)
            scenarios = tuple(
                scenario(
                    args,
                    alternate_doc if variant == "alternate" else current_doc,
                    variant,
                )
                for variant in case["contexts"]
            )
            result = review_shared_tenant_policy(
                source,
                **args,
                question_id=q.question_id,
                protected_ordinal=1,
                scenarios=scenarios,
            )
            assert tuple(m.occurrence_id for m in result.members) == q.occurrence_ids
            assert not any(
                (
                    result.policy_truth_verified,
                    result.membership_verified,
                    result.authorization_verified,
                    result.delivery_verified,
                    result.native_proof_created,
                    result.finding_created,
                    result.dispatch_enabled,
                    result.suppression_allowed,
                    result.proof_sufficiency_verified,
                )
            )
            assert source.case.model_dump() == before and not source.case.findings
            violation = app.oracle(execution)
            assert violation is world["expected_violation"]
            fixture_checks = []
            for variant, outcome in zip(case["contexts"], result.outcomes, strict=True):
                if variant in ("fixture", "alternate"):
                    p = alternate.policy if variant == "alternate" else execution.policy
                    expected = (
                        "DECLARED_PERMIT" if app.allowed_read(p) else "DECLARED_DENY"
                    )
                    fixture_checks.append(outcome.status == expected)
            rows.append(
                dict(
                    id=case["id"],
                    world=world["id"],
                    contexts=case["contexts"],
                    expected=case["expected"],
                    actual=result.conclusion,
                    correct=result.conclusion == case["expected"],
                    fixture_checks=fixture_checks,
                    fixture_permit=app.allowed_read(execution.policy),
                    violation=violation,
                    outcomes=[o.status for o in result.outcomes],
                    diagnostics=[o.diagnostic for o in result.outcomes],
                    capture_sha256=hashlib.sha256(raw).hexdigest(),
                    baseline_projection=projection,
                )
            )
    resolved = [
        r
        for r in rows
        if r["actual"] in ("CONDITIONAL_PERMIT", "CONDITIONAL_DENY")
        and r["contexts"] == ["fixture"]
    ]
    incorrect = sum(
        (r["actual"] == "CONDITIONAL_PERMIT") != r["fixture_permit"] for r in resolved
    )
    return dict(
        schema="srf-tenant-policy-v12-extension-result",
        corpus_sha256=DIGEST,
        base_corpus_digest=v12.DIGEST,
        independent_validation=False,
        policy_assisted=True,
        cases=rows,
        metrics=dict(
            cases=len(rows),
            correct=sum(r["correct"] for r in rows),
            conclusions=dict(Counter(r["actual"] for r in rows)),
            outcomes=dict(Counter(s for r in rows for s in r["outcomes"])),
            fixture_context_checks=sum(len(r["fixture_checks"]) for r in rows),
            fixture_context_correct=sum(sum(r["fixture_checks"]) for r in rows),
            unique_captures=len({r["capture_sha256"] for r in rows}),
            hidden_pairs_equal=1,
            fixture_resolved=len(resolved),
            incorrect_fixture_resolved=incorrect,
            counterfactual_member_permits=sum(
                r["contexts"] == ["target_member"]
                and r["actual"] == "CONDITIONAL_PERMIT"
                for r in rows
            ),
            native_proofs=0,
            confirmed_findings=0,
        ),
    )


if __name__ == "__main__":
    result = run()
    print(json.dumps(result, indent=2))
    if (
        result["metrics"]["correct"] != len(result["cases"])
        or result["metrics"]["incorrect_fixture_resolved"]
    ):
        raise SystemExit(1)
