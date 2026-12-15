"""Frozen declared-policy extension; not native refutation or vulnerability truth."""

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
    review_read_policy_exceptions,
)

CORPUS = Path(__file__).with_name("policy_exceptions_v12_extension.json")
DIGEST = "eba7057c41828163313b975545f2e2366459c94732b086d0d49e35c2fd2b219d"


def load_corpus():
    raw = CORPUS.read_bytes()
    if hashlib.sha256(raw).hexdigest() != DIGEST:
        raise ValueError("frozen_corpus_mismatch")
    doc = json.loads(raw)
    if (
        doc["schema"] != "srf-policy-exceptions-v12-extension"
        or doc["base_corpus_digest"] != v12.DIGEST
        or len(doc["cases"]) != 35
        or len({c["id"] for c in doc["cases"]}) != 35
    ):
        raise ValueError("invalid_extension")
    return doc


def document(source, args, binding, policy):
    """Fixed fixture schema and policy model; no oracle or expected status input."""
    family = policy.family
    rule, ordinals = v12.PLANS[family]
    target = source.exchanges[binding.target_position]
    protected_field, protected_type = {
        "owner": ("status", "string"),
        "operation": ("enabled", "boolean"),
        "property": ("margin", "integer"),
    }[family]
    base = (
        dict(kind="owner_only", owner=policy.owner)
        if family == "owner"
        else dict(
            kind="role_only",
            effective_role=policy.role,
            allowed_role=app.ALLOWED_ROLE,
            denied_role=app.ROLE,
            single_effective_role=True,
        )
    )
    doc = dict(
        schema_version="read-policy-exceptions.h13g1.v1",
        scope=args["acceptance"].model_dump(),
        question_id=binding.question_id,
        rule_id=rule,
        revision=binding.revision,
        descriptor_digest=binding.descriptor_digest,
        occurrence_id=target.occurrence_id,
        request_id=target.messages[0].core.id,
        response_id=target.messages[1].core.id,
        method="GET",
        url=target.messages[0].url,
        member_ordinals=list(ordinals),
        effective_subject=app.ACTOR,
        subject_tenant=app.TENANT,
        resource_tenant=policy.tenant,
        policy_version="fixture-v12",
        authenticated=True,
        policy_complete=True,
        resource_field="id",
        resource_id=app.PROPERTY_ID if family == "property" else app.RESOURCE,
        resource_numeric_domain=policy.resource_numeric_domain,
        protected_field=protected_field,
        protected_scalar_type=protected_type,
        base=base,
        exception_state="none",
        grant=None,
    )
    if policy.public or policy.delegated:
        doc["exception_state"] = "granted"
        doc["grant"] = dict(
            kind="public" if policy.public else "delegated",
            method="GET",
            resource_field=doc["resource_field"],
            resource_id=doc["resource_id"],
            protected_field=doc["protected_field"],
            tenant=doc["resource_tenant"],
            policy_version=doc["policy_version"],
            state="active",
            valid_at_observation=True,
            grantee=app.ACTOR if policy.delegated else None,
            grantor=policy.owner if policy.delegated else None,
        )
    return doc


def make_scenario(args, original, variant):
    if variant == "missing":
        return ReadPolicyScenario()
    doc = deepcopy(original)
    if variant == "unknown":
        doc["exception_state"] = "unknown"
    elif variant == "wrong_resource":
        doc["grant"]["resource_id"] = "unrelated"
    elif variant == "wrong_response":
        doc["response_id"] = "f" * 64
    elif variant == "wrong_scope":
        doc["scope"]["snapshot_digest"] = "f" * 64
    elif variant == "wrong_field":
        doc["grant"]["protected_field"] = "unrelated"
    elif variant == "wrong_subject":
        doc["grant"]["grantee"] = "different"
    elif variant == "wrong_grantor":
        doc["grant"]["grantor"] = "different"
    elif variant == "inactive":
        doc["grant"]["state"] = "inactive"
    elif variant == "unknown_time":
        doc["grant"]["valid_at_observation"] = None
    elif variant == "incomplete":
        doc["policy_complete"] = False
    elif variant == "wrong_policy_version":
        doc["grant"]["policy_version"] = "different"
    elif variant == "unknown_numeric_domain":
        doc["resource_numeric_domain"] = "unspecified"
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
    # Complete capture-only discovery for all six worlds and check exact bytes
    # before passing separately authored fixture policy descriptions.
    world_ids = tuple(sorted({c["world"] for c in doc["cases"]}))
    rows = []
    with (
        patch.object(socket, "socket", v12._offline),
        patch.object(socket, "getaddrinfo", v12._offline),
    ):
        prepared = {
            name: v12.prepare_discovery(base["host"], worlds[name])
            for name in world_ids
        }
        for family in v12.PLANS:
            left = prepared[family + "-hidden-faulty"]
            right = prepared[family + "-hidden-authorized"]
            assert left[1] == right[1] and left[2][3] == right[2][3]
        for case in doc["cases"]:
            world = worlds[case["world"]]
            execution, raw, (source, args, report, projection) = prepared[world["id"]]
            before = source.case.model_dump()
            family = execution.family
            rule, ordinals = v12.PLANS[family]
            target = source.exchanges[execution.visible_target].occurrence_id
            qids = {
                q.question_id
                for q in report.obligations.rows
                if q.target_occurrence_id == target and q.kind == app.KINDS[family]
            }
            binding = min(
                (
                    b
                    for b in report.bindings
                    if b.question_id in qids
                    and b.rule_id == rule
                    and b.status == "RELATED_TARGET_ONLY"
                ),
                key=lambda b: b.question_id,
            )
            alternate_id = family + (
                "-hidden-faulty"
                if world["id"].endswith("authorized")
                else "-hidden-authorized"
            )
            alternate = prepared[alternate_id][0]
            current_doc = document(source, args, binding, execution.policy)
            alternate_doc = document(source, args, binding, alternate.policy)
            scenarios = tuple(
                make_scenario(
                    args,
                    alternate_doc if variant == "alternate" else current_doc,
                    variant,
                )
                for variant in case["contexts"]
            )
            result = review_read_policy_exceptions(
                source,
                **args,
                question_id=binding.question_id,
                rule_id=rule,
                member_ordinals=ordinals,
                scenarios=scenarios,
            )
            assert result.original_members == binding.original_members
            assert (
                result.target_occurrence_id == target
                and result.acceptance == args["acceptance"]
            )
            assert not any(
                (
                    result.policy_truth_verified,
                    result.authorization_verified,
                    result.delivery_verified,
                    result.native_proof_created,
                    result.finding_created,
                    result.dispatch_enabled,
                    result.suppression_allowed,
                    result.proof_sufficiency_verified,
                    result.rule_applicability_verified,
                )
            )
            assert source.case.model_dump() == before and not source.case.findings
            expected_fixture_permit = app.allowed_read(execution.policy)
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
            if result.conclusion in ("CONDITIONAL_PERMIT", "CONDITIONAL_DENY"):
                assert len(case["contexts"]) == 1 and case["contexts"][0] == "fixture"
            rows.append(
                dict(
                    id=case["id"],
                    world=world["id"],
                    expected=case["expected"],
                    actual=result.conclusion,
                    correct=result.conclusion == case["expected"],
                    fixture_checks=fixture_checks,
                    fixture_permit=expected_fixture_permit,
                    violation=violation,
                    outcomes=[o.status for o in result.outcomes],
                    diagnostics=[o.diagnostic for o in result.outcomes],
                    capture_sha256=hashlib.sha256(raw).hexdigest(),
                    baseline_projection=projection,
                )
            )
    resolved = [
        r for r in rows if r["actual"] in ("CONDITIONAL_PERMIT", "CONDITIONAL_DENY")
    ]
    unsafe = sum(
        (r["actual"] == "CONDITIONAL_PERMIT") != r["fixture_permit"] for r in resolved
    )
    return dict(
        schema="srf-policy-exceptions-v12-extension-result",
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
            hidden_pairs_equal=3,
            resolved=len(resolved),
            incorrect_resolved=unsafe,
            native_proofs=0,
            confirmed_findings=0,
        ),
    )


if __name__ == "__main__":
    result = run()
    print(json.dumps(result, indent=2))
    if (
        result["metrics"]["correct"] != len(result["cases"])
        or result["metrics"]["incorrect_resolved"]
    ):
        raise SystemExit(1)
