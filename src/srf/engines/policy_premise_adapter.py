"""Bridge accepted read-policy documents into bounded premise comparison.

The existing native context engine remains the sole owner of outcome semantics.
This adapter only projects accepted, selected-rule documents into typed local
premise values and preserves the native reasoning report alongside comparison.
"""

import hashlib
import json

from pydantic import model_validator

from srf.core.models import DomainModel
from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .context_reasoning import (
    ContextReasoningReport,
    ReasoningScenario,
    _scenarios,
    reason_over_contexts,
)
from .evidence_decision import _unique
from .guided_verification import _matches_document, _rule, _selection
from .policy_premise_models import (
    _FIELDS,
    PolicyPremiseInput,
    PolicyPremiseReasoningError,
    PolicyPremiseReport,
    PolicyPremiseScenarioInput,
    PremiseValue,
)
from .policy_premise_reasoning import analyze_policy_premises
from .scoped_reasoning import ReasoningSelection


class PolicyPremiseAnalysis(DomainModel):
    """Native conditional reasoning plus its non-authoritative premise projection."""

    context_reasoning: ContextReasoningReport
    premise_report: PolicyPremiseReport

    @model_validator(mode="after")
    def consistent_projection(self):
        native = self.context_reasoning
        premises = self.premise_report
        selection = native.selection
        if (
            selection.rule_id != premises.rule_id
            or selection.revision != premises.revision
            or selection.descriptor_digest != premises.descriptor_digest
            or native.independently_unverified_requirements != premises.requirements
            or native.independently_unassessed_alternatives != premises.alternatives
            or native.conclusion != premises.conclusion
        ):
            raise ValueError("invalid_policy_premise_projection")
        native_rows = tuple(
            (
                row.submitted_context_digest,
                row.status,
                row.diagnostic,
                row.native_evidence_ids,
            )
            for row in native.outcomes
        )
        premise_rows = tuple(
            (
                row.context_digest,
                row.native_outcome,
                row.diagnostic,
                row.native_evidence_ids,
            )
            for row in premises.scenarios
        )
        if native_rows != premise_rows:
            raise ValueError("invalid_policy_premise_outcomes")
        return self


def _document_premises(source, spec, selected, scenario, rule_id):
    raw = scenario.context_bytes
    accepted = scenario.accepted_context
    if raw is None or accepted is None:
        return None
    digest = hashlib.sha256(raw).hexdigest()
    if (
        accepted.case != source.case.case
        or accepted.document_digest != digest
        or selected is None
    ):
        return None
    invalid = False
    document = None
    try:
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        document = spec.document.model_validate(payload)
        if (
            type(document) is not spec.document
            or document.schema_version != spec.schema
            or document.policy != spec.policy
            or not _matches_document(source, document, spec, selected)
            or selected[0][1][0].url != document.origin + document.path
        ):
            invalid = True
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        RecursionError,
        OverflowError,
    ):
        invalid = True
    if invalid or document is None:
        return None
    try:
        return tuple(
            PremiseValue(field=name, value=getattr(document, name))
            for name in sorted(_FIELDS[rule_id])
        )
    except (ValueError, TypeError, AttributeError):
        pass
    return None


def reason_over_policy_premises(
    source: ImportResult,
    *,
    raw: bytes,
    manifest: ScopeManifest,
    acceptance: AcceptedScope,
    selection: ReasoningSelection,
    scenarios: tuple[ReasoningScenario, ...] = (ReasoningScenario(),),
) -> PolicyPremiseAnalysis:
    """Run native context reasoning once, then compare accepted read premises.

    Only I01/I02/I03/D01 are supported. Business rules remain on their
    existing context-reasoning path and are rejected before native dispatch.
    """
    if (
        type(selection) is not ReasoningSelection
        or type(selection.rule_id) is not str
        or selection.rule_id not in _FIELDS
    ):
        raise PolicyPremiseReasoningError("invalid_input")

    checked = _scenarios(scenarios)
    reasoning = reason_over_contexts(
        source,
        raw=raw,
        manifest=manifest,
        acceptance=acceptance,
        selection=selection,
        scenarios=tuple(row for _, row in checked),
    )
    if reasoning.selection != selection or tuple(
        row.submitted_context_digest or "" for row in reasoning.outcomes
    ) != tuple(key for key, _ in checked):
        raise PolicyPremiseReasoningError("invalid_input")
    rule_id = reasoning.selection.rule_id
    spec = _rule(rule_id)
    if spec is None or rule_id not in _FIELDS:
        raise PolicyPremiseReasoningError("invalid_input")
    selected = _selection(source, spec, reasoning.selection.positions)
    by_digest = {key or None: row for key, row in checked}
    premise_scenarios = []
    for outcome in reasoning.outcomes:
        key = outcome.submitted_context_digest
        if key not in by_digest:
            raise PolicyPremiseReasoningError("invalid_input")
        scenario = by_digest[key]
        premises = ()
        if outcome.status == "blocked":
            document_status = "blocked"
        elif outcome.status == "context_required":
            document_status = (
                "not_provided"
                if outcome.diagnostic == "context_missing"
                else "unaccepted"
            )
        elif scenario.context_bytes is None:
            document_status = "not_provided"
        else:
            parsed = _document_premises(source, spec, selected, scenario, rule_id)
            if parsed is None:
                if outcome.status in ("evidence_satisfied", "refuted"):
                    raise PolicyPremiseReasoningError("invalid_input")
                document_status = "invalid"
            else:
                premises = parsed
                document_status = "parsed"
        premise_scenarios.append(
            PolicyPremiseScenarioInput(
                context_digest=key,
                native_outcome=outcome.status,
                diagnostic=outcome.diagnostic,
                premise_document_status=document_status,
                premises=premises,
                native_evidence_ids=outcome.native_evidence_ids,
            )
        )
    request = PolicyPremiseInput(
        rule_id=rule_id,
        revision=reasoning.selection.revision,
        descriptor_digest=reasoning.selection.descriptor_digest,
        requirements=reasoning.independently_unverified_requirements,
        alternatives=reasoning.independently_unassessed_alternatives,
        scenarios=tuple(premise_scenarios),
    )
    premise_report = analyze_policy_premises(request)
    return PolicyPremiseAnalysis(
        context_reasoning=reasoning,
        premise_report=premise_report,
    )
