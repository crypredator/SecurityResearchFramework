"""Fresh-source passive effect observation API; no proof promotion."""

from srf.integrations.http.models import ImportResult
from srf.knowledge.scope_import import AcceptedScope
from srf.knowledge.scope_models import ScopeManifest

from .business_effect_context import (
    BusinessEffectError,
    prepare_business_effect_context,
)
from .business_effect_correlation import correlate_business_effects
from .business_effect_models import BusinessEffectReport


def analyze_business_effects(
    source: ImportResult, *, manifest: ScopeManifest, acceptance: AcceptedScope
) -> BusinessEffectReport:
    """Prepare a fresh scoped context and compare captured state strings."""
    context = prepare_business_effect_context(
        source, manifest=manifest, acceptance=acceptance
    )
    report = correlate_business_effects(context)
    if report.context != context:
        raise BusinessEffectError("invalid_effect_report_binding")
    return report
