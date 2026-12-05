"""Compare both full legacy serializations against the Phase 13.1 baseline."""

import base64
import hashlib
import io
import json
from pathlib import Path

import pytest

from srf.analyzers.business_logic import BusinessLogicOptions, analyze_business_logic
from srf.analyzers.sensitive_data import SensitiveOptions, analyze_sensitive_data
from srf.analyzers.workflow_correlation import (
    WorkflowCorrelationOptions,
    WorkflowCorrelationProfile,
    analyze_workflows,
)
from srf.core.validation import ResearchCase
from srf.integrations.http.har import import_artifact
from srf.integrations.http.models import ImportOptions

CORPUS = Path(__file__).parent / "fixtures" / "source_coverage"


@pytest.mark.parametrize("run", ["complete", "mixed", "suppressed", "partial_import"])
def test_full_legacy_serializations_match_baseline(run):
    manifest = json.loads((CORPUS / "manifest.json").read_bytes())
    spec = manifest["runs"][run]
    raw = base64.b64decode(
        (CORPUS / spec["fixture"]).read_bytes().strip(), validate=True
    )
    assert hashlib.sha256(raw).hexdigest() == spec["sha256"]
    options = spec["options"]
    imported = import_artifact(
        ResearchCase.model_validate_json(json.dumps(manifest["case"])),
        io.BytesIO(raw),
        ImportOptions.model_validate(options["import"]),
    )
    assert imported.status == spec["import_status"]
    assert imported.receipt.model_dump(mode="json") == spec["receipt"]

    profile = WorkflowCorrelationProfile.model_validate_json(
        json.dumps(options["profile"])
    )
    outputs = {
        "sensitive": analyze_sensitive_data(
            imported, SensitiveOptions.model_validate(options["sensitive"])
        ),
        "business": analyze_business_logic(
            imported,
            BusinessLogicOptions.model_validate(options["business"]),
            profile.lifecycle_profile,
        ),
        "workflow": analyze_workflows(
            imported,
            WorkflowCorrelationOptions.model_validate(options["workflow"]),
            profile,
        ),
    }
    expected = json.loads((CORPUS / f"{run}.json").read_bytes())
    assert outputs.keys() == expected.keys()
    for name, result in outputs.items():
        assert result.model_dump(mode="json") == expected[name]["model_dump"]
        assert result.model_dump_json() == expected[name]["model_dump_json"]
