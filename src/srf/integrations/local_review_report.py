"""Local evidence report draft for explicitly supplied declaration contracts."""

from .local_contract_workflow import ReplayStatus
from .local_review_packet import (
    LocalReviewPacket,
    build_packet,
    packet_result,
    replay_packet,
)


def draft_review_report(
    packet: LocalReviewPacket,
    python_bytes: bytes,
    python_contract: bytes,
    toml_bytes: bytes,
    toml_contract: bytes,
) -> dict:
    """Reproduce a trusted local packet; never establish authority or runtime facts."""
    replay = replay_packet(
        packet, python_bytes, python_contract, toml_bytes, toml_contract
    )
    reproduced = (
        replay.python is ReplayStatus.REPRODUCED
        and replay.toml is ReplayStatus.REPRODUCED
    )
    result = {
        "schema_version": 1,
        "report_kind": "local_declaration_review_draft",
        "replay": {"python": replay.python.value, "toml": replay.toml.value},
        "authority_context": {
            "origin": "caller_supplied",
            "source_authenticity": "not_verified",
            "ownership": "not_verified",
            "contract_authority": "not_verified",
            "authorization": "not_verified",
            "independent_origin": "not_verified",
        },
        "missing_context": [
            "source_to_configuration_relationship",
            "runtime_bindings_and_behavior",
            "effective_configuration_and_overrides",
            "contract_completeness_and_applicability",
        ],
        "privacy_review": {
            "projection": "local_indexed_observations_only",
            "potentially_sensitive": True,
            "human_review": "pending",
            "sharing_approval": "not_established",
        },
        "assessment": "unresolved",
        "report_disposition": "hold",
        "observations": None,
        "declared_contract_disposition": None,
    }
    if reproduced:
        projection = packet_result(packet, details=True)
        result["observations"] = projection["local_observations"]
        result["declared_contract_disposition"] = projection["disposition"]
    else:
        result["missing_context"].append("reproducible_packet")
    return result


def review_report_from_inputs(
    python_bytes: bytes,
    python_contract: bytes,
    toml_bytes: bytes,
    toml_contract: bytes,
) -> dict:
    """Create and reproduce a fresh local packet using the same supplied bytes."""
    inputs = (python_bytes, python_contract, toml_bytes, toml_contract)
    return draft_review_report(build_packet(*inputs), *inputs)
