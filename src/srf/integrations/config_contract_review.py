"""Offline comparison of explicit scalar contracts and local TOML declarations."""

import json
import tomllib
from dataclasses import dataclass
from enum import StrEnum

from .artifact_integrity import ArtifactKind, ArtifactReceipt, record_artifact

MAX_CONFIG_BYTES = 256 * 1024
MAX_CONTRACT_BYTES = 64 * 1024
MAX_REQUIREMENTS = 256
MAX_PATH_DEPTH = 8


class ConfigReviewError(ValueError):
    """Fixed-message local input error."""


class ConfigStatus(StrEnum):
    MATCH = "match"
    VALUE_MISMATCH = "value_mismatch"
    TYPE_MISMATCH = "type_mismatch"
    NOT_DECLARED = "not_declared"
    PATH_BLOCKED = "path_blocked"


@dataclass(frozen=True, slots=True, repr=False)
class ConfigEntry:
    requirement_index: int
    status: ConfigStatus


@dataclass(frozen=True, slots=True, repr=False)
class ConfigReview:
    config_receipt: ArtifactReceipt
    contract_receipt: ArtifactReceipt
    entries: tuple[ConfigEntry, ...]


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ConfigReviewError("duplicate contract field")
        result[key] = value
    return result


def _parse_contract(payload: bytes) -> list:
    if type(payload) is not bytes or not 1 <= len(payload) <= MAX_CONTRACT_BYTES:
        raise ConfigReviewError("invalid contract payload")
    try:
        values = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_pairs)
        if type(values) is not list or len(values) > MAX_REQUIREMENTS:
            raise ConfigReviewError("invalid contract list")
        seen = set()
        for item in values:
            if type(item) is not dict or set(item) != {"path", "equals"}:
                raise ConfigReviewError("invalid requirement")
            path = item["path"]
            if (
                type(path) is not list
                or not 1 <= len(path) <= MAX_PATH_DEPTH
                or any(
                    type(part) is not str
                    or not 1 <= len(part) <= 128
                    or not part.isascii()
                    or any(ord(char) < 32 or ord(char) == 127 for char in part)
                    for part in path
                )
            ):
                raise ConfigReviewError("invalid requirement path")
            if tuple(path) in seen:
                raise ConfigReviewError("duplicate requirement path")
            seen.add(tuple(path))
            expected = item["equals"]
            if type(expected) not in (str, bool, int):
                raise ConfigReviewError("unsupported expected value")
            if type(expected) is int and not -(2**63) <= expected < 2**63:
                raise ConfigReviewError("expected integer out of range")
            if type(expected) is str and (
                len(expected) > 1024
                or any(0xD800 <= ord(char) <= 0xDFFF for char in expected)
            ):
                raise ConfigReviewError("invalid expected string")
        return values
    except ConfigReviewError:
        raise
    except (ValueError, RecursionError):
        pass
    raise ConfigReviewError("invalid contract JSON") from None


def _parse_config(payload: bytes) -> dict:
    if type(payload) is not bytes or not 1 <= len(payload) <= MAX_CONFIG_BYTES:
        raise ConfigReviewError("invalid configuration payload")
    try:
        return tomllib.loads(payload.decode("utf-8"))
    except (ValueError, RecursionError, OverflowError):
        pass
    raise ConfigReviewError("invalid TOML configuration") from None


def _evaluate(data: dict, path: list[str], expected: str | bool | int) -> ConfigStatus:
    current = data
    for part in path:
        if type(current) is not dict:
            return ConfigStatus.PATH_BLOCKED
        if part not in current:
            return ConfigStatus.NOT_DECLARED
        current = current[part]
    if type(current) is not type(expected):
        return ConfigStatus.TYPE_MISMATCH
    return ConfigStatus.MATCH if current == expected else ConfigStatus.VALUE_MISMATCH


def review_config_contract(config: bytes, contract: bytes) -> ConfigReview:
    """Compare explicit TOML literals, not effective application settings."""
    requirements = _parse_contract(contract)
    data = _parse_config(config)
    entries = tuple(
        ConfigEntry(index, _evaluate(data, item["path"], item["equals"]))
        for index, item in enumerate(requirements)
    )
    return ConfigReview(
        record_artifact(
            config, kind=ArtifactKind.CONFIGURATION, max_bytes=MAX_CONFIG_BYTES
        ),
        record_artifact(
            contract, kind=ArtifactKind.CONFIGURATION, max_bytes=MAX_CONTRACT_BYTES
        ),
        entries,
    )


def config_result(review: ConfigReview) -> dict:
    """Local aggregate counts only; no paths, literals or receipt digests."""
    if type(review) is not ConfigReview:
        raise ConfigReviewError("invalid configuration review")
    counts = dict.fromkeys((status.value for status in ConfigStatus), 0)
    for entry in review.entries:
        counts[entry.status.value] += 1
    return {
        "schema_version": 1,
        "scope": "caller_supplied_local_toml_literals",
        "requirement_count": len(review.entries),
        "counts": counts,
        "limitations": "Declarations only; not effective settings or security verdict.",
    }
