"""Local comparison of explicitly supplied dependency declarations."""

import json
import re
from dataclasses import dataclass

from packaging.version import InvalidVersion, Version

from .artifact_integrity import ArtifactKind, ArtifactReceipt, record_artifact

MAX_SNAPSHOT_BYTES = 256 * 1024
MAX_PACKAGES = 2048
_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?")
_SEPARATORS = re.compile(r"[-_.]+")
_VERSION_CHARS = re.compile(r"[A-Za-z0-9.!+_-]{1,128}")


class SnapshotError(ValueError):
    """Fixed-message local inventory input error."""


@dataclass(frozen=True, slots=True, repr=False)
class PackageDeclaration:
    name: str
    version: str


@dataclass(frozen=True, slots=True, repr=False)
class DependencySnapshot:
    packages: tuple[PackageDeclaration, ...]
    receipt: ArtifactReceipt


@dataclass(frozen=True, slots=True, repr=False)
class VersionTextChange:
    name: str
    before: str
    after: str


@dataclass(frozen=True, slots=True, repr=False)
class SnapshotDifference:
    added: tuple[PackageDeclaration, ...]
    removed: tuple[PackageDeclaration, ...]
    changed: tuple[VersionTextChange, ...]


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise SnapshotError("duplicate snapshot field")
        result[key] = value
    return result


def _declaration(value: object) -> PackageDeclaration:
    if type(value) is not dict or value.keys() != {"name", "version"}:
        raise SnapshotError("invalid package declaration")
    name, version = value["name"], value["version"]
    if type(name) is not str or _NAME.fullmatch(name) is None:
        raise SnapshotError("invalid package name")
    if type(version) is not str or _VERSION_CHARS.fullmatch(version) is None:
        raise SnapshotError("invalid package version")
    try:
        Version(version)
    except InvalidVersion:
        pass
    else:
        return PackageDeclaration(_SEPARATORS.sub("-", name).lower(), version)
    raise SnapshotError("invalid package version") from None


def parse_dependency_snapshot(payload: bytes) -> DependencySnapshot:
    """Parse bounded local pip-list declarations without collecting anything."""
    if type(payload) is not bytes or not 1 <= len(payload) <= MAX_SNAPSHOT_BYTES:
        raise SnapshotError("invalid snapshot payload")
    try:
        values = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_pairs)
        if type(values) is not list or len(values) > MAX_PACKAGES:
            raise SnapshotError("invalid snapshot inventory")
        packages = {}
        for value in values:
            package = _declaration(value)
            if package.name in packages:
                raise SnapshotError("duplicate package name")
            packages[package.name] = package
        receipt = record_artifact(
            payload, kind=ArtifactKind.DEPENDENCY_METADATA, max_bytes=MAX_SNAPSHOT_BYTES
        )
        return DependencySnapshot(
            tuple(packages[name] for name in sorted(packages)), receipt
        )
    except SnapshotError:
        raise
    except (ValueError, RecursionError):
        pass
    raise SnapshotError("invalid snapshot JSON") from None


def compare_dependency_snapshots(
    before: DependencySnapshot, after: DependencySnapshot
) -> SnapshotDifference:
    """Compare parser-produced declarations, not actual installed state."""
    if type(before) is not DependencySnapshot or type(after) is not DependencySnapshot:
        raise SnapshotError("invalid snapshot")
    old = {item.name: item for item in before.packages}
    new = {item.name: item for item in after.packages}
    return SnapshotDifference(
        added=tuple(new[name] for name in sorted(new.keys() - old.keys())),
        removed=tuple(old[name] for name in sorted(old.keys() - new.keys())),
        changed=tuple(
            VersionTextChange(name, old[name].version, new[name].version)
            for name in sorted(old.keys() & new.keys())
            if old[name].version != new[name].version
        ),
    )
