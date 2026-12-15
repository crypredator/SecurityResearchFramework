"""Bounded local import preferences; no authorization or research data."""

import json
import os
import stat
from dataclasses import dataclass, replace
from pathlib import Path
from tempfile import NamedTemporaryFile

from srf.cli import _is_network_path
from srf.integrations.http.models import DEFAULT_HAR_MIB, MAX_HAR_MIB, ImportLimits

SLOTS = ("Standard", "Focused", "Large capture")
MAX_PROFILE_ENTRIES = ImportLimits().max_entries
_LIMIT = 512


class ResearchProfileError(OSError):
    """Fixed diagnostic without local paths or content."""


@dataclass(frozen=True)
class ImportProfile:
    budget_mib: int
    max_entries: int

    def __post_init__(self):
        if (
            type(self.budget_mib) is not int
            or not 1 <= self.budget_mib <= MAX_HAR_MIB
            or type(self.max_entries) is not int
            or not 1 <= self.max_entries <= MAX_PROFILE_ENTRIES
        ):
            raise ValueError("Invalid research import limits.")


@dataclass(frozen=True)
class ResearchProfiles:
    selected: int = 0
    slots: tuple[ImportProfile, ...] = (
        ImportProfile(DEFAULT_HAR_MIB, MAX_PROFILE_ENTRIES),
        ImportProfile(8, 1000),
        ImportProfile(MAX_HAR_MIB, MAX_PROFILE_ENTRIES),
    )

    def __post_init__(self):
        if (
            type(self.selected) is not int
            or not 0 <= self.selected < len(SLOTS)
            or type(self.slots) is not tuple
            or len(self.slots) != len(SLOTS)
            or any(type(slot) is not ImportProfile for slot in self.slots)
        ):
            raise ValueError("Invalid research profiles.")
        for slot in self.slots:
            ImportProfile(slot.budget_mib, slot.max_entries)

    @property
    def current(self) -> ImportProfile:
        return self.slots[self.selected]

    def apply(self, index: int, profile: ImportProfile) -> "ResearchProfiles":
        if type(index) is not int or not 0 <= index < len(SLOTS):
            raise ValueError("Invalid research profile selection.")
        slots = list(self.slots)
        slots[index] = profile
        return replace(self, selected=index, slots=tuple(slots))


def _encode(profiles: ResearchProfiles) -> bytes:
    if type(profiles) is not ResearchProfiles:
        raise ValueError("Invalid research profiles.")
    profiles = ResearchProfiles(profiles.selected, profiles.slots)
    data = {
        "schema_version": 1,
        "selected": profiles.selected,
        "slots": [[p.budget_mib, p.max_entries] for p in profiles.slots],
    }
    return (json.dumps(data, separators=(",", ":")) + "\n").encode("ascii")


def _validate_local_path(path: Path) -> None:
    if not path.is_absolute() or _is_network_path(path):
        raise OSError
    if os.name == "nt" and (
        len(path.drive) != 2 or ":" in str(path)[2:] or path.is_reserved()
    ):
        raise OSError
    # Reject existing symlink/reparse ancestors before descending into them.
    for component in (*reversed(path.parents), path):
        try:
            info = component.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or (
            getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise OSError


def load_research_profiles(path: Path) -> ResearchProfiles:
    try:
        _validate_local_path(path)
        try:
            info = path.lstat()
        except FileNotFoundError:
            return ResearchProfiles()
        if not stat.S_ISREG(info.st_mode) or info.st_size > _LIMIT:
            raise OSError
        with path.open("rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise OSError
            data = handle.read(_LIMIT + 1)
        if len(data) > _LIMIT:
            raise ValueError
        raw = json.loads(data)
        if type(raw) is not dict or set(raw) != {"schema_version", "selected", "slots"}:
            raise ValueError
        if type(raw["schema_version"]) is not int or raw["schema_version"] != 1:
            raise ValueError
        slots = raw["slots"]
        if type(slots) is not list or len(slots) != len(SLOTS):
            raise ValueError
        if any(type(slot) is not list or len(slot) != 2 for slot in slots):
            raise ValueError
        profiles = ResearchProfiles(
            raw["selected"], tuple(ImportProfile(*slot) for slot in slots)
        )
        if _encode(profiles) != data:
            raise ValueError
        return profiles
    except (OSError, ValueError, TypeError, RecursionError):
        raise ResearchProfileError("Cannot load research profiles.") from None


def save_research_profiles(path: Path, profiles: ResearchProfiles) -> None:
    data = _encode(profiles)
    temporary = None
    try:
        _validate_local_path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            info = path.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(info.st_mode):
                raise OSError
        with NamedTemporaryFile(
            mode="wb", prefix=".research-import-", dir=path.parent, delete=False
        ) as handle:
            temporary = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        temporary = None
    except OSError:
        raise ResearchProfileError("Cannot save research profiles.") from None
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
