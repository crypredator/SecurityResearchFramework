"""Local display preferences only; never persist research state."""

import os
import stat
from pathlib import Path
from tempfile import NamedTemporaryFile

from .profile_preferences import DisplayProfile

_PAYLOADS = {
    DisplayProfile.STANDARD: b'{"schema_version":1,"profile":"standard"}\n',
    DisplayProfile.COMPACT: b'{"schema_version":1,"profile":"compact"}\n',
}
_LIMIT = 128


class DisplaySettingsError(OSError):
    """Fixed diagnostic without local file paths."""


def default_settings_path() -> Path | None:
    base = os.environ.get("LOCALAPPDATA")
    if not base or not Path(base).is_absolute():
        return None
    return Path(base) / "SRF" / "display.json"


def load_display_profile(path: Path) -> DisplayProfile:
    """Read only the two canonical representations written by this module."""
    try:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return DisplayProfile.STANDARD
        if not stat.S_ISREG(info.st_mode) or info.st_size > _LIMIT:
            raise OSError("invalid settings")
        with path.open("rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise OSError("invalid settings")
            data = handle.read(_LIMIT + 1)
        for profile, payload in _PAYLOADS.items():
            if data == payload:
                return profile
    except OSError:
        pass
    raise DisplaySettingsError("Cannot load display settings.")


def save_display_profile(path: Path, profile: DisplayProfile) -> None:
    """Replace the dedicated settings file after a successful temporary write."""
    if type(profile) is not DisplayProfile:
        raise ValueError("Unsupported display profile.")
    temporary = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            info = path.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(info.st_mode):
                raise OSError("invalid settings")
        with NamedTemporaryFile(
            mode="wb", prefix=".display-", dir=path.parent, delete=False
        ) as handle:
            temporary = Path(handle.name)
            handle.write(_PAYLOADS[profile])
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        temporary = None
        return
    except OSError:
        pass
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
    raise DisplaySettingsError("Cannot save display settings.")
