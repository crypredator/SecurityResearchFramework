"""Local HAR field-presence summary for privacy review, not a sanitizer."""

import argparse
import json
from pathlib import Path

MAX_HAR_BYTES = 2 * 1024 * 1024
MAX_ENTRIES = 10_000


class HarPrivacyError(ValueError):
    """Fixed-message input error."""


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise HarPrivacyError("duplicate HAR field")
        result[key] = value
    return result


def _object(value):
    if type(value) is not dict:
        raise HarPrivacyError("invalid HAR structure")
    return value


def _field_present(obj, key):
    # Presence alone does not establish that a value is sensitive or nonempty.
    return key in obj


def summarize_har_fields(payload: bytes) -> dict:
    """Return only aggregate field-presence counts; never include field values."""
    if type(payload) is not bytes or not 1 <= len(payload) <= MAX_HAR_BYTES:
        raise HarPrivacyError("invalid HAR payload")
    try:
        log = _object(
            _object(
                json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_pairs)
            ).get("log")
        )
        entries = log.get("entries")
        if type(entries) is not list or len(entries) > MAX_ENTRIES:
            raise HarPrivacyError("invalid HAR entry list")
        counts = dict.fromkeys(
            (
                "request_url",
                "request_headers",
                "request_cookies",
                "request_query",
                "request_body",
                "response_headers",
                "response_cookies",
                "response_content",
                "response_text",
            ),
            0,
        )
        for item in entries:
            entry = _object(item)
            request = _object(entry.get("request"))
            response = _object(entry.get("response"))
            for key, field in (
                ("request_url", "url"),
                ("request_headers", "headers"),
                ("request_cookies", "cookies"),
                ("request_query", "queryString"),
                ("request_body", "postData"),
            ):
                counts[key] += _field_present(request, field)
            for key, field in (
                ("response_headers", "headers"),
                ("response_cookies", "cookies"),
                ("response_content", "content"),
            ):
                counts[key] += _field_present(response, field)
            if "content" in response:
                counts["response_text"] += _field_present(
                    _object(response["content"]), "text"
                )
        return {
            "schema_version": 1,
            "entry_count": len(entries),
            "entries_with_field": counts,
            "limitations": (
                "Field presence only; unknown fields not assessed. "
                "Not a sanitized HAR or sharing approval."
            ),
        }
    except HarPrivacyError:
        raise
    except (ValueError, RecursionError):
        pass
    raise HarPrivacyError("invalid HAR JSON") from None


def load_selected_har_summary(path: Path) -> dict:
    """Summarize a caller-selected local file without retaining its path."""
    try:
        if not path.is_file():
            raise HarPrivacyError("HAR unavailable")
        with path.open("rb") as handle:
            payload = handle.read(MAX_HAR_BYTES + 1)
        return summarize_har_fields(payload)
    except HarPrivacyError:
        raise
    except (OSError, ValueError):
        pass
    raise HarPrivacyError("HAR unavailable or invalid") from None


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid arguments; use --help.\n")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(description="Review local HAR field presence.", allow_abbrev=False)
    parser.add_argument("har", type=Path)
    args = parser.parse_args(argv)
    try:
        result = load_selected_har_summary(args.har)
    except HarPrivacyError:
        parser.exit(1, "Cannot read or validate the selected local HAR.\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
