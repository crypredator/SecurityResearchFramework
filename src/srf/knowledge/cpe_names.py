"""Parse CPE 2.3 formatted strings and compare their eleven attributes."""

from dataclasses import dataclass
from enum import StrEnum
from string import ascii_letters, digits, punctuation


class Relation(StrEnum):
    """Relation of a source attribute or name to its target."""

    EQUAL = "EQUAL"
    SUPERSET = "SUPERSET"
    SUBSET = "SUBSET"
    DISJOINT = "DISJOINT"
    UNDEFINED = "UNDEFINED"


class CpeNameError(ValueError):
    """Report invalid CPE input using a fixed diagnostic."""

    def __init__(self) -> None:
        super().__init__("invalid_cpe_name")


_PREFIX = "cpe:2.3:"
_FIELD_COUNT = 11
_MAX_LENGTH = 2048
_PLAIN = frozenset(ascii_letters + digits + "._-")
_ESCAPABLE = frozenset(punctuation) - frozenset("._-")


def _valid_edge(edge: str) -> bool:
    """Accept an absent edge, one asterisk, or a run of question marks."""
    return edge in ("", "*") or all(char == "?" for char in edge)


@dataclass(frozen=True, slots=True)
class Attribute:
    """Decoded attribute with a case-preserving core and unquoted wildcard edges."""

    kind: str
    value: str = ""
    leading: str = ""
    trailing: str = ""

    def __post_init__(self) -> None:
        if not all(
            isinstance(field, str)
            for field in (self.kind, self.value, self.leading, self.trailing)
        ):
            raise CpeNameError()

        if self.kind in ("any", "na"):
            if self.value or self.leading or self.trailing:
                raise CpeNameError()
            return

        if self.kind not in ("literal", "pattern") or not self.value:
            raise CpeNameError()
        if len(self.value) + len(self.leading) + len(self.trailing) > _MAX_LENGTH:
            raise CpeNameError()
        if any(char not in _PLAIN and char not in _ESCAPABLE for char in self.value):
            raise CpeNameError()

        if self.kind == "literal":
            if self.leading or self.trailing or self.value == "-":
                raise CpeNameError()
        elif not (
            (self.leading or self.trailing)
            and _valid_edge(self.leading)
            and _valid_edge(self.trailing)
        ):
            raise CpeNameError()


def _parse_field(field: str) -> Attribute:
    """Decode quoted punctuation while retaining the role of unquoted wildcards."""
    if field == "*":
        return Attribute("any")
    if field == "-":
        return Attribute("na")

    index = 0
    while index < len(field) and field[index] in "*?":
        index += 1
    leading = field[:index]

    core: list[str] = []
    while index < len(field):
        char = field[index]
        if char in "*?":
            break
        if char == "\\":
            index += 1
            if index == len(field) or field[index] not in _ESCAPABLE:
                raise CpeNameError()
            char = field[index]
        elif char not in _PLAIN:
            raise CpeNameError()
        core.append(char)
        index += 1

    trailing = field[index:]
    kind = "pattern" if leading or trailing else "literal"
    return Attribute(kind, "".join(core), leading, trailing)


def _valid_language(value: str) -> bool:
    """Check the language and optional region of a decoded ASCII literal."""
    language, separator, region = value.partition("-")
    if len(language) not in (2, 3) or not language.isalpha():
        return False
    return (
        not separator
        or (len(region) == 2 and region.isalpha())
        or (len(region) == 3 and region.isdigit())
    )


def _validate_name(name: tuple[Attribute, ...]) -> None:
    """Check tuple shape, field-specific grammar, and formatted-string length."""
    if not isinstance(name, tuple) or len(name) != _FIELD_COUNT:
        raise CpeNameError()
    length = len(_PREFIX) + _FIELD_COUNT - 1
    for attribute in name:
        if not isinstance(attribute, Attribute):
            raise CpeNameError()
        if attribute.kind in ("any", "na"):
            length += 1
        else:
            length += len(attribute.leading) + len(attribute.trailing)
            length += len(attribute.value) + sum(
                char in _ESCAPABLE for char in attribute.value
            )
        if length > _MAX_LENGTH:
            raise CpeNameError()

    part = name[0]
    if part.kind not in ("any", "na") and (
        part.kind != "literal" or part.value.lower() not in ("a", "o", "h")
    ):
        raise CpeNameError()
    language = name[6]
    if language.kind not in ("any", "na") and (
        language.kind != "literal" or not _valid_language(language.value)
    ):
        raise CpeNameError()


def parse_name(text: str, *, inventory: bool = False) -> tuple[Attribute, ...]:
    """Parse eleven CPE fields, splitting only at unquoted colon delimiters.

    Inventory names require literal part, vendor, product, and version fields
    and permit only literals or logical values in subsequent fields.
    """
    if (
        not isinstance(text, str)
        or len(text) > _MAX_LENGTH
        or not text.startswith(_PREFIX)
        or any(not "!" <= char <= "~" for char in text)
    ):
        raise CpeNameError()

    attributes: list[Attribute] = []
    start = index = len(_PREFIX)
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == ":":
            attributes.append(_parse_field(text[start:index]))
            if len(attributes) >= _FIELD_COUNT:
                raise CpeNameError()
            start = index + 1
        index += 1
    attributes.append(_parse_field(text[start:]))
    name = tuple(attributes)
    _validate_name(name)
    if inventory and (
        any(attribute.kind != "literal" for attribute in name[:4])
        or any(attribute.kind == "pattern" for attribute in name[4:])
    ):
        raise CpeNameError()
    return name


def _matches(pattern: Attribute, literal: str) -> bool:
    """Find a core occurrence whose two unmatched lengths fit the wildcard edges."""
    core = pattern.value.lower()
    text = literal.lower()
    spare = len(text) - len(core)
    if spare < 0:
        return False

    first = 0 if pattern.trailing == "*" else max(0, spare - len(pattern.trailing))
    last = spare if pattern.leading == "*" else min(spare, len(pattern.leading))
    return first <= last and text.find(core, first, last + len(core)) >= 0


def compare_attributes(source: Attribute, target: Attribute) -> Relation:
    """Return the source-to-target relation, treating target patterns as undefined."""
    if not isinstance(source, Attribute) or not isinstance(target, Attribute):
        raise CpeNameError()
    if target.kind == "pattern":
        return Relation.UNDEFINED
    if source.kind == "any":
        return Relation.EQUAL if target.kind == "any" else Relation.SUPERSET
    if target.kind == "any":
        return Relation.SUBSET
    if source.kind == "na" or target.kind == "na":
        return Relation.EQUAL if source.kind == target.kind else Relation.DISJOINT
    if source.kind == "pattern":
        return (
            Relation.SUPERSET if _matches(source, target.value) else Relation.DISJOINT
        )
    return (
        Relation.EQUAL
        if source.value.lower() == target.value.lower()
        else Relation.DISJOINT
    )


def compare_names(
    source: tuple[Attribute, ...], target: tuple[Attribute, ...]
) -> Relation:
    """Aggregate field relations after validating both complete names.

    A disjoint field dominates. Otherwise an undefined field or a mixture of
    proper subset and proper superset relations makes the result undefined.
    """
    _validate_name(source)
    _validate_name(target)
    relations = {
        compare_attributes(left, right)
        for left, right in zip(source, target, strict=True)
    }
    if Relation.DISJOINT in relations:
        return Relation.DISJOINT
    if Relation.UNDEFINED in relations:
        return Relation.UNDEFINED
    relations.discard(Relation.EQUAL)
    if not relations:
        return Relation.EQUAL
    if len(relations) == 1:
        return relations.pop()
    return Relation.UNDEFINED
