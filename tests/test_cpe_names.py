"""Independent synthetic acceptance of the Codex CPE name algorithm."""

import itertools
from dataclasses import FrozenInstanceError

import pytest

from srf.knowledge.cpe_names import (
    Attribute,
    CpeNameError,
    Relation,
    compare_attributes,
    compare_names,
    parse_name,
)


def name(
    *,
    part="a",
    vendor="Example",
    product="Widget",
    version="1.2.3",
    update="*",
    edition="*",
    language="*",
    sw_edition="*",
    target_sw="*",
    target_hw="*",
    other="*",
):
    return "cpe:2.3:" + ":".join(
        (
            part,
            vendor,
            product,
            version,
            update,
            edition,
            language,
            sw_edition,
            target_sw,
            target_hw,
            other,
        )
    )


def attr(value):
    return parse_name(name(vendor=value))[1]


def relation(source, target):
    return compare_names(parse_name(source), parse_name(target))


def test_field_positions_and_case_preserving_decoding():
    parsed = parse_name(
        name(
            vendor=r"Foo\:Bar",
            product=r"Widget\\Pro",
            version=r"1.2.3\+BUILD",
            update=r"sp\?",
            edition=r"edition\*",
            language="en-US",
            sw_edition="Pro",
            target_sw="Linux",
            target_hw="X64",
            other="-",
        )
    )
    assert len(parsed) == 11
    assert tuple(item.value for item in parsed[:10]) == (
        "a",
        "Foo:Bar",
        "Widget\\Pro",
        "1.2.3+BUILD",
        "sp?",
        "edition*",
        "en-US",
        "Pro",
        "Linux",
        "X64",
    )
    assert parsed[10].kind == "na"
    assert parsed[4].kind == parsed[5].kind == "literal"
    with pytest.raises(FrozenInstanceError):
        parsed[1].value = "changed"


@pytest.mark.parametrize(
    ("source", "target", "expected"),
    [
        ("*", "*", Relation.EQUAL),
        ("*", "-", Relation.SUPERSET),
        ("*", "foo", Relation.SUPERSET),
        ("*", "foo*", Relation.UNDEFINED),
        ("-", "*", Relation.SUBSET),
        ("-", "-", Relation.EQUAL),
        ("-", "foo", Relation.DISJOINT),
        ("-", "foo*", Relation.UNDEFINED),
        ("foo", "FOO", Relation.EQUAL),
        ("foo", "bar", Relation.DISJOINT),
        ("foo", "foo*", Relation.UNDEFINED),
        ("foo", "-", Relation.DISJOINT),
        ("foo", "*", Relation.SUBSET),
        ("foo*", "foobar", Relation.SUPERSET),
        ("foo*", "barfoo", Relation.DISJOINT),
        ("foo*", "*", Relation.SUBSET),
        ("foo*", "-", Relation.DISJOINT),
        ("foo*", "foo*", Relation.UNDEFINED),
    ],
)
def test_nist_attribute_relation_table(source, target, expected):
    assert compare_attributes(attr(source), attr(target)) is expected


@pytest.mark.parametrize(
    ("source", "target", "expected"),
    [
        ("abc*", "ABC", Relation.SUPERSET),
        ("abc*", "ABCdef", Relation.SUPERSET),
        ("abc*", "xabc", Relation.DISJOINT),
        ("*abc", "xabc", Relation.SUPERSET),
        ("*abc", "abcx", Relation.DISJOINT),
        ("?abc", "abc", Relation.SUPERSET),
        ("?abc", "xabc", Relation.SUPERSET),
        ("?abc", "xxabc", Relation.DISJOINT),
        ("abc??", "abc", Relation.SUPERSET),
        ("abc??", "abcxy", Relation.SUPERSET),
        ("abc??", "abcxyz", Relation.DISJOINT),
        ("??abc??", "xyabcz", Relation.SUPERSET),
        ("??abc??", "xyzabc", Relation.DISJOINT),
        ("*abc*", "xxabcxx", Relation.SUPERSET),
        ("*abc?", "xxabcx", Relation.SUPERSET),
        ("*abc?", "xxabcxx", Relation.DISJOINT),
        ("?abc*", "xabcxxxx", Relation.SUPERSET),
        ("?abc*", "xxabcxxxx", Relation.DISJOINT),
        ("*aba?", "ababa", Relation.SUPERSET),
        ("?aba?", "ababa", Relation.DISJOINT),
        (r"a\*b", r"a\*b", Relation.EQUAL),
        (r"a\*b", "axxb", Relation.DISJOINT),
        (r"a\?b*", r"a\?b-tail", Relation.SUPERSET),
        (r"\*foo*", r"\*foobar", Relation.SUPERSET),
        (r"\*", "*", Relation.SUBSET),
        (r"\*", r"\*", Relation.EQUAL),
        (r"\?", r"\?", Relation.EQUAL),
        ("a-b", "a-b", Relation.EQUAL),
    ],
)
def test_wildcards_and_escaped_literals(source, target, expected):
    assert compare_attributes(attr(source), attr(target)) is expected


def test_name_aggregation():
    assert relation(name(), name(vendor="EXAMPLE")) is Relation.EQUAL
    assert relation(name(vendor="*"), name()) is Relation.SUPERSET
    assert relation(name(), name(vendor="*")) is Relation.SUBSET
    assert (
        relation(name(vendor="*", edition="pro"), name(edition="*"))
        is Relation.UNDEFINED
    )
    assert (
        relation(
            name(vendor="*", edition="pro"), name(product="Different", edition="*")
        )
        is Relation.DISJOINT
    )
    assert relation(name(), name(version="1.*")) is Relation.UNDEFINED
    assert relation(name(product="Other"), name(version="1.*")) is Relation.DISJOINT


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "cpe:/a:example:widget:1.2.3",
        "CPE:2.3:a:example:widget:1.2.3:*:*:*:*:*:*:*",
        name()[:-2],
        name() + ":*",
        name(vendor=""),
        name(vendor="with space"),
        name(vendor="line\nbreak"),
        name(vendor="null\x00byte"),
        name(vendor="unicode\u00e9"),
        name(vendor=r"\a"),
        name(vendor=r"\."),
        name(vendor=r"\_"),
        name(vendor=r"\-"),
        name(other="dangling\\"),
        name(vendor="a:b"),
        name(vendor="a+b"),
        name(vendor="a/b"),
        name(vendor="a%b"),
        name(vendor="a*b"),
        name(vendor="a?b"),
        name(vendor="**abc"),
        name(vendor="abc**"),
        name(vendor="*?abc"),
        name(vendor="abc?*"),
        name(vendor="??"),
        name(vendor="*?"),
        name(part="x"),
        name(part="app"),
        name(part="a*"),
        name(language="e"),
        name(language="english"),
        name(language="en-usa"),
        name(language="en-1"),
        name(language="en*"),
        name(vendor="a" * 2048),
        None,
        42,
    ],
)
def test_reject_malformed_names_with_fixed_diagnostic(bad):
    with pytest.raises(CpeNameError, match=r"^invalid_cpe_name$"):
        parse_name(bad)


@pytest.mark.parametrize(
    "bad",
    [
        name(part="*"),
        name(part="-"),
        name(vendor="*"),
        name(vendor="-"),
        name(product="*"),
        name(product="-"),
        name(version="*"),
        name(version="-"),
        name(version="1.*"),
        name(target_sw="linux*"),
    ],
)
def test_inventory_requires_concrete_identity_and_no_patterns(bad):
    parse_name(bad)
    with pytest.raises(CpeNameError, match=r"^invalid_cpe_name$"):
        parse_name(bad, inventory=True)


def test_inventory_optional_logical_values_and_language():
    parsed = parse_name(name(update="-", language="en-001"), inventory=True)
    assert parsed[4].kind == "na"
    assert parsed[5].kind == "any"
    assert parsed[6].value == "en-001"


def test_invalid_tuple_length_is_rejected():
    parsed = parse_name(name())
    with pytest.raises(CpeNameError, match=r"^invalid_cpe_name$"):
        compare_names(parsed[:-1], parsed)


@pytest.mark.parametrize(
    ("left", "right"), tuple(itertools.product(("", "?", "??", "*"), repeat=2))
)
def test_wildcard_exhaustive_small_oracle(left, right):
    source = attr(left + "ab" + right)

    def permitted(length, edge):
        return edge == "*" or length <= len(edge)

    for size in range(1, 7):
        for sequence in itertools.product("ab", repeat=size):
            candidate = "".join(sequence)
            expected = any(
                candidate[start : start + 2] == "ab"
                and permitted(start, left)
                and permitted(size - start - 2, right)
                for start in range(size - 1)
            )
            result = compare_attributes(source, attr(candidate))
            if not left and not right:
                assert result is (Relation.EQUAL if expected else Relation.DISJOINT)
            else:
                assert result is (Relation.SUPERSET if expected else Relation.DISJOINT)


@pytest.mark.parametrize(
    ("kind", "value", "leading", "trailing"),
    [
        (42, "", "", ""),
        ("unknown", "abc", "", ""),
        ("any", "abc", "", ""),
        ("na", "", "*", ""),
        ("literal", "", "", ""),
        ("literal", "a" * 2049, "", ""),
        ("literal", "with space", "", ""),
        ("literal", "abc", "*", ""),
        ("literal", "-", "", ""),
        ("pattern", "abc", "", ""),
        ("pattern", "abc", "*?", ""),
        ("pattern", "abc", "", "**"),
    ],
)
def test_direct_attribute_construction_is_validated(kind, value, leading, trailing):
    with pytest.raises(CpeNameError, match=r"^invalid_cpe_name$"):
        Attribute(kind, value, leading, trailing)


def test_comparison_rejects_non_attributes_and_invalid_name_shapes():
    parsed = parse_name(name())
    for bad in (None, "not-an-attribute", 42):
        with pytest.raises(CpeNameError, match=r"^invalid_cpe_name$"):
            compare_attributes(parsed[0], bad)
        with pytest.raises(CpeNameError, match=r"^invalid_cpe_name$"):
            compare_names(parsed, (bad, *parsed[1:]))
    with pytest.raises(CpeNameError, match=r"^invalid_cpe_name$"):
        compare_names(list(parsed), parsed)


def test_encoded_length_bound_for_parsed_and_direct_names():
    fixed = len(name(vendor=""))
    boundary = name(vendor="v" * (2048 - fixed))
    assert len(boundary) == 2048
    parsed = parse_name(boundary, inventory=True)
    assert compare_names(parsed, parsed) is Relation.EQUAL
    with pytest.raises(CpeNameError, match=r"^invalid_cpe_name$"):
        parse_name(name(vendor="v" * (2049 - fixed)))
    direct = (parsed[0], Attribute("literal", "v" * 2048), *parsed[2:])
    with pytest.raises(CpeNameError, match=r"^invalid_cpe_name$"):
        compare_names(direct, parsed)


def test_exported_helpers_match_the_internal_api():
    from srf.knowledge import (
        CpeNameError as PublicError,
    )
    from srf.knowledge import (
        CpeRelation,
        compare_cpe_names,
        parse_cpe_name,
    )

    assert PublicError is CpeNameError
    assert CpeRelation is Relation
    assert parse_cpe_name is parse_name
    assert compare_cpe_names is compare_names
