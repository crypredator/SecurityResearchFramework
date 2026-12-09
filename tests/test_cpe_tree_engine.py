"""Independent acceptance of the Codex tree algorithm; synthetic inventory only."""

from itertools import product

import pytest

from srf.knowledge.cpe_tree_engine import (
    Applicability,
    Asset,
    Bounds,
    Configuration,
    Inventory,
    Match,
    Node,
    Operator,
    Reason,
    Scheme,
    evaluate_cpe_source,
    structured_compare,
)


def name(
    product="widget", version="1.5.0", *, vendor="example", update="*", platform="*"
):
    return f"cpe:2.3:a:{vendor}:{product}:{version}:{update}:*:*:*:{platform}:*:*"


def asset(product="widget", version="1.5.0", *, scheme=Scheme.SEMVER, **kwargs):
    return Asset(name(product, version, **kwargs), scheme)


def match(product="widget", version="*", *, vulnerable=True, bounds=Bounds(), **kwargs):
    return Match(name(product, version, **kwargs), vulnerable, bounds)


def node(*matches, op=Operator.AND, negate=False):
    return Node(op, matches, negate)


def config(*nodes, op=None, negate=False):
    return Configuration(nodes, op, negate)


def run(*configs, assets=(), complete=False, compare=structured_compare):
    return evaluate_cpe_source(configs, Inventory(assets, complete), compare=compare)


@pytest.mark.parametrize("complete", [False, True])
def test_positive_match_does_not_require_complete_inventory(complete):
    result = run(config(node(match())), assets=(asset(),), complete=complete)
    assert result.status is Applicability.APPLICABLE
    assert result.reasons == (Reason.MATCH,)
    assert result.configuration_index == 0
    assert result.vulnerable_assets == (0,)
    assert result.environmental_assets == ()
    assert result.advisory_match_only is True


def test_absence_requires_completeness():
    criterion = config(node(match()))
    for assets in ((), (asset("other"),)):
        assert run(criterion, assets=assets).status is Applicability.UNKNOWN
        result = run(criterion, assets=assets, complete=True)
        assert result.status is Applicability.NOT_APPLICABLE
        assert result.reasons == (Reason.ABSENT,)


def test_partial_attribute_identity_is_not_positive_or_negative():
    criterion = config(node(match(platform="linux")))
    result = run(criterion, assets=(asset(platform="*"),), complete=True)
    assert result.status is Applicability.UNKNOWN
    assert Reason.RELATION in result.reasons


@pytest.mark.parametrize(
    ("bounds", "version", "expected"),
    [
        (Bounds(start_including="1.5.0"), "1.5.0", Applicability.APPLICABLE),
        (Bounds(start_excluding="1.5.0"), "1.5.0", Applicability.NOT_APPLICABLE),
        (Bounds(end_including="1.5.0"), "1.5.0", Applicability.APPLICABLE),
        (Bounds(end_excluding="1.5.0"), "1.5.0", Applicability.NOT_APPLICABLE),
        (
            Bounds(start_including="1.5.0", end_including="1.5.0"),
            "1.5.0",
            Applicability.APPLICABLE,
        ),
        (
            Bounds(start_including="1.5.0", end_excluding="1.5.0"),
            "1.5.0",
            Applicability.NOT_APPLICABLE,
        ),
        (
            Bounds(start_excluding="1.5.0", end_including="1.5.0"),
            "1.5.0",
            Applicability.NOT_APPLICABLE,
        ),
        (
            Bounds(start_including="2.0.0", end_including="1.0.0"),
            "1.5.0",
            Applicability.UNKNOWN,
        ),
        (
            Bounds(start_including="1.0.0", start_excluding="1.0.0"),
            "1.5.0",
            Applicability.UNKNOWN,
        ),
        (
            Bounds(end_including="2.0.0", end_excluding="2.0.0"),
            "1.5.0",
            Applicability.UNKNOWN,
        ),
        (Bounds(start_including=""), "1.5.0", Applicability.UNKNOWN),
        (Bounds(end_excluding="invalid"), "1.5.0", Applicability.UNKNOWN),
        (Bounds(end_excluding="2.0.0"), "invalid", Applicability.UNKNOWN),
        (Bounds(end_excluding="2.0.0"), "1.5.0+build", Applicability.APPLICABLE),
        (Bounds(end_excluding="2.0.0"), "2.0.0-rc.1", Applicability.APPLICABLE),
        (Bounds(start_including="1.0.0"), "01.5.0", Applicability.UNKNOWN),
    ],
)
def test_version_range_boundaries(bounds, version, expected):
    # CPE formatted strings quote punctuation that is not a plain character.
    encoded = version.replace("+", r"\+")
    result = run(
        config(node(match(bounds=bounds))),
        assets=(asset(version=encoded),),
        complete=True,
    )
    assert result.status is expected


def test_pep440_comparator_and_no_implicit_scheme():
    criterion = config(
        node(match(bounds=Bounds(start_including="1!1.0rc1", end_excluding="2!0.0")))
    )
    result = run(
        criterion,
        assets=(asset(version=r"1\!1.0.post1\+local", scheme=Scheme.PEP440),),
        complete=True,
    )
    assert result.status is Applicability.APPLICABLE
    for scheme in (None, Scheme.SEMVER):
        assert (
            run(
                criterion,
                assets=(asset(version=r"1\!1.0", scheme=scheme),),
                complete=True,
            ).status
            is Applicability.UNKNOWN
        )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"version": "1.5.0"},
        {"update": "patch"},
    ],
)
def test_ranged_criteria_requires_any_version_and_update(kwargs):
    criterion = config(node(match(bounds=Bounds(end_excluding="2.0.0"), **kwargs)))
    result = run(criterion, assets=(asset(),), complete=True)
    assert result.status is Applicability.UNKNOWN
    assert result.reasons == (Reason.RANGE,)


def test_exact_name_match_does_not_use_version_comparator():
    def forbidden(*args):
        raise AssertionError("version comparator used for non-ranged criterion")

    result = run(
        config(node(match(version="1.5.0"))),
        assets=(asset(scheme=None),),
        compare=forbidden,
    )
    assert result.status is Applicability.APPLICABLE


@pytest.mark.parametrize("returned", [None, True, 2, -2, "0"])
def test_comparator_abstention_and_invalid_values(returned):
    result = run(
        config(node(match(bounds=Bounds(end_excluding="2.0.0")))),
        assets=(asset(),),
        complete=True,
        compare=lambda *args: returned,
    )
    assert result.status is Applicability.UNKNOWN
    assert result.reasons == (Reason.VERSION,)


@pytest.mark.parametrize(
    ("operator", "states"),
    tuple(
        product((Operator.AND, Operator.OR), tuple(product(("T", "F", "U"), repeat=3)))
    ),
)
def test_three_valued_tree_truth_table(operator, states):
    # T = exact witness, F = disjoint name, U = unknown target platform.
    leaves = tuple(
        match(f"p{i}", platform="linux" if value == "U" else "*")
        for i, value in enumerate(states)
    )
    assets = tuple(asset(f"p{i}") for i, value in enumerate(states) if value != "F")
    result = run(config(node(*leaves, op=operator)), assets=assets, complete=True)
    if operator is Operator.AND:
        expected = "F" if "F" in states else "U" if "U" in states else "T"
    else:
        expected = "T" if "T" in states else "U" if "U" in states else "F"
    assert (
        result.status
        is {
            "T": Applicability.APPLICABLE,
            "F": Applicability.NOT_APPLICABLE,
            "U": Applicability.UNKNOWN,
        }[expected]
    )
    if expected != "T":
        assert not result.vulnerable_assets
        assert not result.branches


def test_environmental_prerequisite_is_never_vulnerable_evidence():
    criterion = config(node(match("os", vulnerable=False)))
    result = run(criterion, assets=(asset("os"),), complete=True)
    assert result.status is Applicability.UNKNOWN
    assert result.reasons == (Reason.NO_COMPONENT,)
    assert result.environmental_assets == (0,)
    assert not result.vulnerable_assets


def test_and_with_environmental_prerequisite():
    criterion = config(node(match("app"), match("os", vulnerable=False)))
    assets = (asset("app"), asset("os"))
    result = run(criterion, assets=assets, complete=True)
    assert result.status is Applicability.APPLICABLE
    assert result.vulnerable_assets == (0,)
    assert result.environmental_assets == (1,)
    assert (
        run(criterion, assets=assets[:1], complete=True).status
        is Applicability.NOT_APPLICABLE
    )
    assert run(criterion, assets=assets[:1]).status is Applicability.UNKNOWN


def test_failed_and_branch_does_not_leak_into_environmental_or_branch():
    bad = node(match("app"), match("missing"))
    good = node(match("os", vulnerable=False))
    result = run(
        config(bad, good, op=Operator.OR),
        assets=(asset("app"), asset("os")),
        complete=True,
    )
    assert result.status is Applicability.UNKNOWN
    assert result.reasons == (Reason.NO_COMPONENT,)
    assert result.environmental_assets == (1,)
    assert not result.vulnerable_assets
    assert all(branch.node_index == 1 for branch in result.branches)


def test_unknown_and_branch_does_not_leak_into_successful_or_branch():
    uncertain = node(match("app"), match("os", vulnerable=False, platform="linux"))
    good = node(match("other"))
    result = run(
        config(uncertain, good, op=Operator.OR),
        assets=(asset("app"), asset("os"), asset("other")),
        complete=True,
    )
    assert result.status is Applicability.APPLICABLE
    assert result.vulnerable_assets == (2,)
    assert not result.environmental_assets
    assert all(branch.node_index == 1 for branch in result.branches)


@pytest.mark.parametrize("level", ["node", "configuration"])
def test_negation_never_contributes_vulnerable_witness(level):
    present = match()
    absent = match("missing")

    def tree(leaf):
        return config(
            node(leaf, negate=level == "node"), negate=level == "configuration"
        )

    assert (
        run(tree(present), assets=(asset(),), complete=True).status
        is Applicability.NOT_APPLICABLE
    )
    result = run(tree(absent), assets=(asset(),), complete=True)
    assert result.status is Applicability.UNKNOWN
    assert result.reasons == (Reason.NO_COMPONENT,)
    assert not result.vulnerable_assets
    result = run(tree(absent), assets=(asset(),))
    assert result.status is Applicability.UNKNOWN
    assert Reason.INCOMPLETE in result.reasons


def test_negated_false_and_cannot_reuse_positive_leaf():
    negative = node(match("app"), match("missing"), negate=True)
    result = run(config(negative), assets=(asset("app"),), complete=True)
    assert result.status is Applicability.UNKNOWN
    assert not result.vulnerable_assets
    assert result.reasons == (Reason.NO_COMPONENT,)


def test_independent_configuration_selection_preserves_only_selected_evidence():
    configs = (
        config(node(match("os", vulnerable=False))),
        config(node(match("other"))),
        config(node(match("app"))),
    )
    result = run(
        *configs, assets=(asset("os"), asset("app"), asset("other")), complete=True
    )
    assert result.status is Applicability.APPLICABLE
    assert result.configuration_index == 1
    assert result.vulnerable_assets == (2,)
    assert not result.environmental_assets


def test_multiple_nodes_without_operator_is_unknown():
    result = run(config(node(match()), node(match())), assets=(asset(),), complete=True)
    assert result.status is Applicability.UNKNOWN
    assert Reason.OPERATOR in result.reasons


@pytest.mark.parametrize(
    "configurations",
    [
        (),
        (config(),),
        (config(node()),),
        (config(Node("AND", (match(),))),),
        (Configuration((node(match()),), negate=1),),
        (config(node(Match(name(), 1))),),
        (config(node(Match("bad-cpe", True))),),
        (config(node(match(bounds=Bounds(start_including=42)))),),
    ],
)
def test_invalid_tree_inputs(configurations):
    result = run(*configurations, assets=(asset(),), complete=True)
    assert result.status is Applicability.UNKNOWN
    assert result.reasons == (Reason.INPUT,)


@pytest.mark.parametrize(
    "inventory",
    [
        Inventory((Asset("bad"),), True),
        Inventory((asset(scheme="semver"),), True),
        Inventory((asset(),), 1),
        Inventory([asset()], True),
    ],
)
def test_invalid_inventory_is_not_accepted(inventory):
    result = evaluate_cpe_source(
        (config(node(match())),), inventory, compare=structured_compare
    )
    assert result.status is Applicability.UNKNOWN


@pytest.mark.parametrize(
    ("configs", "assets"),
    [
        ((config(node(match())),) * 65, (asset(),)),
        ((config(*((node(match()),) * 257), op=Operator.OR),), (asset(),)),
        ((config(node(*((match(),) * 129))),), (asset(),)),
        ((config(*((node(*((match(),) * 128)),) * 5), op=Operator.OR),), (asset(),)),
        ((config(node(match())),), (asset(),) * 257),
        ((config(node(match(bounds=Bounds(end_excluding="x" * 1025)))),), (asset(),)),
    ],
)
def test_resource_limits(configs, assets):
    result = run(*configs, assets=assets, complete=True)
    assert result.status is Applicability.UNKNOWN
    assert result.reasons == (Reason.LIMIT,)


def test_invalid_range_in_negated_prerequisite_does_not_prove_applicability():
    malformed = node(
        match(
            "os",
            vulnerable=False,
            bounds=Bounds(start_including="2.0.0", end_excluding="1.0.0"),
        ),
        negate=True,
    )
    criterion = config(node(match("app")), malformed, op=Operator.AND)
    # A missing product must not turn a structurally contradictory range into
    # a satisfied negative prerequisite without ever checking its bounds.
    result = run(criterion, assets=(asset("app"),), complete=True)
    assert result.status is Applicability.UNKNOWN


@pytest.mark.parametrize("complete", [False, True])
def test_range_without_matching_candidate_has_no_proven_comparator(complete):
    def forbidden(*args):
        raise AssertionError("unrelated asset selected as range comparator")

    criterion = config(node(match("absent", bounds=Bounds(end_excluding="2.0.0"))))
    for assets in ((), (asset("other"),)):
        result = run(criterion, assets=assets, complete=complete, compare=forbidden)
        assert result.status is Applicability.UNKNOWN
        assert Reason.VERSION in result.reasons
        assert (Reason.INCOMPLETE in result.reasons) is (not complete)


def test_matching_valid_range_can_prove_true_despite_unrelated_asset():
    criterion = config(node(match(bounds=Bounds(end_excluding="2.0.0"))))
    result = run(criterion, assets=(asset("other", scheme=None), asset()))
    assert result.status is Applicability.APPLICABLE
    assert result.vulnerable_assets == (1,)


def test_malformed_comparator_and_config_shapes_abstain():
    assert structured_compare("semver", "1.0.0", "2.0.0") is None
    assert run(config(node(match())), compare=None).reasons == (Reason.INPUT,)
    result = run(Configuration((node(match()),), operator="AND"))
    assert result.reasons == (Reason.INPUT,)
    result = run(config(node(match())), assets=(object(),))
    assert result.reasons == (Reason.INPUT,)
    result = run(
        config(*((node(match()),) * 128), op=Operator.OR),
        config(*((node(match()),) * 129), op=Operator.OR),
    )
    assert result.reasons == (Reason.LIMIT,)
