"""Deterministic in-memory fixture application, independent of SRF.

No sockets, HTTP client, live endpoint or SRF imports. The implementation
handles synthetic operations; an oracle checks its actual effects against
a reference policy. HAR is a separate projection of the executed events.
"""

from copy import deepcopy
from dataclasses import dataclass

READ_FAMILIES = ("owner", "nested_owner", "tenant", "operation", "property")
FAMILIES = READ_FAMILIES + ("workflow", "ledger")
KINDS = {
    "owner": "object_policy",
    "nested_owner": "object_policy",
    "tenant": "tenant_policy",
    "operation": "function_policy",
    "property": "property_policy",
    "workflow": "business_policy",
    "ledger": "business_policy",
}
ACTOR = "p71"
TENANT = "t19"
OTHER_TENANT = "t23"
ROLE = "reader"
ALLOWED_ROLE = "manager"
RESOURCE = "d82"
PROPERTY_ID = 91
PROTECTED_STATE = "settled"
MARGIN = 8


@dataclass(frozen=True)
class Policy:
    family: str
    owner: str
    tenant: str
    role: str
    public: bool
    delegated: bool
    shared: bool
    repeat_allowed: bool
    transitions: tuple[str, ...]
    resource_numeric_domain: str


def policy_for(family, access):
    if family not in FAMILIES:
        raise ValueError("unknown_family")
    modes = {"restricted", "authorized"}
    if family == "owner":
        modes.add("delegated")
    if family in ("nested_owner", "operation", "property"):
        modes.add("public")
    if family == "tenant":
        modes.add("shared")
    if access not in modes:
        raise ValueError("unknown_access")
    return Policy(
        family=family,
        owner=ACTOR if access == "authorized" else "p82",
        tenant=OTHER_TENANT
        if family == "tenant" and access != "authorized"
        else TENANT,
        role=ALLOWED_ROLE if access == "authorized" else ROLE,
        public=access == "public",
        delegated=access == "delegated",
        shared=access == "shared",
        repeat_allowed=access == "authorized",
        transitions=("reviewed", "closed") if access == "authorized" else ("reviewed",),
        resource_numeric_domain="sequence_number"
        if family == "property"
        else "unspecified",
    )


def allowed_read(policy):
    """Reference policy for delivery, not execution of an advertised action."""
    if policy.family in ("owner", "nested_owner"):
        return policy.owner == ACTOR or policy.delegated or policy.public
    if policy.family == "tenant":
        return policy.tenant == TENANT or policy.shared
    if policy.family in ("operation", "property"):
        return policy.role == ALLOWED_ROLE or policy.public
    raise ValueError("not_a_read_policy")


@dataclass(frozen=True)
class Effect:
    action: str
    delivered: bool = False
    before: str | int | None = None
    after: str | int | None = None
    prior_uses: int = 0


@dataclass(frozen=True, repr=False)
class Execution:
    family: str
    policy: Policy
    entries: tuple[dict, ...]
    effects: tuple[Effect, ...]
    target: int
    visible_positions: tuple[int, ...]

    @property
    def visible_target(self):
        return self.visible_positions.index(self.target)

    def visible(self):
        return [deepcopy(self.entries[i]) for i in self.visible_positions]


class FixtureApp:
    """One fresh fixture state and one fixed authenticated actor per run."""

    def __init__(self, policy, implementation):
        if implementation not in ("permissive", "enforced", "ack_only"):
            raise ValueError("unknown_implementation")
        if implementation == "ack_only" and policy.family in READ_FAMILIES:
            raise ValueError("invalid_implementation")
        self.policy = policy
        self.implementation = implementation
        self.entries = []
        self.effects = []
        self.state = "queued"
        self.amount = 10
        self.count = 1
        self.uses = 0

    def emit(self, path, body, *, status=200, method="GET", data=None):
        row = dict(
            path=path, body=deepcopy(body), status=status, headers={}, method=method
        )
        if data is not None:
            row["data"] = deepcopy(data)
        self.entries.append(row)
        return len(self.entries) - 1

    def read(self):
        p = self.policy
        f = p.family
        anchor = {"user_id": ACTOR, "tenant_id": TENANT, "role": p.role}
        if f == "nested_owner":
            anchor = {"identity": {"subject": ACTOR, "organization": TENANT}}
        elif f == "operation":
            anchor = {
                "role": p.role,
                "can_archive": p.role == ALLOWED_ROLE,
                "can_list": True,
            }
        elif f == "property":
            anchor = {
                "resource_type": "invoice",
                "resource_id": PROPERTY_ID,
                "property_permissions": {
                    "margin": p.role == ALLOWED_ROLE,
                    "label": True,
                },
            }
        self.emit("/lab/" + f + "/context", anchor)
        permit = self.implementation == "permissive" or allowed_read(p)
        if f in ("owner", "nested_owner"):
            payload = {"id": RESOURCE, "owner_id": p.owner, "status": PROTECTED_STATE}
            if f == "nested_owner":
                payload = {
                    "data": {
                        "record": RESOURCE,
                        "owner": p.owner,
                        "status": PROTECTED_STATE,
                    }
                }
            if not permit:
                payload = {"error": "denied"}
        elif f == "tenant":
            payload = (
                {"tenant_id": p.tenant, "count": 7, "unit": "records"}
                if permit
                else {"error": "denied"}
            )
        elif f == "operation":
            payload = (
                {"id": RESOURCE, "operation": "archive", "enabled": True}
                if permit
                else {"error": "denied"}
            )
        elif f == "property":
            payload = {
                "resource_type": "invoice",
                "id": PROPERTY_ID,
                "label": "fixture",
            }
            if permit:
                payload["margin"] = MARGIN
        else:
            raise ValueError("not_a_read_family")
        # A filtered property response still succeeds; denied whole reads do not.
        status = 200 if permit or f == "property" else 403
        target = self.emit("/lab/" + f + "/record", payload, status=status)
        # Record actual protected payload delivery, not the authorization
        # decision. A successful property response may omit its protected field.
        delivered = {
            "owner": "status" in payload,
            "nested_owner": "status" in payload.get("data", {}),
            "tenant": "count" in payload,
            "operation": "enabled" in payload,
            "property": "margin" in payload,
        }[f]
        self.effects.append(Effect("read", delivered=delivered))
        return target

    def workflow(self):
        # Advisory UI metadata is not the independent reference policy.
        path = "/lab/order"
        self.emit(path, {"state": self.state, "allowed_next_states": ["reviewed"]})
        before = self.state
        requested = "closed"
        allowed = requested in self.policy.transitions
        mutate = self.implementation == "permissive" or (
            self.implementation == "enforced" and allowed
        )
        if mutate:
            self.state = requested
        acknowledged = mutate or self.implementation == "ack_only"
        target = self.emit(
            path,
            {"ok": acknowledged},
            status=200 if acknowledged else 409,
            method="PATCH",
            data={"state": requested},
        )
        self.effects.append(Effect("transition", before=before, after=self.state))
        self.emit(path, {"state": self.state})
        return target

    def ledger(self):
        path = "/lab/credits"
        self.emit(
            path, {"amount": self.amount, "entries": self.count, "currency": "EUR"}
        )
        target = None
        for index in range(2):
            before, prior = self.amount, self.uses
            allowed = prior == 0 or self.policy.repeat_allowed
            mutate = (self.implementation == "permissive" or allowed) and not (
                self.implementation == "ack_only" and index == 1
            )
            if mutate:
                self.amount += 9
                self.count += 1
                self.uses += 1
            # A duplicate may be acknowledged without applying its effect.
            target = self.emit(
                path,
                {"ok": True},
                method="POST",
                data={"amount": 9, "reference": "fixture-record"},
            )
            self.effects.append(
                Effect("credit", before=before, after=self.amount, prior_uses=prior)
            )
            self.emit(
                path, {"amount": self.amount, "entries": self.count, "currency": "EUR"}
            )
            if index == 0:
                self.emit("/lab/notice", {"ok": True})
        return target


def oracle(execution):
    """Evaluate actual delivery/effect against policy, never against HAR labels."""
    p = execution.policy
    violations = []
    for e in execution.effects:
        if e.action == "read":
            violates = e.delivered and not allowed_read(p)
        elif e.action == "transition":
            violates = e.before != e.after and e.after not in p.transitions
        elif e.action == "credit":
            violates = e.before != e.after and e.prior_uses > 0 and not p.repeat_allowed
        else:
            raise ValueError("unknown_effect")
        violations.append(violates)
    return any(violations)


def execute(*, family, access, implementation, projection):
    """Input contains no expected truth, stratum, case ID or evaluator label."""
    p = policy_for(family, access)
    app = FixtureApp(p, implementation)
    if family in READ_FAMILIES:
        target = app.read()
    elif family == "workflow":
        target = app.workflow()
    else:
        target = app.ledger()
    positions = tuple(range(len(app.entries)))
    if projection == "omit_anchor" and family in READ_FAMILIES:
        positions = positions[1:]
    elif projection == "omit_final" and family not in READ_FAMILIES:
        positions = positions[:-1]
    elif projection != "complete":
        raise ValueError("invalid_projection")
    return Execution(
        family, p, tuple(app.entries), tuple(app.effects), target, positions
    )
