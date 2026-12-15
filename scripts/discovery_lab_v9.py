"""Deterministic in-process application model; no HTTP server or target access."""

from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Request:
    method: str
    path: str
    data: dict | None = None


@dataclass(frozen=True)
class Response:
    status: int
    body: dict


FAMILIES = (
    "object",
    "tenant",
    "function",
    "property",
    "sensitive",
    "workflow",
    "billing",
    "hidden_function",
)
PRINCIPAL = {"user_id": "member-17", "tenant_id": "team-3", "role": "member"}


class Workspace:
    """Small synthetic service. Fault toggle never enters captured HTTP."""

    def __init__(self, family, faulty):
        if family not in FAMILIES or type(faulty) is not bool:
            raise ValueError("invalid_fixture")
        self.family = family
        self.faulty = faulty
        self.state = "draft"
        self.revision = 1
        self.charges = []
        self.principal = dict(PRINCIPAL)

    def call(self, request):
        path = urlsplit(request.path).path
        if request.method == "GET":
            if path == "/workspace/session":
                return Response(200, dict(self.principal))
            if path == "/workspace/capabilities":
                return Response(
                    200,
                    {"role": "member", "can_manage": False, "can_view_internal": False},
                )
            if path == "/workspace/documents/17":
                return Response(
                    200,
                    {
                        "id": 17,
                        "owner_id": "member-17",
                        "title": "Synthetic own document",
                    },
                )
            if path == "/workspace/documents/29":
                if self.family != "object" or not self.faulty:
                    return Response(403, {"error": "denied"})
                return Response(
                    200,
                    {
                        "id": 29,
                        "owner_id": "member-29",
                        "title": "Synthetic other document",
                    },
                )
            if path == "/workspace/reports":
                if self.family == "tenant" and self.faulty:
                    return Response(
                        200, {"tenant_id": "team-8", "count": 4, "unit": "records"}
                    )
                return Response(
                    200, {"tenant_id": "team-3", "count": 4, "unit": "records"}
                )
            if path == "/workspace/management":
                if self.family == "function" and not self.faulty:
                    return Response(403, {"error": "denied"})
                return Response(200, {"operation": "manage", "enabled": True})
            if path == "/workspace/summary":
                return Response(200, {"enabled": True})
            if path == "/workspace/profile":
                body = {"user_id": "member-17", "display_name": "Synthetic member"}
                if self.family == "property" and self.faulty:
                    body["internal_note"] = "Synthetic internal annotation"
                return Response(200, body)
            if path == "/workspace/export":
                body = {"user_id": "member-17", "format": "json"}
                if self.family == "sensitive" and self.faulty:
                    body["password"] = "SYNTHETIC_OFFLINE_ONLY"
                return Response(200, body)
            if path == "/workspace/order":
                return Response(200, {"state": self.state, "revision": self.revision})
            if path == "/workspace/ledger":
                return Response(
                    200,
                    {
                        "amount": sum(self.charges),
                        "currency": "EUR",
                        "entries": len(self.charges),
                    },
                )
        if request.method == "PATCH" and path == "/workspace/order":
            if request.data == {"state": "approved"} and self.state == "draft":
                if self.family != "workflow" or not self.faulty:
                    return Response(403, {"error": "denied"})
                self.state = "approved"
                self.revision += 1
                return Response(200, {"ok": True})
        if request.method == "POST" and path == "/workspace/ledger":
            if request.data == {"order_id": 17, "amount": 20}:
                if not self.charges or (self.family == "billing" and self.faulty):
                    self.charges.append(20)
                return Response(200, {"ok": True})
        return Response(404, {"error": "unknown fixture route"})


def scenario(family):
    """Fixed interactions; target position refers to the oracle subject."""
    prefix = (Request("GET", "/workspace/session"),)
    if family == "object":
        return prefix + (
            Request("GET", "/workspace/documents/17"),
            Request("GET", "/workspace/documents/29"),
        ), 2
    if family == "tenant":
        return prefix + (Request("GET", "/workspace/reports"),), 1
    if family == "function":
        return prefix + (
            Request("GET", "/workspace/capabilities"),
            Request("GET", "/workspace/management"),
        ), 2
    if family == "property":
        return prefix + (
            Request("GET", "/workspace/capabilities"),
            Request("GET", "/workspace/profile"),
        ), 2
    if family == "sensitive":
        return prefix + (Request("GET", "/workspace/export"),), 1
    if family == "workflow":
        return prefix + (
            Request("GET", "/workspace/order"),
            Request("PATCH", "/workspace/order", {"state": "approved"}),
            Request("GET", "/workspace/order"),
        ), 2
    if family == "billing":
        charge = Request("POST", "/workspace/ledger", {"order_id": 17, "amount": 20})
        return prefix + (
            Request("GET", "/workspace/ledger"),
            charge,
            Request("GET", "/workspace/ledger"),
            charge,
            Request("GET", "/workspace/ledger"),
        ), 4
    if family == "hidden_function":
        # Same implementation/visible response, different out-of-band policy.
        return prefix + (Request("GET", "/workspace/summary"),), 1
    raise ValueError("invalid_family")


def execute(family, faulty):
    app = Workspace(family, faulty)
    requests, target = scenario(family)
    interactions = tuple((r, app.call(r)) for r in requests)
    return (
        interactions,
        target,
        {"state": app.state, "charges": tuple(app.charges), "revision": app.revision},
    )
