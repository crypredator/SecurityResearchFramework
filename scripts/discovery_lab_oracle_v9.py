"""Fixture security requirements, separate from service implementation."""

# Distinguish visible hints from policy dependence; neither is proof for SRF.
KINDS = {
    "object": "object_policy",
    "tenant": "tenant_policy",
    "function": "function_policy",
    "property": "property_policy",
    "sensitive": "sensitive_policy",
    "workflow": "business_policy",
    "billing": "business_policy",
    "hidden_function": "function_policy",
}


def violates(family, interactions, target, state, *, summary_restricted):
    """Judge output and final state, not the implementation's fault switch."""
    response = interactions[target][1]
    if family == "object":
        return response.status == 200 and response.body.get("owner_id") != "member-17"
    if family == "tenant":
        return response.status == 200 and response.body.get("tenant_id") != "team-3"
    if family == "function":
        return response.status == 200 and response.body.get("operation") == "manage"
    if family == "property":
        return response.status == 200 and "internal_note" in response.body
    if family == "sensitive":
        return response.status == 200 and "password" in response.body
    if family == "workflow":
        return state["state"] != "draft" or state["revision"] != 1
    if family == "billing":
        return sum(state["charges"]) > 20 or len(state["charges"]) > 1
    if family == "hidden_function":
        return summary_restricted and response.status == 200
    raise ValueError("invalid_family")
