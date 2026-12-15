"""Builders for nested Cedar input, shared by `test_parse_limits.py` and the
child processes it starts.

Each `SHAPES` entry maps a name to a function of `n` that returns the body of a
`when` clause nested (or chained) `n` times. `policy(shape, n)` wraps it in a
policy. The shapes cover every recursive expression form of the Cedar grammar,
because the parser's stack cost per level differs between them.
"""
import json

SHAPES = {
    "parens": lambda n: "(" * n + "true" + ")" * n,
    "set": lambda n: "[" * n + "1" + "]" * n + " == 1",
    "record": lambda n: '{"a":' * n + "1" + "}" * n + " == 1",
    "if_else": lambda n: "if true then true else " * n + "true",
    "if_cond": lambda n: "if " * n + "true" + " then true else true" * n,
    "not": lambda n: "!(" * n + "true" + ")" * n,
    "neg": lambda n: "-(" * n + "1" + ")" * n + " < 0",
    "get_attr": lambda n: "principal" + ".a" * n + " == 1",
    "method_call": lambda n: "[1].contains(" * n + "1" + ")" * n,
    "ext_call": lambda n: 'ip("1.1.1.1").isInRange(' * n + 'ip("1.1.1.1")' + ")" * n,
    "has": lambda n: "(" * n + "principal" + " has a)" * n,
    "like": lambda n: "(" * n + '"a"' + ' like "a*")' * n,
    "is": lambda n: "(" * n + "principal" + " is User)" * n,
    "and_chain": lambda n: " && ".join(["true"] * (n + 1)),
    "or_chain": lambda n: " || ".join(["false"] * (n + 1)),
    "add_chain": lambda n: " + ".join(["1"] * (n + 1)) + " > 0",
}

LIMIT_MESSAGE = "exceeds the configured limit"

REQUEST = {"principal": 'User::"a"', "action": 'Action::"view"', "resource": 'Doc::"d"', "context": {}}

SCHEMA = """
    entity User;
    entity Doc;
    action "view" appliesTo { principal: [User], resource: [Doc] };
"""

TPE_REQUEST = {"principal": 'User::"a"', "action": 'Action::"view"', "resource": "Doc"}


def policy(shape: str, n: int) -> str:
    return "permit(principal, action, resource) when { " + SHAPES[shape](n) + " };"


def policy_with_clauses(n: int) -> str:
    """One policy with `n` flat `when` clauses. Nothing is nested in the text;
    the engine joins the clauses into one conjunction `n` levels deep."""
    return "permit(principal, action, resource)" + " when { true }" * n + ";"


def json_policy_with_clauses(n: int) -> str:
    """The JSON (EST) form of `policy_with_clauses`. The document's own nesting
    is a few levels, far below serde_json's limit."""
    return json.dumps({
        "staticPolicies": {"policy0": {
            "effect": "permit",
            "principal": {"op": "All"}, "action": {"op": "All"}, "resource": {"op": "All"},
            "conditions": [{"kind": "when", "body": {"Value": True}}] * n,
        }},
        "templates": {},
        "templateLinks": [],
    })


def schema_nested_records(n: int) -> str:
    return "entity User { x: " + "{ a: " * n + "Long" + " }" * n + " };"


def schema_nested_sets(n: int) -> str:
    return "entity User { x: " + "Set<" * n + "Long" + ">" * n + " };"


def entity_chain(n: int) -> list:
    """`User::"a"` under a chain of `n` groups: `G::"0"` in `G::"1"` in … ."""
    entities = [{"uid": {"type": "User", "id": "a"}, "attrs": {}, "parents": [{"type": "G", "id": "0"}]}]
    for i in range(n):
        parents = [{"type": "G", "id": str(i + 1)}] if i + 1 < n else []
        entities.append({"uid": {"type": "G", "id": str(i)}, "attrs": {}, "parents": parents})
    return entities


def deepest_accepted(shape: str, upper: int = 400) -> int:
    """The largest `n` for which `policy(shape, n)` parses. Every rejection on
    the way must be the depth limit; any other parse error is a bug in the
    shape and is raised."""
    import cedarpy

    def accepted(n: int) -> bool:
        try:
            cedarpy.PolicySet.from_str(policy(shape, n))
            return True
        except ValueError as e:
            if LIMIT_MESSAGE not in str(e):
                raise
            return False

    if not accepted(1):
        raise AssertionError(f"{shape}: nesting 1 was rejected by the depth limit")
    lo, hi = 1, upper
    if accepted(hi):
        return hi
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if accepted(mid):
            lo = mid
        else:
            hi = mid
    return lo
