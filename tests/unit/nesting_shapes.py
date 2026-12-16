"""Builders for nested Cedar input, shared by `test_small_stack.py` and the
child processes it starts.

Each `SHAPES` entry maps a name to a function of `n` that returns the body of a
`when` clause nested (or chained) `n` times. `policy(shape, n)` wraps it in a
policy. The shapes cover every recursive expression form of the Cedar grammar,
because the parser's stack cost per level differs between them.
"""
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

REQUEST = {"principal": 'User::"a"', "action": 'Action::"view"', "resource": 'Doc::"d"', "context": {}}

SCHEMA = """
    entity User;
    entity Doc;
    action "view" appliesTo { principal: [User], resource: [Doc] };
"""


def policy(shape: str, n: int) -> str:
    return "permit(principal, action, resource) when { " + SHAPES[shape](n) + " };"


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
