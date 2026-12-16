"""cedarpy's results do not depend on the calling thread's stack.

The Cedar engine does not evaluate a policy when less than 100 KiB of stack
appears to remain. It reports "recursion limit reached", and authorization
skips a policy that errors. cedarpy therefore parses, loads and evaluates with
a guaranteed amount of stack, whatever the calling thread has.

Parsing on a thread that is too small overflows its stack, which ends the
process instead of raising. These tests therefore run each case in a child
process and assert on how the child exited: a normal exit with the expected
result passes; a child killed by a signal fails.
"""
import itertools
import os
import signal
import subprocess
import sys
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nesting_shapes as shapes  # noqa: E402  (shared with the child processes, which import it by path)

# Thread stacks with too little left for the engine by the time it checks. How
# much cedarpy and Python use first differs by platform: on macOS a 128 KiB
# thread can still have enough, so a smaller one is tested there too. Linux on
# aarch64 does not allow a thread smaller than 128 KiB.
SMALL_STACKS_KB = [112, 128] if sys.platform == "darwin" else [128]
# A thread stack just above cedarpy's 4 MiB red zone: engine work stays on the
# caller's stack, which proves the red zone is large enough.
ABOVE_RED_ZONE_KB = 4 * 1024 + 256
# Nesting that needs well over 1 MiB to parse, far deeper than real policies.
# cedarpy 4.12 has no limit on nesting; this is not a boundary.
DEEP = 125

STACKS = [("main_thread", None)] + [(f"{kb}_kib_thread", kb) for kb in SMALL_STACKS_KB]

_HERE = os.path.dirname(os.path.abspath(__file__))

_PREAMBLE = textwrap.dedent("""
    import json, sys, threading
    sys.path.insert(0, {here!r})
    import cedarpy
    import nesting_shapes as shapes
    from nesting_shapes import REQUEST, SCHEMA, policy

    def body():
    {body}

    result = {{}}
    def run():
        try:
            result["out"] = "RESULT " + str(body())
        except ValueError as e:
            result["out"] = "ValueError " + str(e)
    stack_kb = {stack_kb!r}
    if stack_kb:
        threading.stack_size(stack_kb * 1024)
        t = threading.Thread(target=run)
        t.start()
        t.join()
    else:
        run()
    print(result.get("out", "NO OUTPUT"))
""")


def run_child(body: str, stack_kb: int | None = None) -> str:
    """Run `body` (the statements of a function, ending in `return`) in a new
    Python process, on a thread with a `stack_kb` KiB stack if given, else on
    the main thread. Return what it printed: `RESULT <value>` or
    `ValueError <message>`. Fail the test if the process did not exit normally.
    """
    source = _PREAMBLE.format(here=_HERE, body=textwrap.indent(textwrap.dedent(body).strip(), "    "),
                              stack_kb=stack_kb)
    # `python -c` puts the working directory first on sys.path. From the repo
    # root the child would import the `cedarpy/` source folder, which has no
    # compiled extension in CI, instead of the installed wheel.
    proc = subprocess.run([sys.executable, "-c", source], capture_output=True, text=True, timeout=300, cwd=_HERE)
    where = f"a {stack_kb} KiB thread" if stack_kb else "the main thread"
    if proc.returncode < 0:
        raise AssertionError(
            f"the process was killed by {signal.Signals(-proc.returncode).name} on {where}; "
            f"expected an ordinary result or error. Body:\n{body}")
    if proc.returncode != 0:
        raise AssertionError(f"the child exited {proc.returncode} on {where}:\n{proc.stderr[-2000:]}")
    return proc.stdout.strip()


class SmallStackTestCase(unittest.TestCase):

    def assert_on_every_stack(self, expected: str, body: str):
        """Run `body` (see `run_child`) on the main thread and on each small
        thread; every run must return `expected`."""
        for stack_name, stack_kb in STACKS:
            with self.subTest(stack=stack_name):
                self.assertEqual("RESULT " + expected, run_child(body, stack_kb))


class TestAuthorization(SmallStackTestCase):
    """Every policy is evaluated. The expected errors are always empty, because
    a skipped policy can leave the decision unchanged and show only there."""

    POLICIES = '''"""
                permit(principal, action, resource);
                forbid(principal, action, resource) when { context.n == 1 };
            """'''

    def test_permit(self):
        self.assert_on_every_stack("Decision.Allow []", """
            r = cedarpy.is_authorized(REQUEST, 'permit(principal == User::"a", action, resource);', [])
            return f'{r.decision} {r.diagnostics.errors}'
        """)

    def test_forbid_is_not_skipped(self):
        self.assert_on_every_stack("Decision.Deny []", f"""
            r = cedarpy.is_authorized({{**REQUEST, "context": {{"n": 1}}}}, {self.POLICIES}, [])
            return f'{{r.decision}} {{r.diagnostics.errors}}'
        """)

    def test_forbid_is_not_skipped_with_pre_parsed_handles(self):
        self.assert_on_every_stack("Decision.Deny []", f"""
            policies = cedarpy.PolicySet.from_str({self.POLICIES})
            entities = cedarpy.Entities.from_json_str("[]")
            r = cedarpy.is_authorized({{**REQUEST, "context": {{"n": 1}}}}, policies, entities, cedarpy.Schema.from_str('''
                entity User; entity Doc;
                action "view" appliesTo {{ principal: [User], resource: [Doc], context: {{ n: Long }} }};
            '''))
            return f'{{r.decision}} {{r.diagnostics.errors}}'
        """)

    def test_forbid_is_not_skipped_in_a_batch(self):
        self.assert_on_every_stack("['Decision.Deny', 'Decision.Allow'] []", f"""
            requests = [{{**REQUEST, "context": {{"n": n}}}} for n in (1, 2)]
            rs = cedarpy.is_authorized_batch(requests, {self.POLICIES}, [])
            return f'{{[str(r.decision) for r in rs]}} {{[e for r in rs for e in r.diagnostics.errors]}}'
        """)

    def test_forbid_is_not_skipped_in_partial_evaluation(self):
        self.assert_on_every_stack("Decision.Deny []", f"""
            r = cedarpy.is_authorized_partial({{**REQUEST, "context": {{"n": 1}}}}, {self.POLICIES}, [])
            return f'{{r.decision}} {{r.diagnostics.errors}}'
        """)

    def test_nested_forbid_is_not_skipped(self):
        self.assert_on_every_stack("Decision.Deny []", """
            policies = "permit(principal, action, resource);" + policy("not", 20).replace("permit", "forbid")
            r = cedarpy.is_authorized(REQUEST, policies, [])
            return f'{r.decision} {r.diagnostics.errors}'
        """)

    def test_nested_context(self):
        # The engine evaluates context values when it loads them.
        self.assert_on_every_stack("Decision.Allow []", """
            value = 1
            for _ in range(50):
                value = {"a": value}
            p = "permit(principal, action, resource) when { context" + ".a" * 50 + " == 1 };"
            r = cedarpy.is_authorized({**REQUEST, "context": value}, p, [])
            return f'{r.decision} {r.diagnostics.errors}'
        """)

    def test_nested_entity_attributes(self):
        # The engine evaluates entity attributes when it loads them.
        self.assert_on_every_stack("Decision.Allow []", """
            value = 1
            for _ in range(50):
                value = {"a": value}
            entities = [{"uid": {"type": "User", "id": "a"}, "attrs": {"a": value}, "parents": []}]
            p = "permit(principal, action, resource) when { principal" + ".a" * 51 + " == 1 };"
            r = cedarpy.is_authorized(REQUEST, p, entities)
            return f'{r.decision} {r.diagnostics.errors}'
        """)

    def test_authorization_with_a_long_parent_chain(self):
        self.assert_on_every_stack("Decision.Allow []", """
            r = cedarpy.is_authorized(REQUEST, 'permit(principal in G::"499", action, resource);', shapes.entity_chain(500))
            return f'{r.decision} {r.diagnostics.errors}'
        """)


class TestRecursionLimit(unittest.TestCase):
    """If the engine still runs out of stack on a policy, there is no decision.

    cedarpy 4.12 has no limit on the length of a condition, and evaluating one
    with thousands of operands needs more stack than cedarpy provides. The
    engine skips that policy. If it is a `forbid`, the others could allow a
    request it denies."""

    OPERANDS = 16000
    CONDITIONS = {
        "and": f'" && ".join(["context.n == 1"] * {OPERANDS})',
        "or": f'" || ".join(["context.n == 2"] * {OPERANDS} + ["context.n == 1"])',
        "add": f'"context.n + " * {OPERANDS} + "0 == {OPERANDS}"',
    }
    ERRORS = "['error while evaluating policy `policy1`: recursion limit reached']"
    # Not the small threads: releasing a policy this long recurses on the
    # caller's own stack and overflows a small one.
    STACKS = [("main_thread", None), ("8_mib_thread", 8 * 1024)]

    def assert_result(self, expected: str, body: str):
        for (name, condition), (stack_name, stack_kb) in itertools.product(self.CONDITIONS.items(), self.STACKS):
            with self.subTest(condition=name, stack=stack_name):
                self.assertEqual("RESULT " + expected, run_child(f"""
                    request = {{**REQUEST, "context": {{"n": 1}}}}
                    policies = ("permit(principal, action, resource);"
                                "forbid(principal, action, resource) when {{ " + {condition} + " }};")
                    {body}
                """, stack_kb))

    def test_authorization(self):
        self.assert_result(f"Decision.NoDecision False [] {self.ERRORS}", """
                    r = cedarpy.is_authorized(request, policies, [])
                    return f'{r.decision} {r.allowed} {r.diagnostics.reasons} {r.diagnostics.errors}'""")

    def test_batch(self):
        self.assert_result(f"Decision.NoDecision False [] {self.ERRORS}", """
                    r = cedarpy.is_authorized_batch([request], policies, [])[0]
                    return f'{r.decision} {r.allowed} {r.diagnostics.reasons} {r.diagnostics.errors}'""")

    def test_partial_evaluation(self):
        self.assert_result(f"Decision.NoDecision False [] {self.ERRORS} {{}}", """
                    r = cedarpy.is_authorized_partial(request, policies, [])
                    return f'{r.decision} {r.allowed} {r.diagnostics.reasons} {r.diagnostics.errors} {r.residuals}'""")

    def test_an_ordinary_error_does_not_change_the_decision(self):
        # Cedar defines this result: a policy that errors does not apply.
        out = run_child("""
            policies = ('permit(principal, action, resource);'
                        'permit(principal, action, resource) when { context.missing == 1 };')
            full = cedarpy.is_authorized(REQUEST, policies, [])
            partial = cedarpy.is_authorized_partial(REQUEST, policies, [])
            return f'{full.decision} {len(full.diagnostics.errors)} {partial.decision} {len(partial.diagnostics.errors)}'
        """)
        self.assertEqual("RESULT Decision.Allow 1 Decision.Allow 1", out)


class TestValidation(SmallStackTestCase):

    def test_validation(self):
        self.assert_on_every_stack("True []", """
            r = cedarpy.validate_policies(policy("not", 20), SCHEMA)
            return f'{r.validation_passed} {[e.error for e in r.errors]}'
        """)

    def test_schema_source_passed_to_validate_policies(self):
        self.assert_on_every_stack("True", """
            schema = shapes.schema_nested_records(100) + ' entity Doc; action "view" appliesTo { principal: [User], resource: [Doc] };'
            return cedarpy.validate_policies("permit(principal, action, resource);", schema).validation_passed
        """)


class TestDeeplyNestedPolicies(unittest.TestCase):
    """A deeply nested policy gives the same result on every thread. Running it
    on a small thread proves the stack cedarpy provides is large enough; running
    it just above the red zone proves the red zone is. Each shape is checked
    because the parser's stack cost per level differs between them."""

    STACKS = STACKS + [("thread_above_red_zone", ABOVE_RED_ZONE_KB)]

    def test_every_shape_is_parsed_evaluated_and_validated(self):
        # Some shapes are type errors when evaluated. That is fine here: the
        # engine must reach a result for the policy, not run out of stack.
        for shape, (stack_name, stack_kb) in itertools.product(shapes.SHAPES, self.STACKS):
            with self.subTest(shape=shape, stack=stack_name):
                out = run_child(f"""
                    p = policy({shape!r}, {DEEP})
                    r = cedarpy.is_authorized(REQUEST, p, [])
                    v = cedarpy.validate_policies(p, SCHEMA)
                    return f'{{r.decision}} {{r.diagnostics.errors}} {{[e.error for e in v.errors]}}'
                """, stack_kb)
                self.assertTrue(out.startswith("RESULT Decision."), out[:300])
                self.assertNotIn("NoDecision", out)
                self.assertNotIn("recursion limit", out)

    def test_every_entry_point_that_parses_policies(self):
        calls = {
            "PolicySet_from_str": "cedarpy.PolicySet.from_str(p)",
            "PolicySet_with_added_str": "cedarpy.PolicySet.from_str(p).with_added_str(p)",
            "PolicySet_from_json_str": "cedarpy.PolicySet.from_json_str(cedarpy.policies_to_json_str(p))",
            "policies_to_json_str": "cedarpy.policies_to_json_str(p)",
            "policies_from_json_str": "cedarpy.policies_from_json_str(cedarpy.policies_to_json_str(p))",
            "format_policies": "cedarpy.format_policies(p)",
        }
        for (name, call), (stack_name, stack_kb) in itertools.product(calls.items(), self.STACKS):
            with self.subTest(entry_point=name, stack=stack_name):
                # Parentheses do not survive parsing, so the JSON stays shallow
                # while the text is deep.
                out = run_child(f'p = policy("parens", {DEEP})\nreturn len({call})', stack_kb)
                self.assertTrue(out.startswith("RESULT "), out[:300])

    def test_rendering(self):
        for (shape, call), (stack_name, stack_kb) in itertools.product([
            ("not", "str(cedarpy.PolicySet.from_str(p))"),
            ("set", "str(cedarpy.PolicySet.from_str(p))"),
            ("not", "cedarpy.policies_to_json_str(p)"),
            ("set", "cedarpy.policies_to_json_str(p)"),
        ], self.STACKS):
            with self.subTest(shape=shape, call=call, stack=stack_name):
                out = run_child(f"p = policy({shape!r}, {DEEP})\nreturn len({call})", stack_kb)
                self.assertTrue(out.startswith("RESULT "), out[:300])

    def test_json_policies_with_nested_conditions(self):
        for stack_name, stack_kb in self.STACKS:
            with self.subTest(stack=stack_name):
                out = run_child("""
                    text = cedarpy.policies_to_json_str(policy("not", 40))
                    return len(cedarpy.PolicySet.from_json_str(text)), len(cedarpy.policies_from_json_str(text)) > 0
                """, stack_kb)
                self.assertEqual("RESULT (1, True)", out)


class TestPstConversion(unittest.TestCase):
    """Conversion to and from `cedarpy.pst` nodes at the PST limit (100) works
    on a 256 KiB thread.

    The converters build and read Python objects, so they run on the calling
    thread's own stack, not on the stack cedarpy provides for engine work. At
    the PST limit they need up to about 160 KiB, which is why this uses a larger
    thread than the other tests."""

    PST_STACK_KB = 256

    def test_to_pst_at_the_pst_limit(self):
        out = run_child("""
            p = policy("set", 98)
            return len(cedarpy.PolicySet.from_str(p).to_pst().static_policies), len(cedarpy.policies_to_pst(p).static_policies)
        """, self.PST_STACK_KB)
        self.assertEqual("RESULT (1, 1)", out)

    def test_from_pst_at_the_pst_limit(self):
        out = run_child("""
            from cedarpy.pst import BoolLit, PolicySet, ScopeAny, Template, UnaryOp, When
            expr = BoolLit(True)
            for _ in range(98):
                expr = UnaryOp("not", expr)
            template = Template(id="policy0", effect="permit", principal=ScopeAny(), action=ScopeAny(),
                                resource=ScopeAny(), clauses=(When(expr),), annotations={})
            nodes = PolicySet(templates={}, static_policies={"policy0": template}, template_links=())
            r = cedarpy.is_authorized(REQUEST, cedarpy.PolicySet.from_pst(nodes), [])
            return f'{r.decision} {r.diagnostics.errors}'
        """, self.PST_STACK_KB)
        self.assertEqual("RESULT Decision.Allow []", out)


class TestSchemaAndEntityLoading(SmallStackTestCase):
    """Schemas and entities load on the same guaranteed stack. The sizes here
    overflow a small thread's own stack and fit the stack cedarpy provides."""

    def test_schema_with_nested_record_types(self):
        self.assert_on_every_stack("Schema(<1 entity types, 0 actions>)",
                                   "return repr(cedarpy.Schema.from_str(shapes.schema_nested_records(100)))")

    def test_schema_with_nested_set_types(self):
        self.assert_on_every_stack("Schema(<1 entity types, 0 actions>)",
                                   "return repr(cedarpy.Schema.from_str(shapes.schema_nested_sets(200)))")

    def test_schema_in_json(self):
        self.assert_on_every_stack("Schema(<1 entity types, 0 actions>)", """
            record = {"type": "Long"}
            for _ in range(40):
                record = {"type": "Record", "attributes": {"a": record}}
            shape = {"type": "Record", "attributes": {"x": record}}
            return repr(cedarpy.Schema.from_json_str(json.dumps({"": {"entityTypes": {"User": {"shape": shape}}, "actions": {}}})))
        """)

    def test_entities_handle(self):
        self.assert_on_every_stack("Entities(<501 entities>) Entities(<502 entities>)", """
            base = cedarpy.Entities.from_json_str(json.dumps(shapes.entity_chain(500)))
            more = base.with_added_json_str(json.dumps([
                {"uid": {"type": "User", "id": "b"}, "attrs": {"a": {"b": [1, 2]}}, "parents": [{"type": "G", "id": "0"}]}]))
            return f'{base!r} {more!r}'
        """)

    def test_rendering(self):
        self.assert_on_every_stack("True True", """
            value = 1
            for _ in range(50):
                value = {"a": value}
            entities = cedarpy.Entities.from_json_str(json.dumps(
                [{"uid": {"type": "User", "id": "a"}, "attrs": {"a": value}, "parents": []}]))
            schema = cedarpy.Schema.from_str(shapes.schema_nested_records(100))
            return f'{len(json.loads(str(entities))) == 1} {"unrenderable" not in str(schema)}'
        """)


if __name__ == "__main__":
    unittest.main()
