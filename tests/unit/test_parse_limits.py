"""cedarpy bounds policy nesting depth and the stack it parses and evaluates on.

Cedar's parser recurses once per level of nesting. Without a bound, input
nested deeply enough overflows the thread's stack, and a stack overflow ends
the process instead of raising. These tests therefore run each case in a child
process and assert on how the child exited: a normal exit with the expected
result or error passes; a child killed by a signal fails.

Two limits are involved, and they count differently:

* The parse depth limit (128) is enforced by the Cedar engine when policy text
  or JSON is parsed. It counts the whole policy: about 3 levels for the scope,
  one per level of nesting, and one per operand of a flat `a && b && …` chain.
* The PST limit (100) is enforced by cedarpy when converting to and from
  `cedarpy.pst` nodes. `test_pst.py` pins it.

cedarpy also runs engine parsing and evaluation with a guaranteed amount of
stack, so a policy within the limit parses, and gets the same decision, on a
thread whose own stack is too small for it.
"""
import itertools
import os
import signal
import subprocess
import sys
import textwrap
import unittest

import cedarpy

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nesting_shapes as shapes  # noqa: E402  (shared with the child processes, which import it by path)

PARSE_DEPTH_LIMIT = 128

# A thread stack far too small to parse a policy at the limit on its own
# (128 levels of parentheses need well over 1 MiB), so parsing must switch to
# the stack cedarpy provides.
SMALL_STACK_KB = 128
# A thread stack just above cedarpy's 4 MiB red zone: parsing stays on the
# caller's stack, which proves the red zone is large enough for the limit.
ABOVE_RED_ZONE_KB = 4 * 1024 + 256

FAR_PAST_THE_LIMIT = 20_000

_HERE = os.path.dirname(os.path.abspath(__file__))

_PREAMBLE = textwrap.dedent("""
    import json, sys, threading
    sys.path.insert(0, {here!r})
    import cedarpy
    import nesting_shapes as shapes
    from nesting_shapes import REQUEST, SCHEMA, TPE_REQUEST, policy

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


STACKS = [("main_thread", None), ("small_thread", SMALL_STACK_KB)]

# How each entry point that parses Cedar policy text is called on `p`, and the
# prefix its output carries when the policy is rejected.
POLICY_TEXT_ENTRY_POINTS = [
    ("PolicySet_from_str", "return cedarpy.PolicySet.from_str(p)", "ValueError"),
    ("PolicySet_with_added_str",
     'return cedarpy.PolicySet.from_str("permit(principal, action, resource);").with_added_str(p)', "ValueError"),
    ("policies_to_json_str", "return len(cedarpy.policies_to_json_str(p))", "ValueError"),
    ("policies_to_pst", "return len(cedarpy.policies_to_pst(p).static_policies)", "ValueError"),
    ("format_policies", "return len(cedarpy.format_policies(p))", "ValueError"),
    ("is_authorized",
     "r = cedarpy.is_authorized(REQUEST, p, [])\n"
     "return f'{r.decision} {r.diagnostics.errors}'", "RESULT Decision.NoDecision"),
    ("is_authorized_batch",
     "r = cedarpy.is_authorized_batch([REQUEST], p, [])[0]\n"
     "return f'{r.decision} {r.diagnostics.errors}'", "RESULT Decision.NoDecision"),
    ("is_authorized_partial",
     "r = cedarpy.is_authorized_partial(REQUEST, p, [])\n"
     "return f'{r.decision} {r.diagnostics.errors}'", "RESULT Decision.NoDecision"),
    ("validate_policies",
     "r = cedarpy.validate_policies(p, SCHEMA)\n"
     "return f'{r.validation_passed} {[e.error for e in r.errors]}'", "RESULT False"),
    ("is_authorized_tpe", 'return cedarpy.is_authorized_tpe(TPE_REQUEST, p, "[]", SCHEMA)', "ValueError"),
]


class TestNestingFarPastTheLimit(unittest.TestCase):
    """Input nested thousands of levels deep is reported as an error by every
    entry point that parses policy text, on any thread."""

    def test_policy_text(self):
        for (name, call, rejected_as), shape, (stack_name, stack_kb) in itertools.product(
                POLICY_TEXT_ENTRY_POINTS, ("parens", "if_else"), STACKS):
            with self.subTest(entry_point=name, shape=shape, stack=stack_name):
                out = run_child(f"p = policy({shape!r}, {FAR_PAST_THE_LIMIT})\n{call}", stack_kb)
                self.assertTrue(out.startswith(rejected_as), out[:300])
                self.assertIn(shapes.LIMIT_MESSAGE, out)

    def test_every_nesting_shape(self):
        for shape, (stack_name, stack_kb) in itertools.product(shapes.SHAPES, STACKS):
            with self.subTest(shape=shape, stack=stack_name):
                out = run_child(
                    f"return cedarpy.PolicySet.from_str(policy({shape!r}, {FAR_PAST_THE_LIMIT}))", stack_kb)
                self.assertTrue(out.startswith("ValueError"), out[:300])
                self.assertIn(shapes.LIMIT_MESSAGE, out)


class TestFlatInputThatIsDeepInside(unittest.TestCase):
    """A policy can be deep for the engine without any nesting in its text:
    the engine joins a policy's `when` clauses into one conjunction. This is
    also how JSON policies exceed the depth limit while staying inside
    serde_json's own nesting limit."""

    CLAUSES = 300

    def test_cedar_text_with_many_clauses_is_rejected(self):
        with self.assertRaisesRegex(ValueError, shapes.LIMIT_MESSAGE):
            cedarpy.PolicySet.from_str(shapes.policy_with_clauses(self.CLAUSES))

    def test_json_policy_set_handle_with_many_clauses_is_rejected(self):
        with self.assertRaisesRegex(ValueError, shapes.LIMIT_MESSAGE):
            cedarpy.PolicySet.from_json_str(shapes.json_policy_with_clauses(self.CLAUSES))

    def test_policies_from_json_str_with_many_clauses_is_rejected(self):
        with self.assertRaisesRegex(ValueError, shapes.LIMIT_MESSAGE):
            cedarpy.policies_from_json_str(shapes.json_policy_with_clauses(self.CLAUSES))

    def test_a_few_clauses_still_parse(self):
        cedarpy.PolicySet.from_str(shapes.policy_with_clauses(20))
        cedarpy.PolicySet.from_json_str(shapes.json_policy_with_clauses(20))


class TestNestingAtTheLimit(unittest.TestCase):
    """A policy at the depth limit parses on any thread.

    `deepest_accepted` searches for the deepest nesting of one shape that
    parses, so the search itself parses policies at, just under and just over
    the limit. Running it on a small thread proves the stack cedarpy provides
    is large enough for the limit; running it just above the red zone proves
    the red zone is. Each shape is checked because the parser's stack cost per
    level differs between them.
    """

    def test_deepest_accepted_nesting_parses(self):
        stacks = STACKS + [("thread_above_red_zone", ABOVE_RED_ZONE_KB)]
        for shape, (stack_name, stack_kb) in itertools.product(shapes.SHAPES, stacks):
            with self.subTest(shape=shape, stack=stack_name):
                out = run_child(f"return shapes.deepest_accepted({shape!r})", stack_kb)
                self.assertTrue(out.startswith("RESULT "), out[:300])
                deepest = int(out.split()[1])
                # Every shape costs at least one level per repetition and some
                # cost two, so the deepest accepted nesting is between half the
                # limit and the limit.
                self.assertLessEqual(deepest, PARSE_DEPTH_LIMIT, shape)
                self.assertGreaterEqual(deepest, PARSE_DEPTH_LIMIT // 2 - 4, shape)


class TestParseDepthBoundary(unittest.TestCase):
    """The limit is a behavioral contract: a later release may raise it, and
    lowering it would be a breaking change, so the boundary is pinned here."""

    # The engine counts 3 levels for a policy's scope, so 125 levels of
    # nesting make a policy of depth 128.
    DEEPEST_PARENS = PARSE_DEPTH_LIMIT - 3
    # A chain of n operands has depth n + 2, so the longest accepted chain has
    # 126 operands. `shapes.policy("and_chain", n)` joins n + 1 operands.
    LONGEST_AND_CHAIN = PARSE_DEPTH_LIMIT - 3

    def test_nesting_at_the_limit_parses(self):
        cedarpy.PolicySet.from_str(shapes.policy("parens", self.DEEPEST_PARENS))

    def test_nesting_one_past_the_limit_raises_the_engines_message(self):
        with self.assertRaisesRegex(
                ValueError, f"expression depth {PARSE_DEPTH_LIMIT + 1} exceeds the configured limit of {PARSE_DEPTH_LIMIT}"):
            cedarpy.PolicySet.from_str(shapes.policy("parens", self.DEEPEST_PARENS + 1))

    def test_longest_flat_chain_parses(self):
        cedarpy.PolicySet.from_str(shapes.policy("and_chain", self.LONGEST_AND_CHAIN))

    def test_flat_chain_one_operand_longer_raises(self):
        with self.assertRaisesRegex(ValueError, shapes.LIMIT_MESSAGE):
            cedarpy.PolicySet.from_str(shapes.policy("and_chain", self.LONGEST_AND_CHAIN + 1))

    def test_every_policy_the_pst_limit_admits_still_parses(self):
        # 98 nested set literals is the deepest text `policies_to_pst` has
        # converted since cedarpy 4.12.0 (see `test_pst.py`). The engine counts
        # that policy as depth 102, so the parse limit must stay above it.
        nodes = cedarpy.policies_to_pst(shapes.policy("set", 98))
        self.assertIn("policy0", nodes.static_policies)

    def test_authorization_reports_the_limit_and_decides_nothing(self):
        result = cedarpy.is_authorized(shapes.REQUEST, shapes.policy("parens", self.DEEPEST_PARENS + 1), [])
        self.assertEqual(cedarpy.Decision.NoDecision, result.decision)
        self.assertIn(shapes.LIMIT_MESSAGE, result.diagnostics.errors[0])

    def test_authorization_at_the_limit_decides(self):
        result = cedarpy.is_authorized(shapes.REQUEST, shapes.policy("parens", self.DEEPEST_PARENS), [])
        self.assertEqual(cedarpy.Decision.Allow, result.decision)


class TestFormatPolicies(unittest.TestCase):

    def test_unparseable_text_keeps_the_formatters_error(self):
        with self.assertRaises(ValueError) as raised:
            cedarpy.format_policies("invalid(principal);")
        self.assertEqual("cannot parse input policies", str(raised.exception))

    def test_policy_at_the_limit_formats(self):
        formatted = cedarpy.format_policies(shapes.policy("parens", TestParseDepthBoundary.DEEPEST_PARENS))
        self.assertIn("permit", formatted)

    def test_policy_past_the_limit_raises(self):
        with self.assertRaisesRegex(ValueError, shapes.LIMIT_MESSAGE):
            cedarpy.format_policies(shapes.policy("parens", TestParseDepthBoundary.DEEPEST_PARENS + 1))


class TestPstConversionOnASmallThread(unittest.TestCase):
    """Conversion to and from `cedarpy.pst` nodes at the PST limit (100) works
    on a 256 KiB thread.

    The converters build and read Python objects, so they run on the calling
    thread's own stack, not on the stack cedarpy provides for engine work. At
    the PST limit they need up to about 160 KiB (measured on Linux arm64 with
    CPython 3.14; about 96 KiB on macOS arm64 with CPython 3.11), which is why
    this uses a larger thread than the parsing tests."""

    PST_STACK_KB = 256

    def test_to_pst_at_the_pst_limit(self):
        out = run_child("""
            handle = cedarpy.PolicySet.from_str(policy("set", 98))
            return len(handle.to_pst().static_policies)
        """, self.PST_STACK_KB)
        self.assertEqual("RESULT 1", out)

    def test_from_pst_at_the_pst_limit(self):
        out = run_child("""
            from cedarpy.pst import BoolLit, PolicySet, ScopeAny, Template, UnaryOp, When
            expr = BoolLit(True)
            for _ in range(98):
                expr = UnaryOp("not", expr)
            template = Template(id="policy0", effect="permit", principal=ScopeAny(), action=ScopeAny(),
                                resource=ScopeAny(), clauses=(When(expr),), annotations={})
            nodes = PolicySet(templates={}, static_policies={"policy0": template}, template_links=())
            return repr(cedarpy.PolicySet.from_pst(nodes))
        """, self.PST_STACK_KB)
        self.assertTrue(out.startswith("RESULT PolicySet"), out[:300])


class TestPstClauseLimit(unittest.TestCase):
    """`PolicySet.from_pst` limits the number of clauses in a policy.

    The engine joins a policy's clauses into one conjunction, nested one level
    per clause. Releasing a policy with tens of thousands of clauses overflows
    the stack, and the per-expression PST limit does not count clauses. The
    limit is the number of `when` clauses policy text may hold, so a policy
    that parses still converts."""

    MOST_CLAUSES = PARSE_DEPTH_LIMIT - 2

    _BUILD = """
        from cedarpy.pst import BoolLit, PolicySet, ScopeAny, Template, When
        def nodes(n, templates=False):
            template = Template(id="policy0", effect="permit", principal=ScopeAny(), action=ScopeAny(),
                                resource=ScopeAny(), clauses=(When(BoolLit(True)),) * n, annotations={})
            if templates:
                return PolicySet(templates={"policy0": template}, static_policies={}, template_links=())
            return PolicySet(templates={}, static_policies={"policy0": template}, template_links=())
    """

    def test_policy_with_far_too_many_clauses_is_rejected(self):
        for stack_name, stack_kb in STACKS:
            with self.subTest(stack=stack_name):
                out = run_child(self._BUILD + f"""
        handle = cedarpy.PolicySet.from_pst(nodes({FAR_PAST_THE_LIMIT}))
        del handle
        return "accepted"
        """, stack_kb)
                self.assertTrue(out.startswith("ValueError"), out[:300])
                self.assertIn(f"supported limit of {self.MOST_CLAUSES} clauses", out)

    def test_template_with_far_too_many_clauses_is_rejected(self):
        out = run_child(self._BUILD + f"""
        handle = cedarpy.PolicySet.from_pst(nodes({FAR_PAST_THE_LIMIT}, templates=True))
        del handle
        return "accepted"
        """, SMALL_STACK_KB)
        self.assertTrue(out.startswith("ValueError"), out[:300])

    def test_clause_count_at_the_limit_converts_and_its_text_parses(self):
        out = run_child(self._BUILD + f"""
        handle = cedarpy.PolicySet.from_pst(nodes({self.MOST_CLAUSES}))
        text = str(handle)
        del handle
        return len(cedarpy.PolicySet.from_str(text))
        """, SMALL_STACK_KB)
        self.assertEqual("RESULT 1", out)

    def test_one_clause_past_the_limit_is_rejected(self):
        out = run_child(self._BUILD + f"""
        return repr(cedarpy.PolicySet.from_pst(nodes({self.MOST_CLAUSES + 1})))
        """)
        self.assertTrue(out.startswith("ValueError"), out[:300])
        self.assertIn("policy0", out)

    def test_every_clause_count_text_parsing_admits_converts(self):
        text = "permit(principal, action, resource) " + "when { true } " * self.MOST_CLAUSES + ";"
        nodes = cedarpy.policies_to_pst(text)
        self.assertEqual(1, len(cedarpy.PolicySet.from_pst(nodes)))


class TestEvaluationOnASmallThread(unittest.TestCase):
    """The decision does not depend on the calling thread's stack.

    The engine reports "recursion limit reached" instead of evaluating when
    less than 100 KiB of stack remains, and authorization skips a policy that
    errors. A 128 KiB thread has less than that left by the time it calls
    cedarpy, so without the stack cedarpy provides even a trivial policy
    errors there. The main thread on Linux with musl libc looks the same to the
    engine (cedar-policy/cedar#1814)."""

    RECURSION_LIMIT = "recursion limit"

    def assert_on_every_stack(self, expected: str, body: str):
        for stack_name, stack_kb in STACKS:
            with self.subTest(stack=stack_name):
                self.assertEqual("RESULT " + expected, run_child(body, stack_kb))

    def test_permit(self):
        self.assert_on_every_stack("Decision.Allow []", """
            r = cedarpy.is_authorized(REQUEST, 'permit(principal == User::"a", action, resource);', [])
            return f'{r.decision} {r.diagnostics.errors}'
        """)

    def test_nested_forbid_is_not_skipped(self):
        self.assert_on_every_stack("Decision.Deny []", """
            policies = "permit(principal, action, resource);" + policy("not", 20).replace("permit", "forbid")
            r = cedarpy.is_authorized(REQUEST, policies, [])
            return f'{r.decision} {r.diagnostics.errors}'
        """)

    def test_batch_with_pre_parsed_handles(self):
        self.assert_on_every_stack("['Decision.Allow', 'Decision.Deny'] []", """
            policies = cedarpy.PolicySet.from_str("permit(principal, action, resource) when { context.n == 1 };")
            entities = cedarpy.Entities.from_json_str("[]")
            rs = cedarpy.is_authorized_batch([{**REQUEST, "context": {"n": n}} for n in (1, 2)], policies, entities)
            return f'{[str(r.decision) for r in rs]} {[e for r in rs for e in r.diagnostics.errors]}'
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

    def test_partial_evaluation(self):
        self.assert_on_every_stack("Decision.Allow []", """
            r = cedarpy.is_authorized_partial(REQUEST, policy("not", 20), [])
            return f'{r.decision} {r.diagnostics.errors}'
        """)

    def test_type_aware_partial_evaluation_and_reauthorization(self):
        self.assert_on_every_stack("Decision.NoDecision Decision.Allow []", """
            p = 'permit(principal, action, resource == Doc::"d") when { ' + shapes.SHAPES["not"](20) + " };"
            partial = cedarpy.is_authorized_tpe(TPE_REQUEST, p, "[]", SCHEMA)
            r = partial.reauthorize(REQUEST)
            return f'{partial.decision} {r.decision} {r.diagnostics.errors}'
        """)

    def test_validation(self):
        self.assert_on_every_stack("True []", """
            r = cedarpy.validate_policies(policy("not", 20), SCHEMA)
            return f'{r.validation_passed} {[e.error for e in r.errors]}'
        """)

    def test_every_shape_at_the_parse_limit(self):
        # Some shapes are type errors when evaluated. That is fine here: the
        # engine must reach a result for the policy, not run out of stack.
        stacks = STACKS + [("thread_above_red_zone", ABOVE_RED_ZONE_KB)]
        for shape, (stack_name, stack_kb) in itertools.product(shapes.SHAPES, stacks):
            with self.subTest(shape=shape, stack=stack_name):
                out = run_child(f"""
                    p = policy({shape!r}, shapes.deepest_accepted({shape!r}))
                    r = cedarpy.is_authorized(REQUEST, p, [])
                    v = cedarpy.validate_policies(p, SCHEMA)
                    return f'{{r.decision}} {{r.diagnostics.errors}} {{[e.error for e in v.errors]}}'
                """, stack_kb)
                self.assertTrue(out.startswith("RESULT Decision."), out[:300])
                self.assertNotIn("NoDecision", out)
                self.assertNotIn(self.RECURSION_LIMIT, out)

    def test_deepest_policy_built_from_pst(self):
        # `from_pst` does not parse, so the parse limit does not apply. Its own
        # limits admit the deepest policy the engine can be given.
        for stack_name, stack_kb in [("small_pst_thread", 256), ("thread_above_red_zone", ABOVE_RED_ZONE_KB)]:
            with self.subTest(stack=stack_name):
                out = run_child(f"""
                    from cedarpy.pst import BoolLit, PolicySet, ScopeAny, Template, UnaryOp, When
                    expr = BoolLit(True)
                    for _ in range(98):
                        expr = UnaryOp("not", expr)
                    template = Template(id="policy0", effect="permit", principal=ScopeAny(), action=ScopeAny(),
                                        resource=ScopeAny(), clauses=(When(expr),) * {PARSE_DEPTH_LIMIT - 2}, annotations={{}})
                    nodes = PolicySet(templates={{}}, static_policies={{"policy0": template}}, template_links=())
                    r = cedarpy.is_authorized(REQUEST, cedarpy.PolicySet.from_pst(nodes), [])
                    return f'{{r.decision}} {{r.diagnostics.errors}}'
                """, stack_kb)
                self.assertEqual("RESULT Decision.Allow []", out)

    def test_a_forbid_too_long_to_evaluate_never_allows(self):
        # Without the depth limit the engine runs out of stack on this policy
        # and skips it, and the permit would decide.
        for call in ("cedarpy.is_authorized(request, policies, [])",
                     "cedarpy.is_authorized_batch([request], policies, [])[0]",
                     "cedarpy.is_authorized_partial(request, policies, [])"):
            with self.subTest(call=call):
                out = run_child(f"""
                    request = {{**REQUEST, "context": {{"n": 1}}}}
                    policies = ("permit(principal, action, resource);"
                                "forbid(principal, action, resource) when {{ " + " && ".join(["context.n == 1"] * 4000) + " }};")
                    r = {call}
                    return f'{{r.decision}} {{r.allowed}} {{r.diagnostics.reasons}} {{len(r.diagnostics.errors)}}'
                """)
                self.assertEqual("RESULT Decision.NoDecision False [] 1", out)

    def test_an_ordinary_error_does_not_change_the_decision(self):
        # Cedar defines this result: a policy that errors does not apply. Only
        # running out of stack gives no decision.
        out = run_child("""
            policies = ('permit(principal, action, resource);'
                        'permit(principal, action, resource) when { context.missing == 1 };')
            full = cedarpy.is_authorized(REQUEST, policies, [])
            partial = cedarpy.is_authorized_partial(REQUEST, policies, [])
            return f'{full.decision} {len(full.diagnostics.errors)} {partial.decision} {len(partial.diagnostics.errors)}'
        """)
        self.assertEqual("RESULT Decision.Allow 1 Decision.Allow 1", out)



class TestRenderingOnASmallThread(unittest.TestCase):
    """Writing a policy at the parse limit out as Cedar text or JSON works on
    any thread. Rendering recurses like parsing does, and the JSON form nests
    deeper than the text."""

    def test_policies(self):
        stacks = STACKS + [("thread_above_red_zone", ABOVE_RED_ZONE_KB)]
        calls = {
            "PolicySet_str": "str(cedarpy.PolicySet.from_str(p))",
            "policies_to_json_str": "cedarpy.policies_to_json_str(p)",
            "merge_of_equal_policies": "cedarpy.PolicySet.from_str(p).with_added_str(p)",
        }
        for shape, (name, call), (stack_name, stack_kb) in itertools.product(("not", "set"), calls.items(), stacks):
            with self.subTest(shape=shape, call=name, stack=stack_name):
                out = run_child(f"p = policy({shape!r}, shapes.deepest_accepted({shape!r}))\nreturn len({call})", stack_kb)
                self.assertTrue(out.startswith("RESULT "), out[:300])

    def test_policies_from_json_str(self):
        # serde_json's own nesting limit keeps this below the parse limit.
        for stack_name, stack_kb in STACKS:
            with self.subTest(stack=stack_name):
                out = run_child("""
                    text = cedarpy.policies_to_json_str(policy("not", 40))
                    return cedarpy.policies_from_json_str(text).count("!")
                """, stack_kb)
                self.assertEqual("RESULT 40", out)

    def test_entities_and_schema(self):
        for stack_name, stack_kb in STACKS:
            with self.subTest(stack=stack_name):
                out = run_child("""
                    value = 1
                    for _ in range(50):
                        value = {"a": value}
                    entities = cedarpy.Entities.from_json_str(json.dumps(
                        [{"uid": {"type": "User", "id": "a"}, "attrs": {"a": value}, "parents": []}]))
                    schema = cedarpy.Schema.from_str(shapes.schema_nested_records(100))
                    return f'{len(json.loads(str(entities)))} {"unrenderable" in str(schema)}'
                """, stack_kb)
                self.assertEqual("RESULT 1 False", out)

    def test_type_aware_residuals(self):
        # Building the residual nodes uses the caller's stack (see
        # TestPstConversionOnASmallThread), hence the larger small thread.
        for stack_name, stack_kb in [("main_thread", None), ("small_pst_thread", 256)]:
            with self.subTest(stack=stack_name):
                out = run_child("""
                    schema = SCHEMA.replace("entity Doc;", "entity Doc { b: Bool };")
                    condition = "!(" * 40 + "resource.b" + ")" * 40
                    p = "permit(principal, action, resource) when { " + condition + " };"
                    r = cedarpy.is_authorized_tpe(TPE_REQUEST, p, "[]", schema)
                    return f'{r.decision} {str(r.residual_policy_set).count("!")}'
                """, stack_kb)
                self.assertEqual("RESULT Decision.NoDecision 40", out)


class TestSchemaAndEntityLoadingOnASmallThread(unittest.TestCase):
    """Schema and entity loading run with the same guaranteed stack as policy
    parsing. Cedar has no depth limit for them, so these inputs stay unbounded:
    the sizes here are ones that overflow a small thread's own stack and fit
    the stack cedarpy provides."""

    def test_schema_with_nested_record_types(self):
        out = run_child("return repr(cedarpy.Schema.from_str(shapes.schema_nested_records(100)))", SMALL_STACK_KB)
        self.assertTrue(out.startswith("RESULT Schema"), out[:300])

    def test_schema_with_nested_set_types(self):
        out = run_child("return repr(cedarpy.Schema.from_str(shapes.schema_nested_sets(200)))", SMALL_STACK_KB)
        self.assertTrue(out.startswith("RESULT Schema"), out[:300])

    def test_schema_source_passed_to_validate_policies(self):
        out = run_child("""
            schema = shapes.schema_nested_records(100) + ' entity Doc; action "view" appliesTo { principal: [User], resource: [Doc] };'
            return cedarpy.validate_policies("permit(principal, action, resource);", schema).validation_passed
        """, SMALL_STACK_KB)
        self.assertEqual("RESULT True", out)

    def test_entities_handle_with_a_long_parent_chain(self):
        out = run_child("return repr(cedarpy.Entities.from_json_str(json.dumps(shapes.entity_chain(2000))))",
                        2 * SMALL_STACK_KB)
        self.assertTrue(out.startswith("RESULT Entities"), out[:300])

    def test_authorization_with_a_long_parent_chain(self):
        out = run_child("""
            r = cedarpy.is_authorized(REQUEST, 'permit(principal in G::"1999", action, resource);', shapes.entity_chain(2000))
            return r.decision
        """, 2 * SMALL_STACK_KB)
        self.assertEqual("RESULT Decision.Allow", out)


if __name__ == "__main__":
    unittest.main()
