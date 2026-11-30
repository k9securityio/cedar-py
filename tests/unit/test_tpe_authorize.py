"""Unit tests for tpe_authorize."""
import unittest

from cedarpy import (
    Decision, PartialEntities, PolicySet, TpeAuthzResult, TpeClassification,
    is_authorized, is_authorized_partial, tpe_authorize, tpe_reauthorize,
)
from cedarpy.pst import (
    BinaryOp, EntityType, EntityUid, GetAttr, ResidualError, ScopeAny, Template, Var, entity_uids,
)

SCHEMA = """
    entity User;
    entity Doc = { status: String };
    action "view" appliesTo { principal: [User], resource: [Doc] };
"""

POLICIES = """
    permit(principal, action == Action::"view", resource)
    when { resource.status == "active" };
"""

PERMIT_AND_FORBID = """
    permit(principal, action == Action::"view", resource);
    forbid(principal, action == Action::"view", resource)
    when { resource.status == "blocked" };
"""


def _doc(doc_id, status):
    return f'[{{"uid": {{"type": "Doc", "id": "{doc_id}"}}, "attrs": {{"status": "{status}"}}, "parents": []}}]'


class TestPrincipalAndResourcePartiality(unittest.TestCase):
    def test_type_only_resource_produces_a_residual(self):
        result = tpe_authorize('User::"alice"', 'Action::"view"', "Doc", POLICIES, "[]", SCHEMA)
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.residual_ids, ("policy0",))

    def test_concrete_resource_resolves_allow(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', 'Doc::"d1"', POLICIES, _doc("d1", "active"), SCHEMA
        )
        self.assertEqual(result.decision, Decision.Allow)
        self.assertEqual(result.permits.true_ids, ("policy0",))
        self.assertEqual(result.residual_policies, {})

    def test_concrete_resource_resolves_deny(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', 'Doc::"d1"', POLICIES, _doc("d1", "inactive"), SCHEMA
        )
        self.assertEqual(result.decision, Decision.Deny)
        self.assertEqual(result.permits.false_ids, ("policy0",))


class TestPermitForbidStaySeparate(unittest.TestCase):
    def test_forbid_true_overrides_permit_true(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', 'Doc::"d1"', PERMIT_AND_FORBID, _doc("d1", "blocked"), SCHEMA
        )
        self.assertEqual(result.decision, Decision.Deny)
        self.assertEqual(result.permits.true_ids, ("policy0",))
        self.assertEqual(result.forbids.true_ids, ("policy1",))

    def test_residual_forbid_blocks_an_otherwise_true_permit(self):
        result = tpe_authorize('User::"alice"', 'Action::"view"', "Doc", PERMIT_AND_FORBID, "[]", SCHEMA)
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.true_ids, ("policy0",))
        self.assertEqual(result.forbids.residual_ids, ("policy1",))


# Twelve residual permits and twelve false ones. Cedar keeps residuals in a
# HashMap with a per-process random seed, so without sorting their order would
# vary from run to run. 12 ids also put "policy10" before "policy2".
MANY_POLICIES = "\n".join(
    f'permit(principal, action == Action::"view", resource) when {{ resource.status == "s{i}" }};'
    for i in range(12)
) + "\n" + "\n".join(
    'permit(principal, action == Action::"view", resource) when { principal == User::"nobody" };'
    for _ in range(12)
)


class TestIdOrderIsDeterministic(unittest.TestCase):
    def test_classification_ids_are_sorted(self):
        result = tpe_authorize('User::"alice"', 'Action::"view"', "Doc", MANY_POLICIES, "[]", SCHEMA)
        residual = tuple(f"policy{i}" for i in range(12))
        false = tuple(f"policy{i}" for i in range(12, 24))
        self.assertEqual(result.permits.residual_ids, tuple(sorted(residual)))
        self.assertEqual(result.permits.false_ids, tuple(sorted(false)))

    def test_residual_policies_keys_are_sorted(self):
        result = tpe_authorize('User::"alice"', 'Action::"view"', "Doc", MANY_POLICIES, "[]", SCHEMA)
        keys = list(result.residual_policies)
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(keys), 12)

    def test_reason_is_sorted(self):
        policies = "\n".join(
            'permit(principal, action == Action::"view", resource);' for _ in range(12)
        )
        result = tpe_authorize('User::"alice"', 'Action::"view"', "Doc", policies, "[]", SCHEMA)
        self.assertEqual(result.decision, Decision.Allow)
        self.assertEqual(result.reason, tuple(sorted(f"policy{i}" for i in range(12))))


class TestResidualPoliciesAreTypedNodes(unittest.TestCase):
    def test_residual_is_a_template_matching_the_expression(self):
        result = tpe_authorize('User::"alice"', 'Action::"view"', "Doc", POLICIES, "[]", SCHEMA)
        residual = result.residual_policies["policy0"]
        self.assertIsInstance(residual, Template)
        match residual.clauses[0].expr:
            case BinaryOp(op="eq", left=GetAttr(base=Var(name="resource"), attr="status")):
                matched = True
            case _:
                matched = False
        self.assertTrue(matched)

    def test_trivial_residuals_are_not_repeated(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', 'Doc::"d1"', POLICIES, _doc("d1", "active"), SCHEMA
        )
        self.assertEqual(result.residual_policies, {})


class TestIsAuthorizedPartialIsUnaffected(unittest.TestCase):
    def test_untouched(self):
        result = is_authorized_partial(
            {"principal": 'User::"alice"', "action": 'Action::"view"'}, POLICIES, "[]"
        )
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertIn("policy0", result.residuals)


class TestErrorHandling(unittest.TestCase):
    def test_missing_schema_raises(self):
        with self.assertRaises(ValueError):
            tpe_authorize('User::"alice"', 'Action::"view"', "Doc", POLICIES, "[]", "")

    def test_unparseable_principal_raises(self):
        with self.assertRaises(ValueError):
            tpe_authorize("not valid::", 'Action::"view"', "Doc", POLICIES, "[]", SCHEMA)

    def test_bare_type_action_raises(self):
        with self.assertRaises(ValueError):
            tpe_authorize('User::"alice"', "Action", "Doc", POLICIES, "[]", SCHEMA)

    def test_unparseable_policies_raises(self):
        with self.assertRaises(ValueError):
            tpe_authorize('User::"alice"', 'Action::"view"', "Doc", "not cedar", "[]", SCHEMA)

    def test_unparseable_entities_raises(self):
        with self.assertRaises(ValueError):
            tpe_authorize('User::"alice"', 'Action::"view"', "Doc", POLICIES, "not json", SCHEMA)


CONTEXT_SCHEMA = """
    entity User;
    entity Doc = { status: String };
    action "view" appliesTo {
        principal: [User],
        resource: [Doc],
        context: { mfa: Bool }
    };
"""

CONTEXT_POLICIES = """
    permit(principal, action == Action::"view", resource)
    when { context.mfa };
"""


class TestContextUnknownVersusEmpty(unittest.TestCase):
    """`context=None` means unknown, matching PartialRequest and
    is_authorized_partial. A known-empty context is `{}`."""

    def test_omitted_context_is_unknown_and_stays_residual(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', 'Doc::"d1"',
            CONTEXT_POLICIES, _doc("d1", "active"), CONTEXT_SCHEMA,
        )
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.residual_ids, ("policy0",))

    def test_explicit_context_resolves(self):
        allowed = tpe_authorize(
            'User::"alice"', 'Action::"view"', 'Doc::"d1"',
            CONTEXT_POLICIES, _doc("d1", "active"), CONTEXT_SCHEMA, context={"mfa": True},
        )
        self.assertEqual(allowed.decision, Decision.Allow)

        denied = tpe_authorize(
            'User::"alice"', 'Action::"view"', 'Doc::"d1"',
            CONTEXT_POLICIES, _doc("d1", "active"), CONTEXT_SCHEMA, context={"mfa": False},
        )
        self.assertEqual(denied.decision, Decision.Deny)

    def test_empty_context_is_not_the_same_as_unknown(self):
        # {} is a known context, so a policy reading a required attribute of it
        # is an error rather than a residual.
        with self.assertRaises(ValueError):
            tpe_authorize(
                'User::"alice"', 'Action::"view"', 'Doc::"d1"',
                CONTEXT_POLICIES, _doc("d1", "active"), CONTEXT_SCHEMA, context={},
            )


class TestEntityUidInputForms(unittest.TestCase):
    def test_dict_form_for_a_concrete_entity(self):
        result = tpe_authorize(
            {"type": "User", "id": "alice"},
            {"type": "Action", "id": "view"},
            {"type": "Doc", "id": "d1"},
            POLICIES, _doc("d1", "active"), SCHEMA,
        )
        self.assertEqual(result.decision, Decision.Allow)

    def test_dict_without_id_means_an_unknown_id(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', {"type": "Doc"}, POLICIES, "[]", SCHEMA
        )
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.residual_ids, ("policy0",))

    def test_pst_entity_type_means_an_unknown_id(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', EntityType("Doc"), POLICIES, "[]", SCHEMA
        )
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.residual_ids, ("policy0",))

    def test_id_cedar_surface_syntax_rejects_is_accepted_in_dict_form(self):
        result = tpe_authorize(
            {"type": "User", "id": "alice\nbob"},
            'Action::"view"', 'Doc::"d1"', POLICIES, _doc("d1", "active"), SCHEMA,
        )
        self.assertEqual(result.decision, Decision.Allow)

    def test_unusable_euid_input_type_raises(self):
        with self.assertRaises(TypeError):
            tpe_authorize(42, 'Action::"view"', "Doc", POLICIES, "[]", SCHEMA)


COUNTER_SCHEMA = """
    entity User;
    entity Doc = { n: Long };
    action "view" appliesTo { principal: [User], resource: [Doc] };
"""

# With resource.n = 1 the addition overflows Long, so the right operand is
# certain to error. The left operand stays undecided while the principal id is
# unknown, so TPE keeps the policy as a residual holding a ResidualError.
ERROR_ON_THE_RIGHT = """
    permit(principal, action == Action::"view", resource)
    when { principal == User::"alice" && resource.n + 9223372036854775807 > 0 };
"""

# The same condition with the operands swapped. `&&` evaluates its left operand
# first, so the error decides the whole policy.
ERROR_ON_THE_LEFT = """
    permit(principal, action == Action::"view", resource)
    when { resource.n + 9223372036854775807 > 0 && principal == User::"alice" };
"""

COUNTER_DOC = '[{"uid": {"type": "Doc", "id": "d1"}, "attrs": {"n": 1}, "parents": []}]'


def _counter_request(principal_id):
    return {
        "principal": f'User::"{principal_id}"', "action": 'Action::"view"',
        "resource": 'Doc::"d1"', "context": {},
    }


class TestErroringResiduals(unittest.TestCase):
    """A subexpression TPE knows will error, inside a residual.

    Several assertions here pin current upstream behavior from cedar#2605
    (https://github.com/cedar-policy/cedar/issues/2605): Cedar stores the
    known error as a call to an `error` function that does not exist. When
    upstream fixes that, these tests fail by design: update them and the
    "Residuals that are certain to error" section of the guide together.
    """

    def _residual(self):
        return tpe_authorize("User", 'Action::"view"', 'Doc::"d1"', ERROR_ON_THE_RIGHT, COUNTER_DOC, COUNTER_SCHEMA)

    def test_an_error_on_the_right_leaves_a_residual(self):
        result = self._residual()
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.residual_ids, ("policy0",))
        self.assertEqual(result.permits.error_ids, ())

    def test_the_residual_holds_a_residual_error_node(self):
        expr = self._residual().residual_policies["policy0"].clauses[0].expr
        match expr:
            case BinaryOp(op="and", left=BinaryOp(op="eq", left=Var(name="principal")), right=ResidualError()):
                matched = True
            case _:
                matched = False
        self.assertTrue(matched, expr)

    def test_an_error_on_the_left_errors_the_whole_policy(self):
        result = tpe_authorize("User", 'Action::"view"', 'Doc::"d1"', ERROR_ON_THE_LEFT, COUNTER_DOC, COUNTER_SCHEMA)
        self.assertEqual(result.decision, Decision.Deny)
        self.assertEqual(result.permits.error_ids, ("policy0",))
        self.assertEqual(result.residual_policies, {})

    def test_the_residual_policy_set_renders_text_that_does_not_parse(self):
        # cedar#2605: the known error renders as `error()`.
        text = str(self._residual().residual_policy_set)
        self.assertIn("error()", text)
        with self.assertRaisesRegex(ValueError, "`error` is not a valid function"):
            PolicySet.from_str(text)

    def test_binding_the_unknown_reaches_the_full_decision(self):
        result = self._residual()
        for principal_id in ("alice", "bob"):
            with self.subTest(principal=principal_id):
                request = _counter_request(principal_id)
                full = is_authorized(request, ERROR_ON_THE_RIGHT, COUNTER_DOC, COUNTER_SCHEMA)
                via_handle = is_authorized(request, result.residual_policy_set, COUNTER_DOC, COUNTER_SCHEMA)
                reauthorized = result.reauthorize(request)
                self.assertEqual(full.decision, Decision.Deny)
                self.assertEqual(via_handle.decision, full.decision)
                self.assertEqual(reauthorized.decision, full.decision)
                self.assertEqual(len(via_handle.diagnostics.errors), len(full.diagnostics.errors))
                self.assertEqual(len(reauthorized.diagnostics.errors), len(full.diagnostics.errors))

    def test_reevaluating_the_residual_reports_a_different_error(self):
        # The policy errors in both cases, but only the full evaluation names
        # the cause. Re-evaluating the residual reports the missing `error`
        # function instead (cedar#2605).
        result = self._residual()
        request = _counter_request("alice")
        full = is_authorized(request, ERROR_ON_THE_RIGHT, COUNTER_DOC, COUNTER_SCHEMA)
        self.assertIn("integer overflow", full.diagnostics.errors[0])
        for name, response in (
            ("reauthorize", result.reauthorize(request)),
            ("residual handle", is_authorized(request, result.residual_policy_set, COUNTER_DOC, COUNTER_SCHEMA)),
        ):
            with self.subTest(path=name):
                self.assertEqual(len(response.diagnostics.errors), 1)
                self.assertIn("extension function `error` does not exist", response.diagnostics.errors[0])


class TestResidualPolicySetHandle(unittest.TestCase):
    def test_residuals_come_back_as_a_reusable_policy_set(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', "Doc", POLICIES, "[]", SCHEMA
        )
        self.assertIsInstance(result.residual_policy_set, PolicySet)
        self.assertEqual(len(result.residual_policy_set), 1)

        # The handle drops straight into is_authorized once the unknowns are bound.
        decided = is_authorized(
            {"principal": 'User::"alice"', "action": 'Action::"view"', "resource": 'Doc::"d1"'},
            result.residual_policy_set, _doc("d1", "active"), SCHEMA,
        )
        self.assertEqual(decided.decision, Decision.Allow)


class TestReauthorize(unittest.TestCase):
    def test_reauthorize_keeps_the_principal_from_the_original_call(self):
        principal = {"type": "User", "id": "alice"}
        result = tpe_authorize(principal, 'Action::"view"', "Doc", POLICIES, "[]", SCHEMA)
        principal["id"] = "bob"
        with self.assertRaises(ValueError):
            result.reauthorize({"principal": principal, "action": 'Action::"view"', "resource": 'Doc::"d1"'})

    def test_binding_the_unknown_reaches_a_decision(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', "Doc", POLICIES, "[]", SCHEMA
        )
        self.assertEqual(result.decision, Decision.NoDecision)

        allowed = result.reauthorize(
            {"principal": 'User::"alice"', "action": 'Action::"view"', "resource": 'Doc::"d1"'},
            entities=_doc("d1", "active"),
        )
        self.assertEqual(allowed.decision, Decision.Allow)
        self.assertEqual(allowed.diagnostics.reasons, ["policy0"])

        denied = result.reauthorize(
            {"principal": 'User::"alice"', "action": 'Action::"view"', "resource": 'Doc::"d1"'},
            entities=_doc("d1", "inactive"),
        )
        self.assertEqual(denied.decision, Decision.Deny)

    def test_reauthorize_reuses_the_entities_tpe_ran_with(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', "Doc", POLICIES, _doc("d1", "active"), SCHEMA
        )
        allowed = result.reauthorize(
            {"principal": 'User::"alice"', "action": 'Action::"view"', "resource": 'Doc::"d1"'}
        )
        self.assertEqual(allowed.decision, Decision.Allow)

    def test_a_request_contradicting_the_partial_request_raises(self):
        # TPE was told the principal is User::"alice"; reauthorizing as someone
        # else is not a decision the partial evaluation sanctioned.
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', "Doc", POLICIES, "[]", SCHEMA
        )
        with self.assertRaises(ValueError):
            result.reauthorize(
                {"principal": 'User::"bob"', "action": 'Action::"view"', "resource": 'Doc::"d1"'},
                entities=_doc("d1", "active"),
            )

    def test_reauthorize_carries_the_correlation_id(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', "Doc", POLICIES, "[]", SCHEMA
        )
        decided = result.reauthorize(
            {
                "principal": 'User::"alice"', "action": 'Action::"view"',
                "resource": 'Doc::"d1"', "correlation_id": "req-42",
            },
            entities=_doc("d1", "active"),
        )
        self.assertEqual(decided.correlation_id, "req-42")

    def test_free_function_takes_the_inputs_explicitly(self):
        decided = tpe_reauthorize(
            request={"principal": 'User::"alice"', "action": 'Action::"view"', "resource": 'Doc::"d1"'},
            principal='User::"alice"', action='Action::"view"', resource="Doc",
            policies=POLICIES, entities=_doc("d1", "active"), schema=SCHEMA,
        )
        self.assertEqual(decided.decision, Decision.Allow)

    def test_a_hand_built_result_cannot_reauthorize(self):
        bare = TpeAuthzResult(
            decision=Decision.NoDecision, reason=(), permits=TpeClassification((), (), (), ()),
            forbids=TpeClassification((), (), (), ()), residual_policies={},
            residual_policy_set=PolicySet.from_str(""), metrics={},
        )
        with self.assertRaises(ValueError):
            bare.reauthorize({"principal": 'User::"alice"', "action": 'Action::"view"', "resource": 'Doc::"d1"'})


PARTIAL_ENTITIES = [
    # status is unknown: the entity exists, its attributes do not yet.
    {"uid": {"type": "Doc", "id": "d1"}, "parents": []},
]


class TestPartialEntities(unittest.TestCase):
    def test_matching_a_private_attribute_is_not_a_partial_entity_document(self):
        class Lookalike:
            _partial_entities_json = "[]"

        with self.assertRaises(TypeError):
            tpe_authorize('User::"alice"', 'Action::"view"', "Doc", POLICIES, Lookalike(), SCHEMA)

    def test_unknown_entity_attributes_stay_residual(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', 'Doc::"d1"',
            POLICIES, PartialEntities.from_json(PARTIAL_ENTITIES), SCHEMA,
        )
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.residual_ids, ("policy0",))

    def test_the_same_entities_fully_known_resolve(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', 'Doc::"d1"',
            POLICIES, PartialEntities.from_json(
                [{"uid": {"type": "Doc", "id": "d1"}, "attrs": {"status": "active"}, "parents": []}]
            ), SCHEMA,
        )
        self.assertEqual(result.decision, Decision.Allow)

    def test_reauthorizing_a_partial_document_requires_concrete_entities(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', 'Doc::"d1"',
            POLICIES, PartialEntities.from_json(PARTIAL_ENTITIES), SCHEMA,
        )
        request = {"principal": 'User::"alice"', "action": 'Action::"view"', "resource": 'Doc::"d1"'}
        with self.assertRaises(ValueError):
            result.reauthorize(request)

        decided = result.reauthorize(request, entities=_doc("d1", "active"))
        self.assertEqual(decided.decision, Decision.Allow)

    def test_from_json_accepts_text_as_well_as_data(self):
        as_text = PartialEntities.from_json('[{"uid": {"type": "Doc", "id": "d1"}, "parents": []}]')
        self.assertEqual(as_text, PartialEntities.from_json(PARTIAL_ENTITIES))

    def test_from_json_rejects_a_dict_at_construction(self):
        # Cedar reads an entity document only as a list, so no dict can work.
        # A single entity dict is the likely mistake.
        for not_a_list in (PARTIAL_ENTITIES[0], {}, {'Doc::"d1"': PARTIAL_ENTITIES[0]}):
            with self.subTest(not_a_list=not_a_list):
                with self.assertRaisesRegex(TypeError, "wrap a single entity in a list"):
                    PartialEntities.from_json(not_a_list)

    def test_from_json_rejects_other_types(self):
        for value in (None, 42, (PARTIAL_ENTITIES[0],)):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    PartialEntities.from_json(value)

    def test_malformed_partial_entities_raise(self):
        with self.assertRaises(ValueError):
            tpe_authorize(
                'User::"alice"', 'Action::"view"', 'Doc::"d1"',
                POLICIES, PartialEntities.from_json("not json"), SCHEMA,
            )


class TestEntityUidsOnResiduals(unittest.TestCase):
    """`entity_uids` on a residual reports what still needs loading.

    A residual from `is_authorized_partial` cannot be represented as PST nodes
    at all, so a TPE residual is the only residual it can walk.
    """

    SCHEMA = """
        entity Group;
        entity User in [Group];
        entity Doc = { status: String, owner: User };
        action "view" appliesTo { principal: [User], resource: [Doc] };
    """
    POLICIES = """
        permit(principal, action == Action::"view", resource)
        when { resource.owner == User::"bob" || principal in Group::"admins" };
    """

    def test_a_residual_names_the_entities_still_to_be_loaded(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', "Doc", self.POLICIES, "[]", self.SCHEMA
        )
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(
            entity_uids(result.residual_policies["policy0"]),
            frozenset({
                EntityUid(EntityType("User"), "bob"),
                EntityUid(EntityType("User"), "alice"),
                EntityUid(EntityType("Group"), "admins"),
            }),
        )

    def test_the_whole_residual_mapping_can_be_walked_at_once(self):
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', "Doc", self.POLICIES, "[]", self.SCHEMA
        )
        self.assertEqual(
            entity_uids(result.residual_policies),
            entity_uids(result.residual_policies["policy0"]),
        )

    def test_the_residual_policy_set_handle_is_not_a_pst_node(self):
        """`residual_policy_set` is the engine's handle, not nodes.

        Walking it would silently find nothing, so it raises instead. Convert
        it with `to_pst()` first, or use `residual_policies`.
        """
        result = tpe_authorize(
            'User::"alice"', 'Action::"view"', "Doc", self.POLICIES, "[]", self.SCHEMA
        )
        with self.assertRaises(TypeError):
            entity_uids(result.residual_policy_set)
        self.assertIsInstance(entity_uids(result.residual_policy_set.to_pst()), frozenset)

    def test_policy_set_contains_all_reductions_not_original_scopes(self):
        """Regression for cedar-policy/cedar#2540: one true permit, one undecided forbid."""
        policies = """
            permit(principal == User::"alice", action == Action::"view", resource);
            forbid(principal, action == Action::"view", resource == Doc::"private");
        """
        result = tpe_authorize('User::"alice"', 'Action::"view"', "Doc", policies, "[]", SCHEMA)
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.true_ids, ("policy0",))
        self.assertEqual(set(result.residual_policies), {"policy1"})

        reduced = result.residual_policy_set.to_pst().static_policies
        self.assertEqual(set(reduced), {"policy0", "policy1"})
        self.assertEqual(reduced["policy1"], result.residual_policies["policy1"])
        for policy in reduced.values():
            with self.subTest(policy=policy.id):
                self.assertEqual((policy.principal, policy.action, policy.resource),
                                 (ScopeAny(), ScopeAny(), ScopeAny()))
