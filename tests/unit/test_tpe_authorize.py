"""Unit tests for is_authorized_tpe and result.reauthorize."""
import unittest

import cedarpy
from cedarpy import (
    Decision, PartialEntities, PolicySet, is_authorized, is_authorized_partial, is_authorized_tpe,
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


def _request(**fields):
    return {"principal": 'User::"alice"', "action": 'Action::"view"', "resource": "Doc", **fields}


def _doc(doc_id, status):
    return f'[{{"uid": {{"type": "Doc", "id": "{doc_id}"}}, "attrs": {{"status": "{status}"}}, "parents": []}}]'


class TestPrincipalAndResourcePartiality(unittest.TestCase):
    def test_type_only_resource_produces_a_residual(self):
        result = is_authorized_tpe(_request(), POLICIES, "[]", SCHEMA)
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.residual_ids, ("policy0",))

    def test_concrete_resource_resolves_allow(self):
        result = is_authorized_tpe(
            _request(resource='Doc::"d1"'), POLICIES, _doc("d1", "active"), SCHEMA
        )
        self.assertEqual(result.decision, Decision.Allow)
        self.assertEqual(result.permits.true_ids, ("policy0",))
        self.assertEqual(result.residual_policies, {})

    def test_concrete_resource_resolves_deny(self):
        result = is_authorized_tpe(
            _request(resource='Doc::"d1"'), POLICIES, _doc("d1", "inactive"), SCHEMA
        )
        self.assertEqual(result.decision, Decision.Deny)
        self.assertEqual(result.permits.false_ids, ("policy0",))


class TestPermitForbidStaySeparate(unittest.TestCase):
    def test_forbid_true_overrides_permit_true(self):
        result = is_authorized_tpe(
            _request(resource='Doc::"d1"'), PERMIT_AND_FORBID, _doc("d1", "blocked"), SCHEMA
        )
        self.assertEqual(result.decision, Decision.Deny)
        self.assertEqual(result.permits.true_ids, ("policy0",))
        self.assertEqual(result.forbids.true_ids, ("policy1",))

    def test_residual_forbid_blocks_an_otherwise_true_permit(self):
        result = is_authorized_tpe(_request(), PERMIT_AND_FORBID, "[]", SCHEMA)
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
        result = is_authorized_tpe(_request(), MANY_POLICIES, "[]", SCHEMA)
        residual = tuple(f"policy{i}" for i in range(12))
        false = tuple(f"policy{i}" for i in range(12, 24))
        self.assertEqual(result.permits.residual_ids, tuple(sorted(residual)))
        self.assertEqual(result.permits.false_ids, tuple(sorted(false)))

    def test_residual_policies_keys_are_sorted(self):
        result = is_authorized_tpe(_request(), MANY_POLICIES, "[]", SCHEMA)
        keys = list(result.residual_policies)
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(keys), 12)

    def test_reason_is_sorted(self):
        policies = "\n".join(
            'permit(principal, action == Action::"view", resource);' for _ in range(12)
        )
        result = is_authorized_tpe(_request(), policies, "[]", SCHEMA)
        self.assertEqual(result.decision, Decision.Allow)
        self.assertEqual(result.reason, tuple(sorted(f"policy{i}" for i in range(12))))


class TestResidualPoliciesAreTypedNodes(unittest.TestCase):
    def test_residual_is_a_template_matching_the_expression(self):
        result = is_authorized_tpe(_request(), POLICIES, "[]", SCHEMA)
        residual = result.residual_policies["policy0"]
        self.assertIsInstance(residual, Template)
        match residual.clauses[0].expr:
            case BinaryOp(op="eq", left=GetAttr(base=Var(name="resource"), attr="status")):
                matched = True
            case _:
                matched = False
        self.assertTrue(matched)

    def test_trivial_residuals_are_not_repeated(self):
        result = is_authorized_tpe(
            _request(resource='Doc::"d1"'), POLICIES, _doc("d1", "active"), SCHEMA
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
            is_authorized_tpe(_request(), POLICIES, "[]", "")

    def test_unparseable_principal_raises(self):
        with self.assertRaises(ValueError):
            is_authorized_tpe(_request(principal="not valid::"), POLICIES, "[]", SCHEMA)

    def test_bare_type_action_raises(self):
        with self.assertRaises(ValueError):
            is_authorized_tpe(_request(action="Action"), POLICIES, "[]", SCHEMA)

    def test_unparseable_policies_raises(self):
        with self.assertRaises(ValueError):
            is_authorized_tpe(_request(), "not cedar", "[]", SCHEMA)

    def test_unparseable_entities_raises(self):
        with self.assertRaises(ValueError):
            is_authorized_tpe(_request(), POLICIES, "not json", SCHEMA)

    def test_required_request_fields_cannot_be_omitted_or_none(self):
        for field in ("principal", "action", "resource"):
            for present in (False, True):
                request = _request()
                if present:
                    request[field] = None
                else:
                    del request[field]
                with self.subTest(field=field, present=present), self.assertRaisesRegex(ValueError, field):
                    is_authorized_tpe(request, POLICIES, "[]", SCHEMA)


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
    """An omitted context is unknown; an explicit empty dict is known."""

    def test_omitted_context_is_unknown_and_stays_residual(self):
        result = is_authorized_tpe(
            _request(resource='Doc::"d1"'), CONTEXT_POLICIES, _doc("d1", "active"), CONTEXT_SCHEMA,
        )
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.residual_ids, ("policy0",))

    def test_explicit_context_resolves(self):
        allowed = is_authorized_tpe(
            _request(resource='Doc::"d1"', context={"mfa": True}),
            CONTEXT_POLICIES, _doc("d1", "active"), CONTEXT_SCHEMA,
        )
        self.assertEqual(allowed.decision, Decision.Allow)

        denied = is_authorized_tpe(
            _request(resource='Doc::"d1"', context={"mfa": False}),
            CONTEXT_POLICIES, _doc("d1", "active"), CONTEXT_SCHEMA,
        )
        self.assertEqual(denied.decision, Decision.Deny)

    def test_empty_context_is_not_the_same_as_unknown(self):
        # {} is a known context, so a policy reading a required attribute of it
        # is an error rather than a residual.
        with self.assertRaises(ValueError):
            is_authorized_tpe(
                _request(resource='Doc::"d1"', context={}),
                CONTEXT_POLICIES, _doc("d1", "active"), CONTEXT_SCHEMA,
            )


DEVICE_SCHEMA = """
    entity User;
    entity Doc;
    action "view" appliesTo {
        principal: [User], resource: [Doc], context: { device?: { trusted: Bool } }
    };
"""

DEVICE_POLICY = """
    permit(principal, action, resource == Doc::"d1")
    when { context has device && context.device.trusted };
"""


class TestReauthorizeContext(unittest.TestCase):
    def test_omitted_context_inherits_the_original_nested_value(self):
        partial = _request(context={"device": {"trusted": True}})
        result = is_authorized_tpe(partial, DEVICE_POLICY, [], DEVICE_SCHEMA)
        self.assertEqual(result.decision, Decision.NoDecision)
        partial["context"]["device"]["trusted"] = False

        concrete = _request(resource='Doc::"d1"')
        self.assertEqual(result.reauthorize(concrete).decision, Decision.Allow)
        self.assertNotIn("context", concrete)

        concrete["context"] = {"device": {"trusted": True}}
        self.assertEqual(result.reauthorize(concrete).decision, Decision.Allow)
        self.assertEqual(concrete["context"], {"device": {"trusted": True}})

    def test_explicit_empty_or_changed_context_cannot_override_known_context(self):
        result = is_authorized_tpe(
            _request(context={"device": {"trusted": True}}), DEVICE_POLICY, [], DEVICE_SCHEMA,
        )
        # Both contexts are schema-valid, so rejection must be for a contradiction.
        for context in ({}, {"device": {"trusted": False}}):
            with self.subTest(context=context), self.assertRaises(ValueError):
                result.reauthorize(_request(resource='Doc::"d1"', context=context))

    def test_known_empty_context_cannot_gain_a_field(self):
        concrete = _request(resource='Doc::"d1"')
        result = is_authorized_tpe({**concrete, "context": {}}, DEVICE_POLICY, [], DEVICE_SCHEMA)
        self.assertEqual(result.decision, Decision.Deny)
        self.assertEqual(result.permits.false_ids, ("policy0",))
        self.assertEqual(result.reauthorize(concrete).decision, Decision.Deny)
        self.assertEqual(result.reauthorize({**concrete, "context": {}}).decision, Decision.Deny)
        with self.assertRaises(ValueError):
            result.reauthorize({**concrete, "context": {"device": {"trusted": True}}})

    def test_unknown_context_can_be_bound_independently_on_each_call(self):
        concrete = _request(resource='Doc::"d1"')
        result = is_authorized_tpe(concrete, DEVICE_POLICY, [], DEVICE_SCHEMA)
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.residual_ids, ("policy0",))
        for fields, decision in (
            ({"context": {"device": {"trusted": True}}}, Decision.Allow),
            ({"context": {}}, Decision.Deny),
            ({}, Decision.Deny),
        ):
            with self.subTest(fields=fields):
                response = result.reauthorize({**concrete, **fields})
                self.assertEqual(response.decision, decision)
                self.assertEqual(response.diagnostics.errors, [])


class TestEntityUidInputForms(unittest.TestCase):
    def test_dict_form_for_a_concrete_entity(self):
        result = is_authorized_tpe(
            {"principal": {"type": "User", "id": "alice"},
             "action": {"type": "Action", "id": "view"},
             "resource": {"type": "Doc", "id": "d1"}},
            POLICIES, _doc("d1", "active"), SCHEMA,
        )
        self.assertEqual(result.decision, Decision.Allow)

    def test_dict_without_id_means_an_unknown_id(self):
        result = is_authorized_tpe(
            _request(resource={"type": "Doc"}), POLICIES, "[]", SCHEMA
        )
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.residual_ids, ("policy0",))

    def test_pst_entity_type_means_an_unknown_id(self):
        result = is_authorized_tpe(
            _request(resource=EntityType("Doc")), POLICIES, "[]", SCHEMA
        )
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.residual_ids, ("policy0",))

    def test_id_cedar_surface_syntax_rejects_is_accepted_in_dict_form(self):
        result = is_authorized_tpe(
            _request(principal={"type": "User", "id": "alice\nbob"}, resource='Doc::"d1"'),
            POLICIES, _doc("d1", "active"), SCHEMA,
        )
        self.assertEqual(result.decision, Decision.Allow)

    def test_unusable_euid_input_type_raises(self):
        with self.assertRaises(TypeError):
            is_authorized_tpe(_request(principal=42), POLICIES, "[]", SCHEMA)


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
        return is_authorized_tpe(
            _request(principal="User", resource='Doc::"d1"'), ERROR_ON_THE_RIGHT, COUNTER_DOC, COUNTER_SCHEMA
        )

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
        result = is_authorized_tpe(
            _request(principal="User", resource='Doc::"d1"'), ERROR_ON_THE_LEFT, COUNTER_DOC, COUNTER_SCHEMA
        )
        self.assertEqual(result.decision, Decision.Deny)
        self.assertEqual(result.permits.error_ids, ("policy0",))
        self.assertEqual(result.residual_policies, {})

    def test_filter_preserves_error_nodes_in_both_effects(self):
        policies = ERROR_ON_THE_RIGHT + ERROR_ON_THE_LEFT.replace("permit(", "forbid(")
        result = is_authorized_tpe(
            _request(principal="User", resource='Doc::"d1"'), policies, COUNTER_DOC, COUNTER_SCHEMA
        )
        permits = result.residual_policy_set.to_pst(effect="permit").static_policies
        forbids = result.residual_policy_set.to_pst(effect="forbid").static_policies
        self.assertEqual(list(permits), ["policy0"])
        self.assertEqual(permits["policy0"], result.residual_policies["policy0"])
        self.assertIsInstance(permits["policy0"].clauses[0].expr.right, ResidualError)
        self.assertEqual(list(forbids), ["policy1"])
        self.assertIsInstance(forbids["policy1"].clauses[0].expr, ResidualError)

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
        result = is_authorized_tpe(_request(), POLICIES, "[]", SCHEMA)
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
        result = is_authorized_tpe(_request(principal=principal), POLICIES, "[]", SCHEMA)
        principal["id"] = "bob"
        with self.assertRaises(ValueError):
            result.reauthorize({"principal": principal, "action": 'Action::"view"', "resource": 'Doc::"d1"'})

    def test_binding_the_unknown_reaches_a_decision(self):
        result = is_authorized_tpe(_request(), POLICIES, "[]", SCHEMA)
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
        result = is_authorized_tpe(_request(), POLICIES, _doc("d1", "active"), SCHEMA)
        allowed = result.reauthorize(_request(resource='Doc::"d1"'))
        self.assertEqual(allowed.decision, Decision.Allow)

    def test_mutating_the_original_entities_does_not_change_reauthorization(self):
        entities = [{"uid": {"type": "Doc", "id": "d1"}, "attrs": {"status": "active"}, "parents": []}]
        result = is_authorized_tpe(_request(), POLICIES, entities, SCHEMA)
        entities[0]["attrs"]["status"] = "inactive"
        allowed = result.reauthorize(_request(resource='Doc::"d1"'))
        self.assertEqual(allowed.decision, Decision.Allow)

    def test_a_request_contradicting_the_partial_request_raises(self):
        # TPE was told the principal is User::"alice"; reauthorizing as someone
        # else is not a decision the partial evaluation sanctioned.
        result = is_authorized_tpe(_request(), POLICIES, "[]", SCHEMA)
        with self.assertRaises(ValueError):
            result.reauthorize(
                {"principal": 'User::"bob"', "action": 'Action::"view"', "resource": 'Doc::"d1"'},
                entities=_doc("d1", "active"),
            )

    def test_reauthorize_requires_all_three_concrete_uids(self):
        concrete = _request(resource='Doc::"d1"')
        result = is_authorized_tpe(concrete, POLICIES, _doc("d1", "active"), SCHEMA)
        for field in ("principal", "action", "resource"):
            request = concrete.copy()
            del request[field]
            with self.subTest(field=field), self.assertRaisesRegex((KeyError, ValueError), field):
                result.reauthorize(request)

    def test_reauthorize_carries_the_correlation_id(self):
        result = is_authorized_tpe(_request(), POLICIES, "[]", SCHEMA)
        decided = result.reauthorize(
            {
                "principal": 'User::"alice"', "action": 'Action::"view"',
                "resource": 'Doc::"d1"', "correlation_id": "req-42",
            },
            entities=_doc("d1", "active"),
        )
        self.assertEqual(decided.correlation_id, "req-42")

    def test_old_free_functions_are_not_public(self):
        for name in ("tpe_authorize", "tpe_reauthorize"):
            with self.subTest(name=name):
                self.assertFalse(hasattr(cedarpy, name))


PARTIAL_ENTITIES = [
    # status is unknown: the entity exists, its attributes do not yet.
    {"uid": {"type": "Doc", "id": "d1"}, "parents": []},
]


class TestPartialEntities(unittest.TestCase):
    def test_matching_a_private_attribute_is_not_a_partial_entity_document(self):
        class Lookalike:
            _partial_entities_json = "[]"

        with self.assertRaises(TypeError):
            is_authorized_tpe(_request(), POLICIES, Lookalike(), SCHEMA)

    def test_unknown_entity_attributes_stay_residual(self):
        result = is_authorized_tpe(
            _request(resource='Doc::"d1"'),
            POLICIES, PartialEntities.from_json(PARTIAL_ENTITIES), SCHEMA,
        )
        self.assertEqual(result.decision, Decision.NoDecision)
        self.assertEqual(result.permits.residual_ids, ("policy0",))

    def test_the_same_entities_fully_known_resolve(self):
        result = is_authorized_tpe(
            _request(resource='Doc::"d1"'),
            POLICIES, PartialEntities.from_json(
                [{"uid": {"type": "Doc", "id": "d1"}, "attrs": {"status": "active"}, "parents": []}]
            ), SCHEMA,
        )
        self.assertEqual(result.decision, Decision.Allow)

    def test_reauthorizing_a_partial_document_requires_concrete_entities(self):
        result = is_authorized_tpe(
            _request(resource='Doc::"d1"'),
            POLICIES, PartialEntities.from_json(PARTIAL_ENTITIES), SCHEMA,
        )
        request = {"principal": 'User::"alice"', "action": 'Action::"view"', "resource": 'Doc::"d1"'}
        with self.assertRaises(ValueError):
            result.reauthorize(request)

        decided = result.reauthorize(request, entities=_doc("d1", "active"))
        self.assertEqual(decided.decision, Decision.Allow)

    def test_reauthorize_rejects_partial_entities(self):
        result = is_authorized_tpe(
            _request(resource='Doc::"d1"'),
            POLICIES, PartialEntities.from_json(PARTIAL_ENTITIES), SCHEMA,
        )
        request = {"principal": 'User::"alice"', "action": 'Action::"view"', "resource": 'Doc::"d1"'}
        with self.assertRaisesRegex(TypeError, "needs concrete entities, not PartialEntities"):
            result.reauthorize(request, entities=PartialEntities.from_json(PARTIAL_ENTITIES))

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
            is_authorized_tpe(
                _request(resource='Doc::"d1"'), POLICIES, PartialEntities.from_json("not json"), SCHEMA,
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
        result = is_authorized_tpe(_request(), self.POLICIES, "[]", self.SCHEMA)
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
        result = is_authorized_tpe(_request(), self.POLICIES, "[]", self.SCHEMA)
        self.assertEqual(
            entity_uids(result.residual_policies),
            entity_uids(result.residual_policies["policy0"]),
        )

    def test_the_residual_policy_set_handle_is_not_a_pst_node(self):
        """`residual_policy_set` is the engine's handle, not nodes.

        Walking it would silently find nothing, so it raises instead. Convert
        it with `to_pst()` first, or use `residual_policies`.
        """
        result = is_authorized_tpe(_request(), self.POLICIES, "[]", self.SCHEMA)
        with self.assertRaises(TypeError):
            entity_uids(result.residual_policy_set)
        self.assertIsInstance(entity_uids(result.residual_policy_set.to_pst()), frozenset)

    def test_policy_set_contains_all_reductions_not_original_scopes(self):
        """Regression for cedar-policy/cedar#2540: one true permit, one undecided forbid."""
        policies = """
            permit(principal == User::"alice", action == Action::"view", resource);
            forbid(principal, action == Action::"view", resource == Doc::"private");
        """
        result = is_authorized_tpe(_request(), policies, "[]", SCHEMA)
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
