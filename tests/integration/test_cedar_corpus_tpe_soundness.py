"""Checks type-aware partial evaluation against the cedar fuzzer corpus.

The corpus in ``cedar-integration-tests/corpus-tests.tar.gz`` holds concrete
requests whose expected decisions, reasons, and error counts come from
Cedar's differential testing against its Lean model. TPE has no fixtures of
its own there, but each concrete request gives a soundness property:

* With every input known, ``tpe_authorize`` must reach the expected decision.
* With the resource id, the principal id, the context, or all three unknown,
  any decision TPE does reach must be the expected one. ``reauthorize`` with
  the original concrete request must then reproduce the expected decision,
  reasons, and error count.

This is the property cedar-spec's ``tpe-residual-reauthorize-drt`` target
checks upstream. Running it here also exercises cedarpy's own conversions:
entity-uid input forms, context handling, and the reauthorize path.

Only requests with ``validateRequest=true`` are checked, because TPE always
validates the request against the schema. Tests whose policies, schema, or
entities fail to parse are skipped: the concrete corpus suite covers those.

Two TPE behaviors differ from concrete authorization, and the check allows
for them. Anything else is a finding.

* TPE requires policies that validate against the schema. It raises
  ``ValueError`` ("policy failed to validate against the schema") where
  ``is_authorized`` evaluates the same policies. About a fifth of the corpus
  requests at 4.15.0 hit this; it is allowed only when ``validate_policies``
  also rejects the policies.
* TPE treats an entity absent from the entity set as unknown, where concrete
  evaluation treats it as an entity with no attributes or parents
  (``tpe/evaluator.rs``: ``get_attrs`` returning ``None`` leaves the
  expression residual). So a fully known request that reads a missing entity
  can end in ``NoDecision``. It is allowed only when the request or a policy
  literal names an entity that is missing; ``reauthorize`` must still decide.

Not part of ``make integration-tests``; run it with ``make corpus-tests``.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

import pytest

import cedarpy
from cedarpy import Decision, pst

from integration.test_cedar_corpus_tests import CORPUS_DIR, _load_test, corpus_dir  # noqa: F401


@dataclass(frozen=True)
class _Variant:
    """Which parts of a concrete request are made unknown."""
    name: str
    unknown_principal: bool = False
    unknown_resource: bool = False
    unknown_context: bool = False


VARIANTS = (
    _Variant("concrete"),
    _Variant("unknown_resource", unknown_resource=True),
    _Variant("unknown_principal", unknown_principal=True),
    _Variant("unknown_context", unknown_context=True),
    _Variant("all_unknown", unknown_principal=True, unknown_resource=True, unknown_context=True),
)


def _type_only(euid: dict) -> dict:
    return {"type": euid["type"]}


def _check_request(stem: str,
                   index: int,
                   request_model: dict,
                   policies: cedarpy.PolicySet,
                   entities: cedarpy.Entities,
                   schema: cedarpy.Schema,
                   policies_validate: bool,
                   known_entity_uids: set[tuple[str, str]],
                   policy_entity_uids: set[tuple[str, str]],
                   report: Callable[[str, str, str], None]) -> None:
    """Check every variant of one corpus request and report each mismatch.

    ``report(category, variant, message)`` records a finding."""
    expected = Decision(request_model["decision"].capitalize())
    expected_reasons = set(request_model["reason"])
    expected_error_count = len(request_model["errors"])
    context = request_model.get("context", {})
    concrete_request = {
        "principal": request_model["principal"],
        "action": request_model["action"],
        "resource": request_model["resource"],
        "context": context,
    }
    where = f"{stem}#{index}"
    named = policy_entity_uids | {
        (request_model[k]["type"], request_model[k]["id"]) for k in ("principal", "resource")
    }
    names_a_missing_entity = any(
        uid[0] != "Action" and uid not in known_entity_uids for uid in named
    )

    for v in VARIANTS:
        principal = _type_only(request_model["principal"]) if v.unknown_principal else request_model["principal"]
        resource = _type_only(request_model["resource"]) if v.unknown_resource else request_model["resource"]
        try:
            result = cedarpy.tpe_authorize(
                principal, request_model["action"], resource,
                policies, entities, schema,
                context=None if v.unknown_context else context,
            )
        except ValueError as e:
            if not policies_validate and "policy failed to validate against the schema" in str(e):
                return  # Every variant raises the same way; see the module docstring.
            report("tpe_raised", v.name, f"{where}: {e}")
            continue

        if v.name == "concrete" and result.decision != expected and not (
                result.decision == Decision.NoDecision and names_a_missing_entity):
            report("concrete_wrong_decision", v.name,
                   f"{where}: expected {expected.value}, tpe gave {result.decision.value}")
        elif result.decision not in (Decision.NoDecision, expected):
            report("partial_unsound_decision", v.name,
                   f"{where}: expected {expected.value}, tpe decided {result.decision.value}")

        try:
            reauthorized = result.reauthorize(concrete_request)
        except ValueError as e:
            report("reauthorize_raised", v.name, f"{where}: {e}")
            continue

        if reauthorized.decision != expected:
            report("reauthorize_wrong_decision", v.name,
                   f"{where}: expected {expected.value}, reauthorize gave {reauthorized.decision.value}")
            continue
        if set(reauthorized.diagnostics.reasons) != expected_reasons:
            report("reauthorize_wrong_reasons", v.name,
                   f"{where}: expected {sorted(expected_reasons)}, got {sorted(reauthorized.diagnostics.reasons)}")
        if len(reauthorized.diagnostics.errors) != expected_error_count:
            report("reauthorize_wrong_error_count", v.name,
                   f"{where}: expected {expected_error_count} errors, got "
                   f"{len(reauthorized.diagnostics.errors)}: {reauthorized.diagnostics.errors}")


@dataclass(frozen=True)
class _LoadedTest:
    policies: cedarpy.PolicySet
    entities: cedarpy.Entities
    schema: cedarpy.Schema
    requests: list
    policies_validate: bool
    known_entity_uids: set[tuple[str, str]]
    policy_entity_uids: set[tuple[str, str]]


def load_handles(corpus_dir: Path, stem: str) -> Optional[_LoadedTest]:
    """Parse one corpus test into handles, or ``None`` if any part fails to parse."""
    test = _load_test(corpus_dir, stem)
    try:
        schema = cedarpy.Schema.from_str(test["schema"])
        policies = cedarpy.PolicySet.from_str(test["policies"])
        entities = cedarpy.Entities.from_json_str(json.dumps(test["entities"]), schema=schema)
    except ValueError:
        return None
    try:
        policy_entity_uids = {(str(u.type), u.id) for u in pst.entity_uids(policies.to_pst())}
    except ValueError:
        # Cedar rejects some fuzzer policies at PST construction (see
        # test_corpus_policies_convert_to_pst). TPE still runs on them; only
        # the missing-entity allowance loses its policy literals.
        policy_entity_uids = set()
    return _LoadedTest(
        policies=policies, entities=entities, schema=schema, requests=test["requests"],
        policies_validate=cedarpy.validate_policies(test["policies"], schema).validation_passed,
        known_entity_uids={(e["uid"]["type"], e["uid"]["id"]) for e in test["entities"]},
        policy_entity_uids=policy_entity_uids,
    )


def check_corpus_test(corpus_dir: Path, stem: str, report: Callable[[str, str, str], None]) -> int:
    """Check every schema-validated request of one corpus test.

    Returns the number of requests checked."""
    t = load_handles(corpus_dir, stem)
    if t is None:
        return 0
    checked = 0
    for index, request_model in enumerate(t.requests):
        if not request_model.get("validateRequest", True):
            continue
        _check_request(stem, index, request_model, t.policies, t.entities, t.schema,
                       t.policies_validate, t.known_entity_uids, t.policy_entity_uids, report)
        checked += 1
    return checked


def _corpus_stems() -> list[str]:
    if CORPUS_DIR is None:
        return []
    return sorted(
        p.stem for p in CORPUS_DIR.glob("*.json") if not p.name.endswith(".entities.json")
    )


CORPUS_STEMS = _corpus_stems()


@pytest.mark.parametrize("stem", CORPUS_STEMS)
def test_corpus_tpe_soundness(corpus_dir: Path, stem: str) -> None:  # noqa: F811
    findings: list[str] = []
    check_corpus_test(corpus_dir, stem, lambda cat, variant, msg: findings.append(f"[{cat}/{variant}] {msg}"))
    assert not findings, "\n".join(findings[:20])
