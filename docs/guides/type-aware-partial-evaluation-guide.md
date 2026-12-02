# Type-Aware Partial Evaluation Guide

`is_authorized_tpe(request, policies, entities, schema, verbose=False)` evaluates policies when the principal or resource id, the context, or some entity data is unknown. Unlike `is_authorized_partial`, it requires a schema and a concrete action. It returns undecided policies as typed `cedarpy.pst.Template` nodes rather than JSON. Cedar's `tpe` feature is [experimental](https://github.com/cedar-policy/rfcs/blob/main/README.md#experimental-features) and may change in any release.

## Authorize a document once its id is known

```python
from cedarpy import Decision, is_authorized_tpe, pst

schema = """
    entity User;
    entity Doc = { status: String };
    action "view" appliesTo { principal: [User], resource: [Doc] };
"""
policies = """
    permit(principal, action == Action::"view", resource)
    when { resource.status == "active" };
"""

request = {"principal": 'User::"alice"', "action": 'Action::"view"', "resource": {"type": "Doc"}}
result = is_authorized_tpe(request, policies, [], schema)
assert result.decision == Decision.NoDecision
assert result.permits.residual_ids == ("policy0",)

concrete = {**request, "resource": pst.EntityUid(pst.EntityType("Doc"), "d1")}
docs = [{"uid": {"type": "Doc", "id": "d1"}, "attrs": {"status": "active"}, "parents": []}]
assert result.reauthorize(concrete, entities=docs).decision == Decision.Allow
```

## Known and unknown inputs

- `request` requires `principal`, `action`, and `resource`. A missing or `None` value raises `ValueError`.
- Pass a concrete UID as a `pst.EntityUid`, a Cedar string, or a dict such as `{"type": "Doc", "id": "d1"}`. Use the same forms for `result.reauthorize`.
- For a `principal` or `resource` with an unknown id, pass `"Doc"`, `pst.EntityType("Doc")`, or `{"type": "Doc"}`. The `action` must be concrete.
- Omitting `context` from `request`, or setting it to `None`, leaves the context unknown. `{}` means a known empty context and must satisfy the action's schema.
- `policies`, `entities`, and `schema` accept the usual text or pre-parsed handles. To supply partial entity data, pass a `PartialEntities.from_json(...)` document instead of a concrete entity set. Within an entity, omitting `attrs`, `parents`, or `tags` leaves that whole field unknown. A listed parent cannot itself have unknown parents.

TPE requires every policy to validate against the schema. If any one policy fails, the whole call raises `ValueError` ("policy failed to validate against the schema"). `validate_policies` reports which policy failed. `is_authorized` can still evaluate the same policies.

## Read the result

`decision` is `Decision.Allow` or `Decision.Deny` if Cedar can decide for all consistent completions of the request and entities. `Decision.NoDecision` means Cedar could not decide, as with `is_authorized_partial`. `permits` and `forbids` each group policy ids into `true_ids`, `false_ids`, `error_ids`, and `residual_ids`, sorted by policy id. An undecided forbid can still override a satisfied permit.

TPE treats a missing entity as unknown, even when the request names a concrete uid. For example, if the document is missing, reading `resource.status` can leave the permit undecided (`Decision.NoDecision`). Full authorization with the same data returns `Decision.Deny` because the permit did not succeed.

`residual_policies` maps only undecided policy ids to `pst.Template` nodes. `pst.entity_uids(result.residual_policies)` finds literal entity references in those nodes, not every entity you may need to load. A `pst.ResidualError` represents a subexpression that will error if evaluated. `PolicySet.from_pst` raises `TypeError` for a tree containing this node.

`residual_policy_set` is a `PolicySet` handle for **all reduced policies**, including true, false, and error results. Their scopes are unconstrained; any remaining checks are in the conditions.

### Residuals that are certain to error

TPE can find a subexpression that is certain to error while the rest of the condition is still undecided, for example `principal == User::"alice" && resource.n + 9223372036854775807 > 0` with `resource.n` known to be 1. The policy stays in `residual_ids`, and its residual holds a `pst.ResidualError` where the error was. If the error decides the whole condition, as when it is the left operand of `&&`, the policy is in `error_ids` instead and has no residual.

Re-evaluation still reaches the right decision, but two things differ from a full `is_authorized` call. Both come from how Cedar stores the known error, as a call to an `error` function that does not exist ([cedar#2605](https://github.com/cedar-policy/cedar/issues/2605)):

- `str(result.residual_policy_set)` renders the error as `error()`, and `PolicySet.from_str` raises `ValueError` on that text. Keep the `PolicySet` handle rather than its text.
- `result.reauthorize(...)` and `is_authorized` with `residual_policy_set` report the policy's error as "extension function `error` does not exist" rather than the original cause, such as an integer overflow. To see the cause, evaluate the original policies with `is_authorized`.

## Reauthorize with concrete data

`result.reauthorize(request, entities=...)` returns an `AuthzResult`. It re-runs TPE on the inputs the original call parsed, so nothing is parsed again, but each call pays for a TPE run. If the original entities were concrete, you can reuse them by omitting `entities`. If you supplied `PartialEntities`, pass concrete entities.

If the original context was known, omit `context` from the concrete request to reuse it. An explicit `context`, including `{}`, must then equal the known one. If the original context was unknown, pass any context the schema accepts; omitting it means `{}`. Cedar checks the concrete inputs against the schema and the original partial inputs before evaluating the reduced policies. A contradiction, such as changing a known context to a different value, raises `ValueError`.

Calling `is_authorized` directly with `result.residual_policy_set` skips these consistency checks. Use that path only if you enforce the original constraints yourself.
