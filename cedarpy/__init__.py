import json
from copy import copy
from dataclasses import dataclass, field
from enum import Enum
from typing import Union, List, Optional, Any, Mapping

from cedarpy import _internal
from cedarpy import pst

# Re-export the Rust-implemented PolicySet and Schema handles.
PolicySet = _internal.PolicySet
Schema = _internal.Schema


class Entities:
    """An opaque, reusable handle wrapping a parsed Cedar entity set.

    Parse a stable entity graph once with ``Entities.from_json_str(...)`` and
    pass the handle anywhere an entities string/list is accepted
    (``is_authorized``, ``is_authorized_batch``, ``is_authorized_partial``),
    reusing it across calls to avoid re-parsing (JSON deserialization plus
    transitive-closure computation). For the "stable base plus a per-request
    delta" pattern, ``with_added_json_str(delta)`` parses only the delta and
    returns a NEW handle — the base is immutable and reused.

    The optional ``schema`` (a Cedar schema as a JSON/Cedar string, or a dict)
    validates the entities at construction; it is not re-applied when the handle
    is later reused in an ``is_authorized(..., schema=...)`` call (same
    pre-parsed-handle contract as ``PolicySet``).

    This thin wrapper normalizes a dict ``schema`` to JSON (matching the rest of
    the package) and delegates to the Rust-backed handle; ``len()`` is the entity
    count and ``str()`` renders the entities back to Cedar JSON.
    """

    def __init__(self, _inner: "_internal.Entities") -> None:
        # Handles are created via from_json_str / with_added_json_str, never
        # constructed directly; mirror the Rust handle's no-bare-constructor rule.
        if not isinstance(_inner, _internal.Entities):
            raise TypeError(
                "Entities cannot be constructed directly; use Entities.from_json_str(...)")
        self._inner = _inner

    @staticmethod
    def from_json_str(s: str,
                      schema: Union[str, dict, Schema, None] = None,
                      *,
                      release_gil: bool = False) -> "Entities":
        """Parse an ``Entities`` handle from a Cedar JSON entities document.

        :param schema: (optional) a Cedar schema as a JSON/Cedar string, a
            dict, or a pre-parsed ``Schema`` handle; when supplied, the entities
            are validated against it.
        :param release_gil: (keyword-only, default ``False``) when ``True``,
            the GIL is released while Cedar parses the entities (and a
            ``schema`` given as text), so other Python threads run during the
            call. If another thread is busy, the call typically waits about
            ``sys.getswitchinterval()`` (5 ms by default), sometimes longer, to
            resume. Reading the arguments and building the result still hold
            the GIL. On free-threaded builds the call detaches from the
            interpreter, so garbage collection and other stop-the-world events
            do not wait on it. See ``docs/guides/threads-and-asyncio-guide.md``.
        :raises ValueError: if the entities (or schema) cannot be parsed, or the
            entities do not conform to ``schema``.
        """
        if isinstance(schema, dict):
            schema = json.dumps(schema)
        return Entities(_internal.Entities.from_json_str(s, schema, release_gil=release_gil))

    def with_added_json_str(self, delta: str, schema: Union[str, dict, Schema, None] = None) -> "Entities":
        """Return a NEW ``Entities`` handle: this base plus the entities parsed
        from ``delta``. The base is cloned, not re-parsed — only ``delta`` is
        parsed. The merge is a disjoint union: a ``delta`` entity whose uid
        duplicates a non-identical base uid raises ``ValueError``.

        :param schema: (optional) a Cedar schema as a JSON/Cedar string, a
            dict, or a pre-parsed ``Schema`` handle; when supplied, validates
            the combined set.
        :raises ValueError: if ``delta`` (or ``schema``) cannot be parsed, a
            ``delta`` uid duplicates a non-identical base uid, or the result
            violates ``schema``.
        """
        if isinstance(schema, dict):
            schema = json.dumps(schema)
        return Entities(self._inner.with_added_json_str(delta, schema))

    def __len__(self) -> int:
        return len(self._inner)

    def __str__(self) -> str:
        return str(self._inner)

    def __repr__(self) -> str:
        return repr(self._inner)


def echo(s: str) -> str:
    return _internal.echo(s)


class Decision(Enum):
    Allow = 'Allow'
    Deny = 'Deny'
    NoDecision = 'NoDecision'


@dataclass(frozen=True)
class PartialEntities:
    """An entity document in which some entity data is unknown.

    A concrete entity set says every entity's attributes, parents, and tags are
    known. TPE also accepts a document where an entity exists but one of those
    is absent, meaning unknown, so policies reading it stay residual. Each of
    ``attrs``, ``parents``, and ``tags`` must be wholly present or wholly
    absent per entity, and a parent entity cannot itself have unknown parents.

    Pass the result as ``is_authorized_tpe(..., entities=PartialEntities.from_json(...))``.
    """
    _partial_entities_json: str

    @staticmethod
    def from_json(entities: str | list[dict]) -> "PartialEntities":
        """Build from a partial entity document: JSON text, or a list of entity dicts.

        The JSON text is parsed later, when ``is_authorized_tpe`` runs, so
        malformed text raises ``ValueError`` there.

        :raises TypeError: if ``entities`` is neither ``str`` nor ``list``. A
            partial entity document is a list, so a single entity dict or
            any other mapping is rejected here rather than inside
            ``is_authorized_tpe``, where Cedar would reject it with a JSON error.
        """
        if isinstance(entities, str):
            return PartialEntities(entities)
        if isinstance(entities, list):
            return PartialEntities(json.dumps(entities))
        raise TypeError(
            "a partial entity document is JSON text or a list of entity dicts, "
            f"not {type(entities).__name__}; wrap a single entity in a list"
        )


@dataclass(frozen=True)
class TpeClassification:
    """The policy ids of one effect, grouped by what TPE resolved them to."""
    residual_ids: tuple[str, ...]
    true_ids: tuple[str, ...]
    false_ids: tuple[str, ...]
    error_ids: tuple[str, ...]


@dataclass(frozen=True)
class TpeAuthzResult:
    """The outcome of one ``is_authorized_tpe`` call.

    ``decision`` is ``Decision.Allow`` or ``Decision.Deny`` when the unknowns
    cannot change the outcome, and ``Decision.NoDecision`` when they can, as
    with ``is_authorized_partial``. ``permits`` and ``forbids`` classify the
    policy ids of each effect separately. Every id tuple, ``reason``, and the
    keys of ``residual_policies`` are sorted by policy id.
    """
    decision: Decision
    reason: tuple[str, ...]
    permits: TpeClassification
    forbids: TpeClassification
    residual_policies: Mapping[str, pst.Template]
    """The undecided policies, as typed ``cedarpy.pst`` nodes.

    ``pst.entity_uids`` finds literal entity references in these policies.
    It does not report all entity data a concrete request may need."""
    residual_policy_set: PolicySet
    """Every residual as a reusable ``PolicySet`` handle.

    Includes policies that evaluated to true, false, or an error. All policies
    are reduced and have unconstrained scopes. Passing this handle directly to
    ``is_authorized`` skips the consistency checks that ``reauthorize`` performs."""
    metrics: Mapping[str, int]
    _state: "_internal._TpeState" = field(repr=False, compare=False)

    def reauthorize(self,
                    request: dict,
                    entities: str | list[dict] | Entities | None = None,
                    verbose: bool = False) -> "AuthzResult":
        """Re-run TPE on the inputs the original call parsed, then authorize a concrete request.

        :param request: A concrete request in the form ``is_authorized`` accepts.
            If the original context was known, omit ``context`` to reuse it. An
            explicit ``context``, including ``{}``, must then equal the known
            one. If the original context was unknown, any context the schema
            accepts is allowed, and omitting it means ``{}``.
        :param entities: Concrete entities. Defaults to the original entities
            unless they were ``PartialEntities``, in which case this is required.
        :raises TypeError: if ``entities`` is a ``PartialEntities`` document.
        :raises ValueError: if the concrete inputs contradict the partial ones,
            or ``entities`` is omitted after a call with ``PartialEntities``.
        :returns: An ``AuthzResult``.
        """
        if isinstance(entities, PartialEntities):
            raise TypeError(
                "reauthorize needs concrete entities, not PartialEntities; pass "
                "JSON text, a list of entity dicts, or an Entities handle"
            )
        concrete = request.copy()
        context = concrete.get("context")
        if isinstance(context, dict):
            concrete["context"] = json.dumps(context)
        elif context is None:
            concrete.pop("context", None)
        response = self._state.reauthorize(
            concrete, None if entities is None else _internal_entities(entities), verbose
        )
        return AuthzResult(json.loads(response))


class _DiagnosticsBase:
    """Shared backing for the public diagnostics types. Not part of the
    public API — type-annotate against ``Diagnostics`` or
    ``PartialDiagnostics`` directly. Exists to share dict-accessor
    implementation without committing the two public types to a
    subclass relationship.
    """

    def __init__(self, diagnostics: dict) -> None:
        super().__init__()
        self._diagnostics: dict = diagnostics

    @property
    def errors(self) -> List[str]:
        return self._diagnostics.get('errors', list())

    @property
    def reasons(self) -> List[str]:
        # (intentionally) map 'reason' key in diagnostics dict to 'reasons' property (plural)
        return self._diagnostics.get('reason', list())

    @property
    def id_annotations_by_reason(self) -> dict:
        """Map from each parser-generated policy id in ``reasons`` to the
        literal value of its ``@id`` annotation, when the matched policy
        declares one. ``@id("foo")`` contributes ``"foo"``; ``@id("")`` /
        bare ``@id`` (which the Cedar docs define as equivalent to
        ``@id("")``) contributes ``""``. Policies with no ``@id`` annotation
        are omitted from the map.
        """
        return self._diagnostics.get('id_annotations_by_reason', dict())


class Diagnostics(_DiagnosticsBase):
    """Diagnostics for a fully-evaluated authorization decision."""
    pass


class AuthzResult:
    def __init__(self, authz_resp: dict) -> None:
        super().__init__()
        self._authz_resp = authz_resp
        self._diagnostics = Diagnostics(self._authz_resp.get('diagnostics', {}))

    @property
    def decision(self) -> Decision:
        return Decision[self._authz_resp['decision']]

    @property
    def allowed(self) -> bool:
        """``True`` only when ``decision`` is ``Allow``. ``False`` for ``Deny`` and ``NoDecision``.

        Use this property to decide whether to let a request proceed. Do not test for
        ``Decision.Deny``: a result with ``NoDecision`` is not a ``Deny``.

        ``allowed`` preserves Cedar's skip-on-error behavior. Cedar skips a policy that errors
        during evaluation and decides with the other policies. A skipped ``forbid`` denies
        nothing, so ``allowed`` can be ``True`` while ``diagnostics.errors`` is not empty.
        Use ``allowed_without_errors`` to deny in that case. Learn more about Cedar's
        skip-on-error behavior and its consequences for application design at:
        https://docs.cedarpolicy.com/auth/authorization.html#request-authorization-discussion
        """
        return Decision.Allow == self.decision

    @property
    def allowed_without_errors(self) -> bool:
        """``True`` only when ``decision`` is ``Allow`` and ``diagnostics.errors`` is empty.

        Use this property in place of ``allowed`` to deny a request when any policy errored
        during evaluation.

        Cedar skips a policy that errors and decides with the other policies. A skipped
        ``forbid`` denies nothing, so ``allowed`` can be ``True`` for a request that the
        ``forbid`` was written to deny. This property is ``False`` for that request.

        This property denies more requests than ``allowed`` does. When a policy errors for a
        request, this property is ``False`` for that request, whatever the other policies
        decide. The policy can be a ``permit``: skipping a ``permit`` never grants access, but
        its error still makes this property ``False``.

        A policy that passes ``validate_policies`` cannot raise most evaluation errors, if the
        request and entities conform to the schema. Integer overflow and an entity that is
        missing from ``entities`` can still raise one.

        Cedar documents both behaviors and how they impact application design:
        https://docs.cedarpolicy.com/auth/authorization.html#request-authorization-discussion
        https://docs.cedarpolicy.com/policies/validation.html#validation-benefits-of-schema
        """
        return self.allowed and not self.diagnostics.errors

    @property
    def correlation_id(self) -> Optional[str]:
        return self._authz_resp.get('correlation_id', None)

    @property
    def diagnostics(self) -> Diagnostics:
        return self._diagnostics

    @property
    def metrics(self) -> dict:
        return self._authz_resp.get('metrics', {})

    def __getitem__(self, __name: str) -> Any:
        return getattr(self, __name)


class ValidationError:
    """Represents a single validation error found when validating policies against a schema."""

    def __init__(self, error_dict: dict) -> None:
        self._error = error_dict

    @property
    def policy_id(self) -> str:
        """The policy ID where the error occurred (may be empty for parse errors)."""
        return self._error.get('policy_id', '')

    @property
    def error(self) -> str:
        """Human-readable error message."""
        return self._error.get('error', '')

    def __str__(self) -> str:
        if self.policy_id:
            return f"[{self.policy_id}] {self.error}"
        return self.error

    def __repr__(self) -> str:
        return f"ValidationError(policy_id={self.policy_id!r}, error={self.error!r})"


class ValidationResult:
    """Result of validating Cedar policies against a schema."""

    def __init__(self, result_dict: dict) -> None:
        self._result = result_dict
        self._errors = [ValidationError(e) for e in result_dict.get('errors', [])]

    @property
    def validation_passed(self) -> bool:
        """True if all policies passed validation."""
        return self._result.get('validation_passed', False)

    @property
    def errors(self) -> List['ValidationError']:
        """List of validation errors (empty if validation passed)."""
        return self._errors

    @property
    def id_annotations_by_policy_id(self) -> dict:
        """Map from each parser-generated policy id appearing in ``errors``
        to the literal value of its ``@id`` annotation, when the source
        policy declares one. ``@id("foo")`` contributes ``"foo"``;
        ``@id("")`` / bare ``@id`` (which the Cedar docs define as equivalent
        to ``@id("")``) contributes ``""``. Policies with no ``@id``
        annotation are omitted from the map.
        """
        return self._result.get('id_annotations_by_policy_id', dict())

    def __bool__(self) -> bool:
        """Allows `if validation_result:` syntax."""
        return self.validation_passed

    def __repr__(self) -> str:
        return f"ValidationResult(validation_passed={self.validation_passed}, num_errors={len(self._errors)})"


def is_authorized(request: dict,
                  policies: Union[str, PolicySet],
                  entities: Union[str, List[dict], Entities],
                  schema: Union[str, dict, Schema, None] = None,
                  verbose: bool = False) -> AuthzResult:
    """Evaluate whether the request is authorized given the parameters.

    :param request is a Cedar-style request object containing a principal, action, resource, and (optional) context.
    Each of ``principal``, ``action``, ``resource`` may be either a Cedar surface-syntax string
    (e.g. ``'User::"alice"'``) or a structured dict with ``type`` and ``id`` keys
    (e.g. ``{"type": "User", "id": "alice"}``). The dict form sidesteps Cedar's surface-syntax
    constraints and is required for entity ids containing characters Cedar's parser rejects as
    "needs to be normalized" (e.g. embedded newlines). It mirrors cedar-java's ``JsonEUID`` form.
    ``context`` may be a dict (preferred) or a string.
    :param policies the Cedar policies, as either a str containing all the policies in the PolicySet
    or a pre-parsed ``PolicySet`` handle (``PolicySet.from_str(...)``). Reusing a handle across calls
    avoids re-parsing the policies on every call; see the ``PolicySet`` class for details.
    Policy text that cannot be parsed, including a policy whose expression depth exceeds 128, yields
    ``NoDecision`` with the parse error in ``diagnostics.errors``
    (see ``docs/guides/input-limits-guide.md``).
    :param entities a list of entities, a json-formatted string containing the list of entities, or a
    pre-parsed ``Entities`` handle (``Entities.from_json_str(...)``). Reusing a handle across calls
    avoids re-parsing the entity graph on every call; see the ``Entities`` class for details.
    :param schema (optional) a Cedar schema as a JSON dict, JSON string, Cedar schema string, or a
    pre-parsed ``Schema`` handle (``Schema.from_str(...)``). Reusing a handle across calls avoids
    re-parsing the schema on every call; see the ``Schema`` class for details.
    :param verbose (optional) boolean determining whether to enable verbose logging output within the library

    :returns an ``AuthzResult``. Check ``allowed``: it is ``True`` only when ``decision`` is ``Allow``.

    ``decision`` is ``NoDecision``, and ``allowed`` is ``False``, when there is no decision:

    - the policies, request, entities or schema cannot be parsed; or
    - a schema is given and the request or entities do not conform to it; or
    - Cedar ran out of stack while it evaluated a policy (``recursion limit reached``).

    ``diagnostics.errors`` gives the reason.

    ``is_authorized`` does not validate the policies against the schema. Use ``validate_policies``
    for that.

    Any other error while Cedar evaluates a policy does not stop the decision. Cedar skips that
    policy, decides with the others, and lists the error in ``diagnostics.errors``. An example is
    a policy that reads a missing attribute. A skipped ``forbid`` denies nothing, so ``allowed``
    can be ``True`` while ``diagnostics.errors`` is not empty. To deny in that case, also require
    ``diagnostics.errors`` to be empty.

    """
    return is_authorized_batch(requests=[request],
                               policies=policies,
                               entities=entities,
                               schema=schema,
                               verbose=verbose)[0]


def is_authorized_batch(requests: List[dict],
                        policies: Union[str, PolicySet],
                        entities: Union[str, List[dict], Entities],
                        schema: Union[str, dict, Schema, None] = None,
                        verbose: bool = False) -> List[AuthzResult]:
    """Evaluate whether a batch of requests are authorized given the other parameters.  Each request is evaluated
    independently and results in an AuthzResult per request.

    :param requests is list of Cedar-style request objects containing a principal, action, resource, and (optional) context.
    Each of ``principal``, ``action``, ``resource`` may be either a Cedar surface-syntax string
    (e.g. ``'User::"alice"'``) or a structured dict with ``type`` and ``id`` keys
    (e.g. ``{"type": "User", "id": "alice"}``). See ``is_authorized`` for details. ``context`` may
    be a dict (preferred) or a string.
    :param policies the Cedar policies, as either a str containing all the policies in the PolicySet
    or a pre-parsed ``PolicySet`` handle (``PolicySet.from_str(...)``). Reusing a handle across calls
    avoids re-parsing the policies on every call; see the ``PolicySet`` class for details.
    :param entities a list of entities, a json-formatted string containing the list of entities, or a
    pre-parsed ``Entities`` handle (``Entities.from_json_str(...)``). Reusing a handle across calls
    avoids re-parsing the entity graph on every call; see the ``Entities`` class for details.
    :param schema (optional) a Cedar schema as a JSON dict, JSON string, Cedar schema string, or a
    pre-parsed ``Schema`` handle (``Schema.from_str(...)``). Reusing a handle across calls avoids
    re-parsing the schema on every call; see the ``Schema`` class for details.
    :param verbose (optional) boolean determining whether to enable verbose logging output within the library

    :returns a list of ``AuthzResult``, one per request and in the same order. See ``is_authorized``
    for when a result has ``NoDecision`` and how Cedar handles a policy that errors.

    """
    requests_local = []
    for request in requests:
        if "context" in request:
            context = request["context"]
            if isinstance(context, dict):
                # ok user provided context as a dictionary, lets flatten it for them
                context_json_str = json.dumps(context)
                request = copy(request)
                request["context"] = context_json_str
            elif context is None:
                request = copy(request)
                del request["context"]

        requests_local.append(request)

    # Normalize entities to what the extension accepts: a JSON string, or the
    # Rust-backed _internal.Entities unwrapped from the public handle.
    internal_entities = entities
    if isinstance(internal_entities, list):
        internal_entities = json.dumps(internal_entities)
    elif isinstance(internal_entities, Entities):
        internal_entities = internal_entities._inner

    if isinstance(schema, dict):
        schema = json.dumps(schema)
    # str, Schema handles, and None pass through directly to Rust's SchemaArg

    authz_result_strs: List[str] = _internal.is_authorized_batch(requests_local, policies, internal_entities, schema, verbose)
    authz_result_objs: List[dict] = []

    for authz_result_str in authz_result_strs:
        authz_result_objs.append(json.loads(authz_result_str))
        
    authz_results: List[AuthzResult] = []
    for response_obj in authz_result_objs:
        authz_results.append(AuthzResult(response_obj))

    return authz_results


def format_policies(policies: str,
                    line_width: int = 80,
                    indent_width: int = 2) -> str:
    """Format the provided policies according to the Cedar conventions.

    :param policies is a str containing the policies to be formatted
    :param line_width (optional) is the desired maximum line length
    :param indent_width (optional) is the desired indentation width

    :returns the formatted policy
    :raises ValueError: if the input policies cannot be parsed, or a policy's expression depth exceeds 128 (see ``docs/guides/input-limits-guide.md``)
    """
    return _internal.format_policies(policies, line_width, indent_width)


def policies_to_json_str(policies: str) -> str:
    """Convert a cedar policy file to a json cedar policy file.

    :param policies is a str containing the policies to be converted

    :returns the json formatted policy
    :raises ValueError: if the input policies cannot be parsed, or a policy's expression depth exceeds 128 (see ``docs/guides/input-limits-guide.md``)
    """
    return _internal.policies_to_json_str(policies)


def policies_from_json_str(policies: str) -> str:
    """Convert a json cedar policy file to a cedar policy file.

    :param policies is a str containing the policies to be converted

    :returns the cedar formatted policy
    :raises ValueError: if the input policies cannot be parsed, or a policy's expression depth exceeds 128 (see ``docs/guides/input-limits-guide.md``)
    """
    return _internal.policies_from_json_str(policies)


def policies_to_pst(policies: str) -> "pst.PolicySet":
    """Parse Cedar policy text into typed PST nodes from cedarpy.pst.

    The node set tracks the Cedar engine (see the ``cedarpy.pst`` module
    docs): syntax newer than the modelled node types raises ``ValueError``
    until a cedarpy release models it.

    :raises ValueError: if the policies cannot be parsed, a policy's
        expression depth exceeds 128, or an expression nests deeper than the
        100 levels PST conversion supports. The two limits are counted
        differently; see ``docs/guides/input-limits-guide.md``.
    """
    return _internal.policies_to_pst(policies)


class PartialDiagnostics(_DiagnosticsBase):
    """Diagnostics for a partial-evaluation authorization decision.

    Carries the same ``errors`` / ``reasons`` / ``id_annotations_by_reason``
    surface as ``Diagnostics``, plus partial-eval-specific fields. Note that
    semantics differ slightly: in partial eval, ``reasons`` lists the
    definitely-satisfied policies, and ``id_annotations_by_reason`` covers
    annotations for definitely-satisfied, all-residual, and
    definitely-errored policies.
    """

    @property
    def may_be_determining(self) -> List[str]:
        return self._diagnostics.get('may_be_determining', [])

    @property
    def must_be_determining(self) -> List[str]:
        return self._diagnostics.get('must_be_determining', [])

    @property
    def nontrivial_residuals(self) -> List[str]:
        return self._diagnostics.get('nontrivial_residuals', [])

    @property
    def unknown_entities(self) -> List[str]:
        return self._diagnostics.get('unknown_entities', [])


class PartialAuthzResult:
    """Result of a partial authorization evaluation.

    ``decision`` is ``Allow`` or ``Deny`` when the authorizer can decide
    despite the unknowns.

    ``decision`` is ``NoDecision`` in three cases:

    - Unknowns prevent a decision. ``residuals`` contains simplified policy
      ASTs awaiting further evaluation.
    - The policies, request, entities or schema cannot be parsed, or a schema
      is given and the request or entities do not conform to it. ``residuals``
      is empty.
    - Cedar ran out of stack while it evaluated a policy
      (``recursion limit reached``). ``residuals`` is empty.

    In the last two cases ``diagnostics.errors`` gives the reason.
    """

    def __init__(self, authz_resp: dict) -> None:
        self._authz_resp = authz_resp
        self._diagnostics = PartialDiagnostics(authz_resp.get('diagnostics', {}))

    @property
    def decision(self) -> Decision:
        d = self._authz_resp.get('decision')
        if d is None or d == 'NoDecision':
            return Decision.NoDecision
        return Decision[d]

    @property
    def allowed(self) -> bool:
        """``True`` only when ``decision`` is ``Allow``. ``False`` for ``Deny`` and ``NoDecision``.

        Check ``decision`` to tell a ``Deny`` from a ``NoDecision``. See the class docstring
        for the cases that give ``NoDecision``.
        """
        return Decision.Allow == self.decision

    @property
    def allowed_without_errors(self) -> bool:
        """``True`` only when ``decision`` is ``Allow`` and ``diagnostics.errors`` is empty.

        Use this property in place of ``allowed`` when a request must not proceed if any
        policy errored during evaluation. See ``AuthzResult.allowed_without_errors`` for the
        reasons and the cost.

        A ``NoDecision`` result can also have errors, and they appear only in this result.
        In ``residuals``, Cedar replaces each policy that errored with a policy whose
        condition is ``false``. Evaluating the residuals later reports no error for that
        policy. Check this result's ``diagnostics.errors`` before you rely on that later
        evaluation.
        """
        return self.allowed and not self.diagnostics.errors

    @property
    def correlation_id(self) -> Optional[str]:
        return self._authz_resp.get('correlation_id')

    @property
    def diagnostics(self) -> PartialDiagnostics:
        return self._diagnostics

    @property
    def residuals(self) -> dict:
        return self._authz_resp.get('residuals', {})

    @property
    def metrics(self) -> dict:
        return self._authz_resp.get('metrics', {})

    def __getitem__(self, __name: str) -> Any:
        return getattr(self, __name)


def is_authorized_partial(request: dict,
                          policies: Union[str, PolicySet],
                          entities: Union[str, List[dict], Entities],
                          schema: Union[str, dict, Schema, None] = None,
                          verbose: bool = False) -> PartialAuthzResult:
    """Partially evaluate an authorization request with unknowns.

    Fields in the request dict that are None or absent are treated as
    unknown. The evaluator simplifies policies as far as possible and
    returns residual expressions for policies that cannot be fully resolved.

    .. warning::

        **Experimental upstream feature.** This function is built on the
        ``cedar-policy`` crate's ``partial-eval`` feature, which Cedar ships
        outside its semver guarantee (see Cedar's experimental-features
        policy). Cedar may change or break it in any release, so a cedarpy
        minor release may carry breaking changes to this API; the CHANGELOG
        calls them out when they happen.

    .. warning::

        **Partial-eval results MUST NOT be used as a final authorization
        decision.** Treat ``decision == Decision.Allow`` from
        ``is_authorized_partial`` as a *preview* that holds only for the
        unknowns supplied. Once all unknowns are bound, re-run
        ``is_authorized`` with the complete request; that call performs
        full schema validation (including action-typed context shapes)
        which partial evaluation deliberately skips for fields that are
        still unknown.

        In particular, when a schema is provided but ``action`` is
        unknown, request-context type-checking against the schema's
        action-specific context shape is silently skipped — there is no
        bound action to look up. A residual that depends on context
        values is not a guarantee that those values are well-typed.

    :param request is a Cedar-style request object containing a principal, action, resource, and (optional) context;
    context may be a dict (preferred) or a string.
    Unlike is_authorized (which defaults an absent context to empty),
    an absent or None context here is treated as unknown and will residualize;
    pass context={} for an explicitly empty context.
    :param policies the Cedar policies, as either a str containing all the policies in the PolicySet
    or a pre-parsed ``PolicySet`` handle (``PolicySet.from_str(...)``). Reusing a handle across calls
    avoids re-parsing the policies on every call; see the ``PolicySet`` class for details.
    :param entities a list of entities, a json-formatted string containing the list of entities, or a
    pre-parsed ``Entities`` handle (``Entities.from_json_str(...)``). Reusing a handle across calls
    avoids re-parsing the entity graph on every call; see the ``Entities`` class for details.
    :param schema (optional) a Cedar schema as a JSON dict, JSON string, Cedar schema string, or a
    pre-parsed ``Schema`` handle (``Schema.from_str(...)``). Reusing a handle across calls avoids
    re-parsing the schema on every call; see the ``Schema`` class for details.
    :param verbose (optional) boolean determining whether to enable verbose logging output within the library

    :returns a PartialAuthzResult
    """
    request_local: dict = {}
    for key in ('principal', 'action', 'resource', 'correlation_id'):
        if key in request:
            request_local[key] = request[key]

    if 'context' in request:
        context = request['context']
        if isinstance(context, dict):
            request_local['context'] = json.dumps(context)
        elif context is None:
            request_local['context'] = None
        else:
            request_local['context'] = context

    internal_entities = entities
    if isinstance(internal_entities, list):
        internal_entities = json.dumps(internal_entities)
    elif isinstance(internal_entities, Entities):
        internal_entities = internal_entities._inner

    if isinstance(schema, dict):
        schema = json.dumps(schema)
    # str, Schema handles, and None pass through directly to Rust's SchemaArg

    result_str = _internal.is_authorized_partial(
        request_local, policies, internal_entities, schema, verbose)
    result_dict = json.loads(result_str)
    return PartialAuthzResult(result_dict)


_TpeEntities = str | list[dict] | Entities | PartialEntities


def _normalize_tpe_euid(value: str | dict | pst.EntityType) -> str | dict:
    """A `pst.EntityType` names a type whose id is unknown. Pass it on in the
    dict form Rust reads, which carries `type` and an optional `id`."""
    if isinstance(value, pst.EntityType):
        return {"type": str(value)}
    return value


def _internal_entities(entities: str | list[dict] | Entities) -> str | _internal.Entities:
    """Narrow the public entities forms to what the extension accepts.

    That is either JSON text, or the Rust-backed handle unwrapped from the
    public one."""
    if isinstance(entities, list):
        return json.dumps(entities)
    if isinstance(entities, Entities):
        return entities._inner
    return entities


def _internal_schema_required(schema: str | dict | Schema) -> str | Schema:
    """The TPE path requires a schema, so its narrowing cannot yield None."""
    if isinstance(schema, dict):
        return json.dumps(schema)
    return schema


def _normalize_tpe_entities(entities: _TpeEntities) -> str | _internal.Entities | _internal.PartialEntities:
    if isinstance(entities, PartialEntities):
        return _internal.PartialEntities(entities._partial_entities_json)
    return _internal_entities(entities)


def is_authorized_tpe(request: dict,
                      policies: str | PolicySet,
                      entities: _TpeEntities,
                      schema: str | dict | Schema,
                      verbose: bool = False) -> TpeAuthzResult:
    """Evaluate a request whose principal or resource is known only by type.

    Experimental: Cedar's ``tpe`` feature is outside its semver guarantee and
    may change in any release, including minor releases.

    TPE treats an entity missing from ``entities`` as unknown, while
    ``is_authorized`` treats it as an entity with no attributes or parents.
    So a request with concrete ids can still return ``Decision.NoDecision``.

    :param request: Requires ``principal``, ``action`` and ``resource``. The
        action must be a concrete uid. Principal and resource can each be a
        concrete uid or just a type (bare name, ``pst.EntityType``, or a dict
        containing only ``type``). Omit ``context`` if it is unknown. Pass
        ``{}`` if it is known and empty.
    :param policies: Policy text or a ``PolicySet`` handle.
    :param entities: Concrete entities as JSON text, a list, or an ``Entities``
        handle. Use ``PartialEntities`` for unknown attributes, parents, or tags.
    :param schema: Required schema as text, JSON dict, or a ``Schema`` handle.
    :param verbose: Enable verbose logging.
    :raises ValueError: if ``principal``, ``action`` or ``resource`` is
        missing or ``None``, if any one policy fails schema validation (use
        ``validate_policies`` to find it), or if Cedar cannot resolve the inputs.
    :returns: A ``TpeAuthzResult`` with typed residuals for undecided policies.
    """
    # Build a new dict so the caller's request is never modified. The extension
    # raises ValueError for a missing or None principal, action, or resource.
    request_local = {
        key: _normalize_tpe_euid(request[key])
        for key in ("principal", "action", "resource")
        if request.get(key) is not None
    }
    context = request.get("context")
    if context is not None:
        request_local["context"] = json.dumps(context) if isinstance(context, dict) else context
    return _internal.is_authorized_tpe(
        request_local,
        policies,
        _normalize_tpe_entities(entities),
        _internal_schema_required(schema),
        verbose,
    )


def validate_policies(policies: str,
                      schema: Union[str, dict, Schema],
                      *,
                      release_gil: bool = False) -> ValidationResult:
    """Validate Cedar policies against a schema.

    This function checks that policies are valid according to the provided schema,
    including entity type checking, action validation, and type checking of
    expressions in policy conditions.

    :param policies: Cedar policies as a string. Policies that cannot be
        parsed, including a policy whose expression depth exceeds 128, fail
        validation with a ``Policy parse error`` (see
        ``docs/guides/input-limits-guide.md``).
    :param schema: Cedar schema (JSON dict, JSON string, Cedar schema string,
        or a pre-parsed ``Schema`` handle)
    :param release_gil: (keyword-only, default ``False``) when ``True``, the
        GIL is released while Cedar validates, so other Python threads run
        during the call. If another thread is busy, the call typically waits
        about ``sys.getswitchinterval()`` (5 ms by default), sometimes longer,
        to resume. Reading the arguments and building the result still hold
        the GIL. On free-threaded builds the call detaches from the
        interpreter, so garbage collection and other stop-the-world events do
        not wait on it. See ``docs/guides/threads-and-asyncio-guide.md``.

    :returns: ValidationResult with validation_passed boolean and list of errors

    Example:
        >>> result = validate_policies(policies, schema)
        >>> if result.validation_passed:
        ...     print("Policies are valid!")
        ... else:
        ...     for error in result.errors:
        ...         print(f"Error: {error}")
    """
    if isinstance(schema, dict):
        schema = json.dumps(schema)
    # str and Schema handles pass through directly to Rust's SchemaArg

    result_str = _internal.validate_policies(policies, schema, release_gil=release_gil)
    result_dict = json.loads(result_str)
    return ValidationResult(result_dict)
