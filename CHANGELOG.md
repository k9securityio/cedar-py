# Changelog

All notable changes to `cedarpy` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

`cedarpy`'s version number tracks the upstream Cedar Policy engine major and minor version, with cedarpy-specific patch numbers. See the README for the Cedar engine ↔ `cedarpy` release mapping.

## [Unreleased]

### Security

- This release includes the fix for [GHSA-rjvf-pcc6-8wmr](https://github.com/k9securityio/cedar-py/security/advisories/GHSA-rjvf-pcc6-8wmr): cedarpy can return `Allow` when a `forbid` policy applies, if the Cedar engine runs low on stack. The fix was first released in 4.12.3. The entries under Fixed about the calling thread's stack and `NoDecision` describe the change. Read the advisory for who is affected and for workarounds.

### Added

- `AuthzResult.allowed_without_errors` and `PartialAuthzResult.allowed_without_errors` are `True` only when `decision` is `Allow` and `diagnostics.errors` is empty. Use it in place of `allowed` when a request must not proceed if any policy errored during evaluation. Cedar skips a policy that errors and decides with the other policies, so `allowed` can be `True` when a `forbid` was skipped. `allowed` is unchanged. One policy that errors makes the new property `False` for every request on which it errors.

- `is_authorized_tpe(request, policies, entities, schema, verbose=False)` evaluates policies with a principal or resource known only by type. Use `PartialEntities` for partially known entity data and `result.reauthorize(...)` to check a concrete request. Cedar's `tpe` feature is experimental and may change in any release. See the [Type-Aware Partial Evaluation Guide](docs/guides/type-aware-partial-evaluation-guide.md) ([#109](https://github.com/k9securityio/cedar-py/pull/109)). Thanks [@h0rv](https://github.com/h0rv)!

- `cedarpy.pst.VariadicOp` represents an `isInRange` call with two or more ranges, such as `context.ip.isInRange(ip("10.0.0.0/8"), ip("192.168.0.0/16"))`. Its `rights` field holds the ranges and must not be empty. The engine stabilized this form in 4.15. Before this release `policies_to_pst` raised `ValueError` for it. A call with a single range is still a `BinaryOp` with `op="is_in_range"` ([#128](https://github.com/k9securityio/cedar-py/issues/128)).

- cedarpy parses, loads, evaluates and renders Cedar input with at least 4 MiB of stack, whatever stack the calling thread has. A thread with less runs the work on a temporary 8 MiB stack and releases it when the call returns; a thread with enough pays one comparison. This covers policy parsing and formatting, schema parsing, entity and context loading, authorization, partial evaluation, validation, the engine's side of PST conversion and rendering to Cedar text or JSON, so a policy within the depth limit parses on a thread created with a small `threading.stack_size()`. See the [Input Limits Guide](docs/guides/input-limits-guide.md). ([#135](https://github.com/k9securityio/cedar-py/pull/135))

- Wheels for more Pythons: 3.15 and free-threaded 3.14t and 3.15t on Windows x86_64, and 3.10, 3.15, 3.14t and 3.15t on macOS. pip previously compiled cedarpy from source on these, which needs Rust. Importing cedarpy on a free-threaded Python leaves the GIL disabled ([#110](https://github.com/k9securityio/cedar-py/issues/110), [#130](https://github.com/k9securityio/cedar-py/pull/130)). Thanks [@patrickballard](https://github.com/patrickballard) for the suggestion and research!

### Changed

- (Potentially breaking) Policies are limited to an expression depth of 128. A deeper policy is reported as a parse error where it previously parsed, or overflowed the stack and ended the process. `PolicySet.from_str`, `PolicySet.from_json_str`, `PolicySet.with_added_str`, `policies_to_json_str`, `policies_from_json_str`, `policies_to_pst`, `format_policies` and `is_authorized_tpe` raise `ValueError`; `is_authorized`, `is_authorized_batch` and `is_authorized_partial` return `NoDecision` with the error in `diagnostics.errors`; `validate_policies` fails with a `Policy parse error`. The Cedar engine counts the whole policy: about 3 levels for the scope, one per level of nesting, one per operand of a flat chain such as `a && b && c`, and one per `when` or `unless` clause. The longest `&&` chain a policy can hold is 126 operands. Raising this limit later is backwards compatible; lowering it would be breaking. The PST conversion limit of 100 levels is unchanged, and an expression within it still parses. A policy with more than 126 `when` clauses no longer parses, whatever the depth of each clause. Schemas in Cedar syntax and entity parent chains have no depth limit in Cedar and stay unbounded. See the [Input Limits Guide](docs/guides/input-limits-guide.md). ([#135](https://github.com/k9securityio/cedar-py/pull/135)) Thanks [@SDL-HQ](https://github.com/SDL-HQ) for the report!

- (Potentially breaking) `PolicySet.from_pst` limits a policy or template to 126 `when` and `unless` clauses and raises `ValueError` beyond that. It previously accepted any number, and releasing a policy with tens of thousands of clauses overflowed the stack and ended the process. 126 is the number of `when` clauses policy text may hold under the depth limit, so every policy that parses still converts. ([#135](https://github.com/k9securityio/cedar-py/pull/135))

- `PolicySet.from_json_str` and `policies_from_json_str` include the cause in their error message. `error serializing/deserializing policy set to/from JSON` is now followed by the reason, such as the JSON syntax error and its position. ([#135](https://github.com/k9securityio/cedar-py/pull/135))

- The embedded Cedar engine is now [cedar-policy 4.15.0](https://github.com/cedar-policy/cedar/releases/tag/v4.15.0) (was 4.12.0; Cedar language 4.5 → 4.7). No existing cedarpy signature changes. Verified against the upstream v4.15.0 integration corpus (43,881 cases, including 48 policies that use multi-range `isInRange`). These engine changes are visible through cedarpy; those marked (Potentially breaking) can change results that callers depend on ([#128](https://github.com/k9securityio/cedar-py/issues/128)):
  - (Potentially breaking) `validate_policies` now passes a policy whose action does not apply to its principal or resource types. Cedar reports this as a warning since 4.13 (it was an error), and cedarpy reports only errors. A validation gate no longer rejects these policies.
  - (Potentially breaking) A chained `has` (`principal has a.b.c`) is now one node in both representations. `policies_to_json_str` emits a single `has` whose `attr` is an array, and `policies_to_pst` returns one `HasAttr` whose `attrs` holds the whole path. Both previously lowered it to a conjunction of single-attribute checks. Code that reads either structure must handle the new shape. Evaluation is unchanged.
  - Schemas accept the `external` keyword for an entity type or action declared elsewhere. `Schema.from_str` builds such a partial schema. `validate_policies` reports an error against one, naming the undefined declaration.
  - (Potentially breaking) `format_policies` writes an attribute that is a valid identifier without quotes: `principal["name"]` becomes `principal.name`. `policies_from_json_str` no longer wraps attribute accesses and operands in redundant parentheses. The policies are equivalent, but exact-text comparisons against earlier output fail.
  - `is_authorized` is faster: upstream measures ~1.8× on its benchmark and ~3× on a 1,000-policy set. Schema parsing is ~2–6× faster.
- Linux wheels are built for an explicit interpreter list: CPython 3.10 to 3.15, free-threaded 3.14t and 3.15t, and PyPy 3.11. The build previously used every interpreter in the manylinux image, which broke when the aarch64 image added PyPy 3.12. PyPy 3.12 wheels are not built because pyo3 0.29.2 does not compile for it.
- The embedded `serde_json` is 1.0.157 (was 1.0.151), which fixes [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649), [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650) and [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659). Earlier cedarpy wheels don't appear to be affected: the first two need `serde_json`'s `raw_value` feature, which cedarpy does not enable, and neither cedarpy nor Cedar parses a JSON map with boolean keys. `serde` is 1.0.230 (was 1.0.229, which its author yanked).

### Fixed

- The size of the calling thread's stack no longer changes an authorization decision or a validation result. `is_authorized`, `is_authorized_batch`, `is_authorized_partial`, `is_authorized_tpe`, `TpeAuthzResult.reauthorize` and `validate_policies` now run with the guaranteed stack described under Added.

  Before this release, the decision could be wrong on a thread with little stack. In Cedar, evaluating a policy results in a `recursion limit reached` error when the engine measures less than 100 KiB of free stack. Cedar skips a policy that errors and decides with the other policies. This affected threads created with a small `threading.stack_size()`, and the main thread on Linux with musl libc, such as Alpine ([cedar-policy/cedar#1814](https://github.com/cedar-policy/cedar/issues/1814)).
- (Potentially breaking) `is_authorized`, `is_authorized_batch`, `is_authorized_partial` and `TpeAuthzResult.reauthorize` return `NoDecision` when Cedar runs out of stack while it evaluates a policy. `diagnostics.errors` contains `recursion limit reached`, and `diagnostics.reasons` is empty. These functions previously skipped that policy and returned the decision of the other policies, which could be `Allow` when the skipped policy was a `forbid`.

  cedarpy's tests have not found an input that still produces this error. The depth limit bounds how far evaluation of a policy recurses, and the guaranteed stack gives it at least 4 MiB. Every other evaluation error, such as a missing attribute, is handled as before.

## [4.12.3] - 2026-12-21

### Security

- This release fixes [GHSA-rjvf-pcc6-8wmr](https://github.com/k9securityio/cedar-py/security/advisories/GHSA-rjvf-pcc6-8wmr): cedarpy can return `Allow` when a `forbid` policy applies, if the Cedar engine runs low on stack. The two entries under Fixed describe the change. Releases 4.12.2 and earlier are affected. Read the advisory for who is affected and for workarounds.

### Added

- `AuthzResult.allowed_without_errors` and `PartialAuthzResult.allowed_without_errors` are `True` only when `decision` is `Allow` and `diagnostics.errors` is empty. Use it in place of `allowed` when a request must not proceed if any policy errored during evaluation. Cedar skips a policy that errors and decides with the other policies, so `allowed` can be `True` when a `forbid` was skipped. `allowed` is unchanged. One policy that errors makes the new property `False` for every request on which it errors.

### Fixed

- The size of the calling thread's stack no longer changes an authorization decision or a validation result. cedarpy now runs Cedar's parsing, loading, evaluation and rendering with at least 4 MiB of stack. A thread with less runs that work on a temporary 8 MiB stack, which is released when the call returns.

  Before this release, the decision could be wrong on a thread with little stack. In Cedar, evaluating a policy results in a `recursion limit reached` error when the engine measures less than 100 KiB of free stack. Cedar skips a policy that errors and decides with the other policies. This affected threads created with a small `threading.stack_size()`, and the main thread on Linux with musl libc, such as Alpine ([cedar-policy/cedar#1814](https://github.com/cedar-policy/cedar/issues/1814)).
- (Potentially breaking) `is_authorized`, `is_authorized_batch` and `is_authorized_partial` return `NoDecision` when Cedar runs out of stack while it evaluates a policy. `diagnostics.errors` contains `recursion limit reached`, and `diagnostics.reasons` is empty. These functions previously skipped that policy and returned the decision of the other policies, which could be `Allow` when the skipped policy was a `forbid`.

  Cedar can still run out of stack on a very large condition, even on a thread with a large stack. On Linux with an 8 MiB stack, that took more than about 1,500 operands in a chain such as `a && b && c`, or more than about 1,500 nested `if` expressions. Every other evaluation error, such as a missing attribute, is handled as before.

### Known issues

- This release does not limit how deeply a policy may be nested. A policy nested many hundreds of levels deep can still overflow the stack and end the process.

### Changed

- Wheels are built for a fixed list of Pythons: CPython 3.10 to 3.15 and free-threaded 3.14t and 3.15t on Linux, macOS and Windows, and PyPy 3.11 on Linux.
- The README lists the Linux packages as glibc only. There are no musl wheels.
- The embedded `serde_json` is 1.0.157 (was 1.0.151) and `serde` is 1.0.230 (was 1.0.229, which its author yanked).

## [4.12.2] - 2026-10-14

### Added

- With the new keyword-only `release_gil=True`, other Python threads run while Cedar validates policies or builds a handle, so `asyncio.to_thread` keeps an event loop responsive during those calls ([#120](https://github.com/k9securityio/cedar-py/issues/120)). The default, `False`, holds the GIL for the whole call, as before. These entry points take it:

  - `validate_policies`
  - `PolicySet.from_str`, `PolicySet.from_json_str` and `PolicySet.from_pst`
  - `Schema.from_str` and `Schema.from_json_str`
  - `Entities.from_json_str`

  When another thread is busy, a released call typically waits about `sys.getswitchinterval()` (5 ms by default) to resume, so releasing pays off for calls that take milliseconds or more. Reading the arguments and building the result still hold the GIL. See the [Threads and asyncio Guide](docs/guides/threads-and-asyncio-guide.md) ([#121](https://github.com/k9securityio/cedar-py/pull/121)). Thanks [@kousun12](https://github.com/kousun12)!

## [4.12.1] - 2026-09-23

### Fixed

- `is_authorized` and `is_authorized_batch` now say why a request could not be built. A `context` that Cedar rejects (a JSON `null`, a float, a record that does not match the action's schema) produced the single diagnostic `failed to parse schema from request`, which hid the cause and named a schema even when none was passed. The diagnostic is now `failed to build request: <cause>`, for example ``failed to build request: while parsing context, found a `null`; JSON `null`s are not allowed in Cedar``. Diagnostics for a principal, action, or resource that fails to parse, and for entities that fail to parse, carry their cause the same way ([#118](https://github.com/k9securityio/cedar-py/pull/118)). Thanks [@david-long1](https://github.com/david-long1)!

## [4.12.0] - 2026-09-12

### Added

- `policies_to_pst(policies)` parses Cedar policy text into typed `cedarpy.pst` nodes, one frozen dataclass per `cedar_policy::pst` node kind, so a consumer can pattern-match on real types instead of an untyped tree keyed by string operators ([#107](https://github.com/k9securityio/cedar-py/issues/107)). Each closed set Cedar defines is closed in the Python type, so a `match` over one can be checked for exhaustiveness. Nodes are frozen, slotted, hashable values, and their mapping fields reject mutation. Static policies and unlinked templates only: a residual from `is_authorized_partial` cannot be represented this way, because PST validates each clause as it is built and rejects any containing an unresolved `unknown(...)` node. The node set tracks the engine: syntax not yet modelled by `cedarpy.pst` raises `ValueError` rather than building an incomplete tree. See the [Policy Syntax Tree Guide](docs/guides/policy-syntax-tree-guide.md) for the node types and the guarantees. ([#108](https://github.com/k9securityio/cedar-py/pull/108)). Thanks [@h0rv](https://github.com/h0rv)!

- `PolicySet.from_pst(nodes)` and `PolicySet.to_pst()` are the round trip, so a policy set can be read as nodes, rewritten, and turned back into a handle the engine authorizes against. `policies_to_pst(text)` is now `PolicySet.from_str(text).to_pst()`. `from_pst` raises `TypeError` for anything that is not a `cedarpy.pst` node, and `ValueError` for nodes that do not form a valid set. Expression nesting is limited to 100 levels in both conversion directions; deeper input raises `ValueError`. Raising this limit later is backwards compatible; lowering it would be breaking.

- `pst.entity_uids(node)` collects every entity uid named anywhere under a node, for deciding what to load before evaluating. It takes a node, or a mapping or tuple of nodes such as a `PolicySet`'s `templates`. Anything it cannot walk raises `TypeError` rather than returning an empty result, so passing a `PolicySet` handle by mistake cannot look like "this policy names no entities".

### Changed

- Documented that `is_authorized_partial` exposes an experimental upstream feature: it is built on the `cedar-policy` crate's `partial-eval` feature, which Cedar ships outside its semver guarantee and may change or break in any release. The partial authorization guide, README section, docstring, and Rust binding now all carry the marker. No behavior change.

- Updated the remaining declared Rust dependencies to their latest patch releases: `pyo3` 0.27.1 → 0.27.2 (crash fix for Rust 1.92+ builds with debug assertions; no API changes), `serde` 1.0.228 → 1.0.229, and `serde_json` 1.0.145 → 1.0.151 (float formatting switched from Ryū to Żmij upstream — output can differ textually while remaining valid; the 60,800-case Cedar corpus passes unchanged). No behavior changes observed across unit, integration, corpus, or benchmark suites.

- Removed the unused `cedar-policy-cli` crate dependency, present since the project's initial scaffold but never referenced from code. Drops 34 transitive crates (`clap`, `miette`'s terminal-support stack, `rustix`, …) from `Cargo.lock`, shrinking build time, audit surface, and the version-resolution coupling its exact `=X.Y.Z` pin on `cedar-policy` imposed. No functional change — `cedar-policy-formatter` (which backs `format_policies`) remains.
- **Cedar Policy engine upgraded from v4.8.2 to [v4.12.0](https://github.com/cedar-policy/cedar/releases/tag/v4.12.0)** (Cedar language version 4.4 → 4.5, adding the extended `has` operator in JSON policies). No `cedarpy` API changes: the engine's breaking changes between 4.9 and 4.12 are confined to experimental features `cedarpy` does not enable (`tpe`, `protobuf`, `tolerant-ast`) and to the then-unused `pst` module; the `partial-eval` surface is unchanged. Verified against the upstream v4.12.0 integration corpus (60,800 request cases), including the new JSON-policy-format and JSON-schema-format suites ([#106](https://github.com/k9securityio/cedar-py/pull/106)). Thanks [@h0rv](https://github.com/h0rv)!

### Removed

- **Dropped support for Python 3.9**, which reached end-of-life on 2025-10-31 and no longer receives security fixes. `requires-python` is now `>=3.10`, so cp39 wheels are no longer built and pip will not install new cedarpy releases on 3.9; existing releases remain available. Python 3.10 (security-supported until October 2026) through 3.14 remain supported.

### Security

- Updated `pyo3` 0.27.2 → 0.29.2, fixing [GHSA-36hh-v3qg-5jq4](https://github.com/advisories/GHSA-36hh-v3qg-5jq4) (out-of-bounds read in `nth`/`nth_back` on `PyList`/`PyTuple` iterators) and [GHSA-chgr-c6px-7xpp](https://github.com/advisories/GHSA-chgr-c6px-7xpp) (missing `Sync` bound on `PyCFunction::new_closure` closures). Neither vulnerable path is reachable from `cedarpy`'s API — both alerts had been triaged and dismissed as unreachable — so this is defense-in-depth. No source changes were required; unit, integration, 60,800-case corpus, and benchmark suites pass unchanged ([#115](https://github.com/k9securityio/cedar-py/pull/115)). Thanks [@swenger](https://github.com/swenger)!
- Updated `anyhow` 1.0.95 → 1.0.104, clearing the [RUSTSEC-2026-0190](https://rustsec.org/advisories/RUSTSEC-2026-0190) unsoundness warning in `Error::downcast_mut` (fixed upstream in 1.0.103).

## [4.8.7] - 2026-07-10

### Added

- A reusable, pre-parsed `Schema` handle, completing the handle trio alongside `PolicySet` and `Entities`. Parse a schema once with `Schema.from_str(cedar_text)` or `Schema.from_json_str(json_text)` and pass the handle to `is_authorized`, `is_authorized_batch`, `is_authorized_partial`, or `validate_policies` anywhere a schema string is accepted — skipping the per-call parse. The `schema` parameter widens from `str | dict | None` to `str | dict | Schema | None`; existing string/dict callers are unchanged, so this is a pure, opt-in addition. The handle is immutable, releases its memory when the last Python reference is dropped, supports `str()` (the schema rendered to Cedar schema syntax, whichever format it was constructed from), and raises `ValueError` at construction on unparseable schemas. On a successful evaluation the result `metrics` gain a `schema_pre_parsed` flag (`1` for the handle path, `0` otherwise). Mirrors the `PolicySet` / `Entities` handle APIs ([#103](https://github.com/k9securityio/cedar-py/pull/103)). Thanks [@swenger](https://github.com/swenger)!

## [4.8.6] - 2026-06-27

### Added

- Cedar **policy template** linking on the `PolicySet` handle. `PolicySet.from_str` already parses templates (policies with `?principal` / `?resource` slots); they authorize nothing until linked. `policy_set.with_linked_batch(links)` links one or more templates and returns a **new** `PolicySet` handle (the base is cloned once and left unchanged, mirroring `with_added_str`), so a batch of links pays a single clone rather than one per link; it is all-or-nothing (any failure raises and no handle is returned). `with_linked(template_id, new_id, values)` is the single-link convenience over it. Each slot value is a Cedar string (`'User::"jane"'`) or a `{"type": ..., "id": ...}` dict — the two forms a request principal/resource already accept. A `template_id` resolves to a template's literal Cedar id first, then to the value of its `@id` annotation — but prefer the `@id`, since it is the stable key: the positional id (`policy0`, …) is reassigned per parse and renumbered by `with_added_str`, while the `@id` is invariant (the `@id` match must be unambiguous; `@id` is otherwise inert and is not the template's id — matching the Cedar CLI's linking convention). A linked `PolicySet` is still just a `PolicySet`, evaluating through `is_authorized`, `is_authorized_batch`, and `is_authorized_partial`; existing callers are untouched, so this is a pure, opt-in addition. The lifecycle is rounded out by `templates()` (a list of dicts, one per template, with its `id`, `id_annotation`, `slots`, and the `links` derived from it — each link's `id` and the `values` its slots were bound to) and `without_linked(link_id)` (a new handle with one linked policy removed). Regular template linking works on the pinned engine — no new Cargo feature ([#29](https://github.com/k9securityio/cedar-py/issues/29)). Thanks [@Iamrodos](https://github.com/Iamrodos)!
- A reusable, pre-parsed `Entities` handle, mirroring the `PolicySet` handle. Parse a stable entity graph once with `Entities.from_json_str(entities_json, schema=None)` and pass the handle to `is_authorized`, `is_authorized_batch`, or `is_authorized_partial` anywhere an entities string/list is accepted — skipping the per-call JSON deserialization and transitive-closure computation. For the common "stable base plus a small per-request delta" pattern, `entities.with_added_json_str(delta_json, schema=None)` clones the base and parses only the delta, returning a **new** handle (the base is immutable and reused). The merge is a disjoint union: a delta uid that duplicates a non-identical base uid raises `ValueError`, as does malformed JSON or a schema violation. The `entities` parameter widens from `str | list` to `str | list | Entities`; existing string/list callers are unchanged, so this is a pure, opt-in addition. The handle supports `len()` (entity count) and `str()` (rendered entities JSON), and on a successful evaluation the result `metrics` gain an `entities_pre_parsed` flag (`1` for the handle path, `0` otherwise). Mirrors the cedar-java / cedar-policy-rb handle APIs ([#83](https://github.com/k9securityio/cedar-py/issues/83)). Thanks [@Iamrodos](https://github.com/Iamrodos)!
- `PolicySet.with_added_str(fragment)` returns a **new** `PolicySet` handle: the compiled base plus the policies parsed from `fragment`. The base is cloned, not re-parsed — only the (typically small) fragment is parsed — so a caller with a static base and small dynamic per-request fragments avoids re-parsing the base each call. The result is equivalent to authorizing against the concatenated base-plus-fragment text: because Cedar derives a positional `PolicyId` (`policy0`, `policy1`, …) per parse, the fragment's colliding ids are renumbered to follow the base (as concatenation would), and `@id` annotations are preserved. Raises `ValueError` on an unparseable fragment ([#83](https://github.com/k9securityio/cedar-py/issues/83)).

### Security

- **CI/release supply-chain hardening.** Every GitHub Action in the build and release workflow is now pinned to a full commit SHA (with the human-readable version tag in a trailing comment), and `actions/checkout` runs with `persist-credentials: false`. A `zizmor` workflow-lint job and a repository action-allowlist that requires SHA-pinned actions enforce this on every change. Build provenance now produces a **single combined attestation** referencing all wheels (`actions/attest-build-provenance@v4`) instead of one attestation per wheel — relevant to anyone verifying SLSA provenance on the distributions. No change to the published package's code or behavior ([#62](https://github.com/k9securityio/cedar-py/issues/62)).

## [4.8.5] - 2026-06-21

### Added

- `is_authorized` / `is_authorized_batch` now accept a structured `{"type": ..., "id": ...}` dict for `principal`, `action`, and `resource`, in addition to the existing Cedar surface-syntax string (`'User::"alice"'`). The dict form routes through `EntityUid::from_json` (mirroring cedar-java's `JsonEUID`) and accepts entity ids containing characters the surface parser rejects as "needs to be normalized" (e.g. embedded newlines). Pure addition — string-form callers are unchanged. Also adds a `make corpus-tests` target that runs the upstream fuzzer-generated corpus (7,462 files / 59,696 request cases); kept separate from `make integration-tests` because it takes several minutes ([#87](https://github.com/k9securityio/cedar-py/pull/87). Thanks [@geekphilosophy](https://github.com/geekphilosophy))!
- A reusable, pre-parsed `PolicySet` handle. Parse policies once with `PolicySet.from_str(...)` (or `PolicySet.from_json_str(...)` for the Cedar JSON/EST format) and pass the handle to `is_authorized`, `is_authorized_batch`, or `is_authorized_partial` anywhere a policies string is accepted — skipping the re-parse on every call, which is the dominant per-call cost for static policy sets. The `policies` parameter widens from `str` to `str | PolicySet`; passing policies as a string is unchanged, so this is a pure, opt-in addition. The handle is immutable, releases its memory when the last Python reference is dropped, supports `len()` (policy count) and `str()` (rendered Cedar text), and raises `ValueError` at construction on unparseable policies. On a successful evaluation the result `metrics` gain a `policies_pre_parsed` flag (`1` for the handle path, `0` for the string path). Mirrors the cedar-java / cedar-policy-rb handle APIs. Scoped to policies; reusable `Entities` / `Schema` handles are a possible follow-up ([#83](https://github.com/k9securityio/cedar-py/issues/83)). Thanks [@Iamrodos](https://github.com/Iamrodos)!

### Changed

- **Behavior change.** `is_authorized` / `is_authorized_batch` now raise a `KeyError` when a request is missing `principal`, `action`, or `resource`, instead of triggering a Rust panic. The missing field name is named in the exception ([#87](https://github.com/k9securityio/cedar-py/pull/87))
- **Behavior change.** Diagnostic errors during `is_authorized` / `is_authorized_batch` (policy-parse, per-request, and result-serialization errors) are no longer written to stdout unless `verbose=True`, matching the rest of the authorization path. The errors are still returned in the result's `diagnostics` ([#83](https://github.com/k9securityio/cedar-py/issues/83))

## [4.8.4] - 2026-05-29

### Added

- Adds `is_authorized_partial(request, policies, entities, schema=None)` for Cedar's partial-evaluation authorizer. Request fields that are `None` or absent are treated as unknowns. The authorizer returns `Decision.Allow` or `Decision.Deny` when the unknowns can't change the outcome, and `Decision.NoDecision` plus residual policies (as Cedar JSON) otherwise; callers re-evaluate the residuals once the unknowns are bound. `PartialAuthzResult` uses the same `decision` / `correlation_id` / `diagnostics` / `metrics` structure as `AuthzResult`, with `may_be_determining`, `must_be_determining`, `nontrivial_residuals`, and `unknown_entities` added to diagnostics. Unlike `is_authorized`, an absent or `None` `context` is treated as unknown rather than empty. Pass `context={}` for an explicitly empty context. **Note: A partial-eval result is not a final authorization decision.** Re-run `is_authorized` once unknowns are bound; schema type-checking (including action-typed context shapes) is skipped while fields remain unknown. Enables the `partial-eval` Cargo feature on `cedar-policy` ([#28](https://github.com/k9securityio/cedar-py/issues/28)) — Thanks [@swenger](https://github.com/swenger)!

### Changed

- `make benchmark-compare` now runs N=5 release-mode benchmarks at HEAD and gates on median Δ vs `tests/benchmark/results/baseline.json`, replacing the prior single pytest-benchmark run with `--benchmark-compare-fail=median:5%,mean:15%`. The `mean` threshold has been dropped — a single tail outlier could trip a passing run, and the N=5 median is the stable signal. Per-run JSONs land in `tests/benchmark/results/current/` (gitignored). Override the run count via `BENCHMARK_RUNS=N` ([#69](https://github.com/k9securityio/cedar-py/issues/69))

## [4.8.3] - 2026-05-13

### Changed

- **Behavior change (partial revert of 4.8.2).** `AuthzResult.diagnostics.reasons` and `ValidationError.policy_id` once again surface the parser-generated `PolicyId` (e.g., `policy0`), restoring the 4.8.1 contract that was relied on for multi-tenant disambiguation. The `@id("...")` annotation value is now exposed in a parallel map keyed by the parser id: `Diagnostics.id_annotations_by_reason` and `ValidationResult.id_annotations_by_policy_id`. Entries are present whenever the policy declares an `@id` annotation, with the literal annotation value as the map value — so `@id("foo")` contributes `"foo"`, and `@id("")` / bare `@id` (which the Cedar docs define as equivalent to `@id("")`) contributes `""`. Policies with no `@id` annotation are omitted from the map. This keeps the 4.8.2 ergonomics gain (recover the `@id` label without rebuilding the policy set) while preventing identity collapse when two policies share the same `@id` ([#77](https://github.com/k9securityio/cedar-py/issues/77))

## [4.8.2] - 2026-05-12

### Added

- **Behavior change.** `@id("...")` annotations on a policy now surface as the human-readable id in `AuthzResult.diagnostics.reasons` and `ValidationError.policy_id`, instead of the auto-generated `policy0`/`policy1`/... id. Annotations are inert in Cedar evaluation per the [Cedar docs](https://docs.cedarpolicy.com/policies/syntax-policy.html#term-parc-annotations); this is a labeling step on the response surface, not a rename of the underlying `PolicyId`. An `@id` with an empty value — either `@id("")` or value-less `@id` (which per the Cedar docs is equivalent to `@id("")`) — falls back to the parser-generated id, since an empty display id is unhelpful for logs and lookups ([#29](https://github.com/k9securityio/cedar-py/issues/29), [#74](https://github.com/k9securityio/cedar-py/issues/74), [#75](https://github.com/k9securityio/cedar-py/pull/75))

### Changed

- **Behavior change.** `is_authorized` / `is_authorized_batch` now return `Decision.NoDecision` with a diagnostic when given an invalid schema, instead of silently discarding the schema and returning a real `Allow` / `Deny`. The same path applies in `validate_policies` ([#65](https://github.com/k9securityio/cedar-py/pull/65))

### Fixed

- `make release` now builds and tests a release-mode wheel. The target previously ran `maturin build` (which defaults to the dev/debug profile) and then ran pytest against whatever cedarpy was currently installed in the venv — neither half tested the wheel that would ship. PyPI artifacts were unaffected (CI already passed `--release`); this fixes locally-built wheels.

## [4.8.1] - 2026-04-22

Dependency update release. No functional or API changes — Cedar Policy engine version is unchanged (still v4.8.2).

### Security

- Bump `pytest` 7.4.0 → 9.0.3 — [CVE-2025-71176](https://nvd.nist.gov/vuln/detail/CVE-2025-71176) ([#41](https://github.com/k9securityio/cedar-py/pull/41))
- Bump `wheel` 0.40.0 → 0.47.0 — [CVE-2026-24049](https://nvd.nist.gov/vuln/detail/CVE-2026-24049) ([#41](https://github.com/k9securityio/cedar-py/pull/41))
- Bump `time` 0.3.37 → 0.3.47 — [CVE-2026-25727](https://nvd.nist.gov/vuln/detail/CVE-2026-25727) ([#42](https://github.com/k9securityio/cedar-py/pull/42))
- Bump `keccak` 0.1.5 → 0.1.6 — [GHSA-3288-p39f-rqpv](https://github.com/advisories/GHSA-3288-p39f-rqpv) ([#42](https://github.com/k9securityio/cedar-py/pull/42))

### Changed

- Removed the stale `rustix = "~0.37.25"` pin; `rustix` is now governed by the transitive dep graph ([#43](https://github.com/k9securityio/cedar-py/pull/43))

### Build & supply chain

- Switched PyPI publishing from a long-lived API token to **PyPI Trusted Publishing** (OIDC), with a protected `pypi-release` deployment environment requiring maintainer approval. All wheels and the sdist for this release ship with SLSA build-provenance attestations ([#59](https://github.com/k9securityio/cedar-py/pull/59))
- Added a Dependabot cooldown policy (7 days for minor/patch bumps, 14 for majors) to reduce exposure to newly-published compromised releases ([#44](https://github.com/k9securityio/cedar-py/pull/44), [#45](https://github.com/k9securityio/cedar-py/pull/45))
- Disabled Dependabot version-update PRs; security-update PRs remain active ([#60](https://github.com/k9securityio/cedar-py/pull/60))

## [4.8.0] - 2025-12-17

### Changed

- **Potentially breaking.** Updated the Cedar Policy engine to v4.8.2. `format_policies()` output has changed: the Cedar 4.8 formatter emits dot notation instead of bracket notation ([#38](https://github.com/k9securityio/cedar-py/pull/38) — thanks [@Iamrodos](https://github.com/Iamrodos))

### Added

- Performance regression test suite built on `pytest-benchmark` ([#39](https://github.com/k9securityio/cedar-py/pull/39))

[Unreleased]: https://github.com/k9securityio/cedar-py/compare/v4.12.2...HEAD
[4.12.2]: https://github.com/k9securityio/cedar-py/compare/v4.12.1...v4.12.2
[4.12.1]: https://github.com/k9securityio/cedar-py/compare/v4.12.0...v4.12.1
[4.12.0]: https://github.com/k9securityio/cedar-py/compare/v4.8.7...v4.12.0
[4.8.7]: https://github.com/k9securityio/cedar-py/compare/v4.8.6...v4.8.7
[4.8.6]: https://github.com/k9securityio/cedar-py/compare/v4.8.5...v4.8.6
[4.8.5]: https://github.com/k9securityio/cedar-py/compare/v4.8.4...v4.8.5
[4.8.4]: https://github.com/k9securityio/cedar-py/compare/v4.8.3...v4.8.4
[4.8.3]: https://github.com/k9securityio/cedar-py/compare/v4.8.2...v4.8.3
[4.8.2]: https://github.com/k9securityio/cedar-py/compare/v4.8.1...v4.8.2
[4.8.1]: https://github.com/k9securityio/cedar-py/compare/v4.8.0...v4.8.1
[4.8.0]: https://github.com/k9securityio/cedar-py/compare/v4.7.2...v4.8.0
