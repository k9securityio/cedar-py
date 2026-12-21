# Input limits

cedarpy limits how deeply a policy may nest, and it runs the Cedar engine with a guaranteed amount of stack.
A policy deeper than the limit is reported as an ordinary parse error.

Cedar's parsers recurse once per level of nesting.
Input nested deeply enough overflows the thread's stack, and a stack overflow ends the process. It does not raise an exception.
The limits on this page turn that outcome into an error your code can handle.

## What is limited

| Input | Limit | Enforced by | Over the limit |
|---|---|---|---|
| Policies, as Cedar text or Cedar JSON | Expression depth 128 | The Cedar engine, during parsing | Parse error |
| `cedarpy.pst` nodes, in either conversion direction | Expression nesting 100; 126 clauses per policy in `PolicySet.from_pst` | cedarpy, during conversion | `ValueError` |
| JSON documents: entities, context, JSON policies, JSON schemas | 128 levels of JSON nesting | `serde_json`, during parsing | Parse error, reported the way that input's other parse errors are |
| Schemas in Cedar syntax | None | | See [Inputs without a limit](#inputs-without-a-limit) |
| Entity parent chains | None | | See [Inputs without a limit](#inputs-without-a-limit) |

The policy depth limit and the PST limit may be raised in a later release. Lowering one would be a breaking change.
Treat each as a floor: a policy within the limit today stays within it.
The JSON nesting limit belongs to `serde_json`, and cedarpy makes no promise about it.

cedarpy has no setting to change these limits.

## The policy depth limit

A policy whose expression depth exceeds 128 does not parse.

```python
from cedarpy import PolicySet

deep = "permit(principal, action, resource) when { " + "(" * 200 + "true" + ")" * 200 + " };"

PolicySet.from_str(deep)
# ValueError: expression depth 203 exceeds the configured limit of 128
```

Every function that parses policies applies the limit and reports it the way it reports any other parse error:

| Function | A policy over the limit |
|---|---|
| `PolicySet.from_str`, `PolicySet.from_json_str`, `PolicySet.with_added_str` | raises `ValueError` |
| `policies_to_json_str`, `policies_from_json_str`, `policies_to_pst`, `format_policies` | raises `ValueError` |
| `is_authorized_tpe`, given policy text | raises `ValueError` |
| `is_authorized`, `is_authorized_batch`, `is_authorized_partial`, given policy text | returns `NoDecision` with the error in `diagnostics.errors` |
| `validate_policies` | returns a failed `ValidationResult` with the error in `errors` |

A `PolicySet` handle built by `from_str` or `from_json_str` was checked when it was built. Passing a handle to an authorization function parses nothing and applies no limit.

`PolicySet.from_pst` applies the PST limits, not the policy depth limit. See [The PST conversion limit](#the-pst-conversion-limit).

### How depth is counted

The Cedar engine counts the depth of the whole policy, not only the nesting you see in the text:

- The policy's scope counts for about 3 levels.
- Each level of nesting counts for one: parentheses, set and record literals, `if … then … else`, function and method calls, and attribute access.
- **Each operand of a flat chain counts for one.** `a && b && c` is three levels deep, because Cedar represents it as `(a && b) && c`. The same holds for `||`, `+`, `-` and `*`.
- **Each `when` and `unless` clause counts for one.** Cedar joins a policy's clauses into one conjunction.

The longest `&&` or `||` chain a `when` clause can hold is 126 operands, and the deepest run of nested parentheses is 125.
A chain nested inside another expression reaches the limit a few levels sooner: `1 == 1 + 1 + …` stops at about 123 operands.
A policy can hold 126 `when` clauses or 125 `unless` clauses.

```python
# 126 operands: parses
PolicySet.from_str("permit(principal, action, resource) when { " + " && ".join(["true"] * 126) + " };")

# 127 operands: over the limit
PolicySet.from_str("permit(principal, action, resource) when { " + " && ".join(["true"] * 127) + " };")
# ValueError: expression depth 129 exceeds the configured limit of 128
```

A set literal's elements are not a chain. `["a", "b", …].contains(resource.tag)` is the same depth with a thousand elements as with two.

A policy that needs more than 126 conditions joined by `&&` can be split into several policies. A long `||` chain of equality tests can be restructured around a set: `[…].contains(x)` for values, and `x in […]` for entities.

For reference, the deepest of the 5,485 policies in the Cedar project's fuzzing corpus (cedar-policy 4.15) has depth 18.

## The PST conversion limit

Conversion to and from `cedarpy.pst` nodes is limited to 100 levels of expression nesting.
`policies_to_pst`, `PolicySet.to_pst` and `PolicySet.from_pst` raise `ValueError` beyond it.

This limit is separate from the policy depth limit, and it is counted differently.
It counts the nodes from the root of each expression and does not count the policy's scope.
A policy can therefore parse and still be too deep to convert:

```python
from cedarpy import PolicySet

nested = "permit(principal, action, resource) when { " + "[" * 110 + "1" + "]" * 110 + " == 1 };"

policies = PolicySet.from_str(nested)   # depth 114: parses
policies.to_pst()
# ValueError: cedarpy: expression nesting exceeds the supported limit of 100 levels
```

A single expression within the PST limit is also within the policy depth limit.

`PolicySet.from_pst` also limits a policy or template to 126 `when` and `unless` clauses, and raises `ValueError` beyond that.
The nesting limit counts within one clause, so it does not bound the conjunction Cedar builds from all of a policy's clauses.
126 is the number of `when` clauses policy text may hold, so every policy that parses still converts.

```python
from cedarpy import PolicySet as PolicySetHandle
from cedarpy.pst import BoolLit, PolicySet, ScopeAny, Template, When

template = Template(id="policy0", effect="permit", principal=ScopeAny(), action=ScopeAny(),
                    resource=ScopeAny(), clauses=(When(BoolLit(True)),) * 127, annotations={})

PolicySetHandle.from_pst(PolicySet(templates={}, static_policies={"policy0": template}, template_links=()))
# ValueError: cedarpy: policy `policy0` exceeds the supported limit of 126 clauses
```

One edge remains: a policy with 126 `unless` clauses converts, but the text `str()` renders for it is one level over the policy depth limit and does not parse.

The [Policy Syntax Tree Guide](policy-syntax-tree-guide.md) covers the node types.

## The stack guarantee

cedarpy runs Cedar's parsing, loading, evaluation and validation with at least 4 MiB of stack, whatever stack the calling thread has.
The size of the calling thread's stack does not change the decision.

Parsing a policy at the depth limit needs up to about 2 MiB of stack.
A thread may have less: `threading.stack_size()` can set a thread's stack as low as 32 KiB. The default also varies: Windows gives a thread 1 MiB, and some Python builds for musl libc give a worker thread 128 KiB.
When the calling thread has less than 4 MiB of stack left, cedarpy runs the work on a temporary 8 MiB stack on the same thread and releases it when the call returns.
When the thread has enough, the work runs in place and the check costs one comparison. This is the usual case on Linux with glibc and in AWS Lambda, where threads have 8 MiB.

The guarantee covers policy parsing, policy formatting, schema parsing, entity and context loading, authorization, partial evaluation, validation, the engine's side of PST conversion, and writing policies, entities and schemas out as Cedar text or JSON.

Evaluation needs the guarantee even for a trivial policy.
Cedar does not evaluate a policy when it measures less than 100 KiB of free stack. It reports `recursion limit reached` for that policy, skips it, and decides with the other policies.
On Linux with musl libc, such as Alpine, Cedar measures only about 125 KiB for the whole main thread ([cedar-policy/cedar#1814](https://github.com/cedar-policy/cedar/issues/1814)).

If Cedar still reports `recursion limit reached` for a policy, `is_authorized`, `is_authorized_batch`, `is_authorized_partial` and `TpeAuthzResult.reauthorize` return `NoDecision` with the error in `diagnostics.errors`.
cedarpy's tests have not found an input that still produces this error: the depth limit bounds how far evaluation of a policy recurses, and the stack guarantee gives it at least 4 MiB.
`is_authorized_tpe` cannot detect it, because Cedar's type-aware evaluation does not say why a policy errored.

The stack guarantee does not cover the part of PST conversion that builds and reads Python objects, which runs on the calling thread's own stack.
At the PST limit that part needs up to about 160 KiB (measured on Linux with CPython 3.14).
Call `policies_to_pst`, `PolicySet.to_pst` and `PolicySet.from_pst` from a thread with at least 256 KiB of stack.

## Inputs without a limit

Cedar has no depth limit for two inputs, and cedarpy adds none:

- **Schemas in Cedar syntax.** Record and set types nest: `{ a: { a: { … } } }` and `Set<Set<…>>`.
- **Entity parent chains.** Loading entities walks each entity's ancestors.

The stack guarantee applies to both. cedarpy's tests load 100 nested record types, 200 nested set types and a parent chain of 2,000 entities on threads with 128 KiB and 256 KiB of stack.

Deeper input overflows the stack. The process ends; no exception is raised.
On macOS arm64 with cedar-policy 4.15 that happens at about 4,300 nested record types, about 9,900 nested set types, or a parent chain of about 15,000 entities.
These figures depend on the platform, the engine version and the stack the call has. Do not rely on them as limits.

**A long parent chain can run out of memory before it overflows the stack.** Cedar stores every ancestor of every entity, so memory grows with roughly the square of the chain's length.
These are the peak memory figures for a process that authorizes one request with a single parent chain (Linux arm64 and x86_64, glibc, CPython 3.13, cedar-policy 4.15):

| Entities in the chain | Peak memory |
| --- | --- |
| 1,000 | about 140 MiB |
| 1,500 | about 270 MiB |
| 3,000 | about 960 MiB |
| 4,000 | about 1.7 GiB |

On Linux arm64 with 4 GiB of memory, a chain of 10,000 ended the process: it ran out of memory in one run and overflowed the stack in another.

Accept these inputs only from a source you trust, or bound them before calling cedarpy:

- Build schemas from your application's own definitions, not from text a tenant or end user supplies.
- Build the entity hierarchy from your own data stores, and cap how deeply your application lets groups nest.

If you must load a schema or entities from a source you do not trust, load them in a separate, sandboxed process.
A stack overflow then ends that process, not your application, and the parent sees a signal exit it can treat as a rejected input.
Give the child process a time limit and a memory limit as well, because cedarpy sets neither.

Schemas in JSON are bounded by the JSON nesting limit, which is one reason to prefer the JSON form for a schema that did not come from your own code.

## Untrusted policy text

cedarpy returns a result or reports an error for policy text of any nesting depth.

The limits bound depth, not size. The time and memory cedarpy spends grow with the size of its input, and it has no size or time limit of its own.
An application that accepts policies from tenants or end users should still cap the length of the policy text it accepts.
