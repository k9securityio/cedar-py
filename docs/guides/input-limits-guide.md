# Input limits

cedarpy limits how deeply a policy may nest, and it runs Cedar's parsers with a guaranteed amount of stack.
A policy deeper than the limit is reported as an ordinary parse error.

Cedar's parsers recurse once per level of nesting.
Input nested deeply enough overflows the thread's stack, and a stack overflow ends the process. It does not raise an exception.
The limits on this page turn that outcome into an error your code can handle.

## What is limited

| Input | Limit | Enforced by | Over the limit |
|---|---|---|---|
| Policies, as Cedar text or Cedar JSON | Expression depth 128 | The Cedar engine, during parsing | Parse error |
| `cedarpy.pst` nodes, in either conversion direction | Expression nesting 100 | cedarpy, during conversion | `ValueError` |
| JSON documents: entities, context, JSON policies, JSON schemas | About 128 levels of JSON nesting | `serde_json`, during parsing | Parse error |
| Schemas in Cedar syntax | None | | See [Inputs without a limit](#inputs-without-a-limit) |
| Entity parent chains | None | | See [Inputs without a limit](#inputs-without-a-limit) |

Each limit may be raised in a later release. Lowering one would be a breaking change.
Treat each as a floor: a policy within the limit today stays within it.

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

A `PolicySet` handle was checked when it was built, so passing a handle to an authorization function parses nothing and applies no limit.

### How depth is counted

The Cedar engine counts the depth of the whole policy, not only the nesting you see in the text:

- The policy's scope counts for about 3 levels.
- Each level of nesting counts for one: parentheses, set and record literals, `if … then … else`, function and method calls, and attribute access.
- **Each operand of a flat chain counts for one.** `a && b && c` is three levels deep, because Cedar represents it as `(a && b) && c`. The same holds for `||`, `+`, `-` and `*`.
- **Each `when` and `unless` clause counts for one.** Cedar joins a policy's clauses into one conjunction.

In practice the longest `&&` chain a policy can hold is 126 operands, and the deepest run of nested parentheses is 125.

```python
# 126 operands: parses
PolicySet.from_str("permit(principal, action, resource) when { " + " && ".join(["true"] * 126) + " };")

# 127 operands: over the limit
PolicySet.from_str("permit(principal, action, resource) when { " + " && ".join(["true"] * 127) + " };")
# ValueError: expression depth 129 exceeds the configured limit of 128
```

A set literal's elements are not a chain. `resource.tag in ["a", "b", …]` with a thousand elements is two levels deep.

A policy that needs more than 126 conditions joined by `&&` can be split into several policies, or restructured around a set: `[…].contains(x)` and `x in […]` replace a long `||` chain.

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

Every policy within the PST limit is also within the policy depth limit.
The [Policy Syntax Tree Guide](policy-syntax-tree-guide.md) covers the node types.

## The stack guarantee

cedarpy runs Cedar's parsing and loading with at least 4 MiB of stack, whatever stack the calling thread has.

Parsing a policy at the depth limit needs up to about 2 MiB of stack.
A thread may have less: `threading.stack_size()` can set a thread's stack as low as 32 KiB, and some platforms give worker threads 512 KiB or 1 MiB by default.
When the calling thread has less than 4 MiB of stack left, cedarpy runs the work on a temporary 8 MiB stack on the same thread and releases it when the call returns.
When the thread has enough, the work runs in place and the check costs one comparison. This is the usual case on Linux and in AWS Lambda, where threads have 8 MiB.

The guarantee covers policy parsing, policy formatting, schema parsing, entity loading and the engine's side of PST conversion.

It does not cover the part of PST conversion that builds and reads Python objects, which runs on the calling thread's own stack.
At the PST limit that part needs up to about 160 KiB.
Call `policies_to_pst`, `PolicySet.to_pst` and `PolicySet.from_pst` from a thread with at least 256 KiB of stack.

## Inputs without a limit

Cedar has no depth limit for two inputs, and cedarpy adds none:

- **Schemas in Cedar syntax.** Record and set types nest: `{ a: { a: { … } } }` and `Set<Set<…>>`.
- **Entity parent chains.** Loading entities walks each entity's ancestors.

The stack guarantee applies to both, so realistic schemas and hierarchies load on any thread.
Input far beyond realistic sizes still overflows the stack and ends the process.
That takes a record type nested thousands of levels deep, or a parent chain thousands of entities long.

Accept these inputs only from a source you trust, or bound them before calling cedarpy:

- Build schemas from your application's own definitions, not from text a tenant or end user supplies.
- Build the entity hierarchy from your own data stores, as the Cedar best practices recommend, and cap how deeply your application lets groups nest.

Schemas in JSON are bounded by the JSON nesting limit, which is one reason to prefer the JSON form for a schema that did not come from your own code.

## Untrusted policy text

With these limits, a policy of any nesting depth is safe to hand to cedarpy: it parses, or it is reported as an error.

The limits bound depth, not size. cedarpy spends time and memory in proportion to the size of its input, and it has no size or time limit of its own.
An application that accepts policies from tenants or end users should still cap the length of the policy text it accepts.
