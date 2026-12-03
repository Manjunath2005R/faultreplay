# ADR 001 - Deterministic core and native TypeScript

Accepted on 2026-12-03 for Stage 2.

## Context

A duplicate-burst failure is useful only if a developer can rerun the same
delivery plan after changing the receiver. Network latency and handler completion
order vary. Neither can determine which event the engine chooses next.

The CLI and hosted demo need identical scheduling and verdict logic. Each has
different permissions for choosing targets and accessing local resources.

## Decision

- Keep scheduling, signing, comparisons and repro rendering in `src/core/`.
- Inject time, transport, state readers and the seed through narrow interfaces.
- Compute scheduled offsets before dispatch and record actual timings separately.
- Let CLI and sandbox depend on core in one direction. Check imports with the AST
  linter and keep adapter code out of core.
- Use zero runtime dependencies. Node built-ins provide HTTP, crypto and testing.
  TypeScript and Node declarations remain development dependencies.
- Make no runtime LLM or AI SDK calls. Produce the Agent Fix Brief from a template.
- Run strict, erasable TypeScript directly on Node 24 and 26. Use NodeNext,
  explicit `.ts` imports and `import type`. Avoid enums, namespaces and constructor
  parameter properties. Run `tsc --noEmit` separately.

## Consequences

A fixed plan and seed reproduce dispatch intent. The receiver still controls
the observed outcome. Use a barrier to establish concurrent reads in the racy
fixture and compare its wallet delta with the fixed receiver's delta.

Native execution removes a build step. CI must still check types, boundaries
and the test suite on both Node lines. A new runtime dependency requires a
fresh architecture decision and a review of its effect on repeatability.
