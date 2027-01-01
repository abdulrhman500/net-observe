## What and why

<!-- What does this change, and which problem does it solve? Link the issue: Fixes #123 -->

## How it was tested

<!-- make test output, a live run, a screenshot for UI changes -->

## Checklist

- [ ] `make all test` passes with no warnings
- [ ] Tests added or updated for the changed behaviour
- [ ] Docs updated (`docs/PROTOCOL.md`, `docs/CONFIG.md`, `README.md`) if behaviour, protocol or config changed
- [ ] Follows the rules in CONTRIBUTING.md (eBPF never drops packets, parsers use `rd.h`, root trusts no user-writable file, units on every UI number)
