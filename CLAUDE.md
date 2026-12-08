# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

`abnf` is a pure-Python parser generator for ABNF (Augmented Backus-Naur Form) grammars as defined in RFC 5234 and RFC 7405. It includes 30+ pre-built grammar modules for common RFCs (HTTP headers, email, URLs, etc.).

## Commands

**Testing:**
```bash
pytest --cov-report term-missing --cov=abnf          # All tests with coverage
pytest --cov-report term-missing --cov=abnf --ignore=tests/fuzz  # Skip fuzz tests
pytest tests/test_parser.py                           # Single test file
tox                                                   # Matrix across Python 3.10-3.14
```

**Linting & Formatting:**
```bash
ruff check src/abnf    # Lint
ruff format src/abnf   # Format
pyright                # Type check
```

**Pre-commit hooks** run ruff, pyright, and check-manifest automatically.

## Architecture

### Core (`src/abnf/parser.py`)

The library implements **parser combinators** — primitive parsers are composed into complex grammars.

Key classes:
- `Rule` — Primary API class. Users subclass it to define grammars. Maintains a global per-class registry of named rules. Parses ABNF grammar strings into parser objects via `load()` or `from_file()`.
- `Node` / `LiteralNode` — Parse tree (AST) nodes, using `__slots__` for efficiency.
- `NodeVisitor` — Base visitor for traversing parse trees.
- Memoisation is scoped to one parse: `Rule.parse` binds a context var holding `(source, {})` and `Repetition` memoizes into it, so nothing survives the call. The Rust engine does the same with a per-parse epoch (`ParseScope` in `cache.rs`). `ParseCache` and its knobs are deprecated no-ops.
- `Alternation`, `Concatenation`, `Repetition`, `Option`, `Literal`, `Prose` — Internal parser combinator primitives (not part of public API).
- `ABNFGrammarRule` / `ABNFGrammarNodeVisitor` — Bootstrapped parser for ABNF grammar syntax itself; converts parsed ABNF text into `Rule`-based parser objects.

**Alternation behavior** is controlled by `Rule.first_match_alternation`:
- `False` (default): longest match wins; ties broken by declaration order
- `True`: first match returned immediately

Set as a class attribute it is the grammar-wide default, read as each rule is
built and applied to every `Alternation` including nested ones; set on a rule it
flips the alternations recorded for that rule. Nested alternations are recorded
at build time because the Rust combinators expose no children, so the parser
tree cannot be walked from Python.

### Validator (`src/abnf/validator.py`)

`Rule.validator()` returns a `Validator` whose `is_valid(source)` is True exactly
when `parse_all(source)` succeeds, without building a tree and in linear time
(issue #307).  It walks the built combinators into a DFA: a refusal pass first
(`_check`: recursion, `exclude`, first-match alternation, prose, undefined), then
Thompson fragments, with each referenced rule and each repeated group determinized
and minimized once (`_Builder`).  `max_states` budgets states constructed, not the
size of the result.  Rules it cannot translate raise `NotRegularError`.

The walk reads combinator children, so the Rust pyclasses expose them as getters;
a rule reference comes back as `abnf_rust.RuleRef`, and `rule_ref(rule)` gives the
same key for a Python `Rule`.  Both names are in `_REQUIRED_BACKEND_ATTRS`.

**Atomic rules** reuse the same automaton for parsing.  `rule.atomic = True`, or
`atomic = (...)` in a class body (applied by the loaders in `misc.py`, after
imports), stores an `_AtomicParser` in `Rule._atomic_parser`, *beside* the
definition: `Rule.lparse` uses it in place of the definition and yields one
`LiteralNode` per match, for every possible end, longest first.  Keeping the
definition is what lets imports copy grammar and not the flag, and lets validators
walk through an atomic rule.  `abnf` ships no atomic variants of bundled
grammars: which rules to flatten is the application's choice.

Under Rust the automaton is still built in Python (`_automaton`), then handed over
as tables (`_native`): a `Validator` holds an `abnf_rust.Atomic` and calls its
`accepts`; `_atomic_parser` returns one too (run by `automaton.rs` in
the core crate), and `Rule._set_atomic_hook` installs it on the rule's `NamedRule`,
because the engine resolves nested references itself and never returns to
`Rule.lparse`.  Anything that sets `_atomic_parser` must call the hook too.
`Atomic` and `set_atomic_hook` are in `_REQUIRED_BACKEND_ATTRS`.

### Grammar Modules (`src/abnf/grammars/`)

Each module implements one RFC as a `Rule` subclass. The `@load_grammar_rules()` decorator in `misc.py` parses the embedded ABNF string at class definition time. Grammars can import rules from other RFC modules (e.g., `rfc7239` imports from `rfc7230`).

### Public API (`src/abnf/__init__.py`)

Exports: `Rule`, `Node`, `LiteralNode`, `NodeVisitor`, `Parser`, `Validator`, `ParseError`,
`GrammarError`, `GrammarWarning`, `NotRegularError`.

### Tests (`tests/`)

- `test_parser.py` — Core parser functionality
- `test_validator.py` — `Rule.validator`; `tests/fuzz/test_validator_corpus.py` replays
  all three corpora through validators
- `test_atomic.py` — atomic rules, compared against the same grammar without them;
  `tests/fuzz/test_atomic_corpus.py` replays the corpora through half-atomic variants
  of every bundled grammar.  `random_grammars.py` feeds both differential tests
- `test_core_rules.py`, `test_misc.py` — Core rules and grammar utilities
- `tests/rfc*.py` — One test file per grammar module
- `tests/fuzz/` — Two independent corpora, both committed and replayed by CI:
  - `corpus/`, `corpus_neg/` — generated by `gen_corpus.py` (Hypothesis), which
    walks the *built combinators*
  - `corpus_abnfgen/` — generated by `gen_abnfgen_corpus.py`, which runs
    [abnfgen](http://www.quut.com/abnfgen/) over a module's grammar as *text*
    (reconstructed by `effective_grammar.py`).  Reading the text rather than
    the built parser is the point: it catches grammar that did not become the
    parser it describes.  Needs abnfgen on PATH, or `ABNFGEN` set, to
    regenerate; CI only replays.

  Regenerate both after changing a grammar module.
- `tests/benchmarks/` — Performance benchmarks

## Adding a New Grammar Module

1. Create `src/abnf/grammars/rfc<NNNN>.py` subclassing `Rule`
2. Use `@load_grammar_rules()` or `@load_grammar_rulelist()` from `misc.py`
3. Create `tests/test_rfc<NNNN>.py` with corresponding tests
4. Export from `src/abnf/grammars/__init__.py` if needed

## Python Version Support

Targets Python 3.10–3.14. Use `X | Y` union syntax (not `typing.Union` or `typing.Optional`).
