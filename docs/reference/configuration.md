# Configuration

The knobs that change parsing behavior.

## `Rule.first_match_alternation`

A class attribute on a `Rule` subclass. Selects how alternation resolves:

- `False` (default) — **longest match** wins; ties are broken by declaration
  order.
- `True` — the **first** matching alternative is returned immediately.

```python
class MyGrammar(Rule):
    first_match_alternation = True
```

```{important}
It must be set **in the class body**, not assigned on the class afterwards:

    MyGrammar.first_match_alternation = True     # AttributeError

That assignment would replace the descriptor implementing this setting with a
plain `bool`. The flag would then read back `True` while the parser carried on
using longest match, and the per-rule spelling below would stop working for
that grammar entirely. Since 2.9.0 it is refused rather than accepted and
ignored ([issue #258](https://github.com/declaresub/abnf/issues/258)).

To decide the setting at run time, put the value in the class body:

    class MyGrammar(Rule):
        first_match_alternation = use_first_match
```

Set in a class body it becomes the grammar's default, applied to every
alternation built for it — including alternations nested inside a group or
repetition, which a rule does not otherwise expose.

It can also be set per rule, and reaches that rule's nested alternations too:

```python
rfc3986.Rule("host").first_match_alternation = True
```

A per-rule setting does not extend to rules that rule references — those are
separate rules with their own setting. On a rule containing no alternation the
setting is vacuous: it is not an error, and the attribute reads `False`.
Setting it on an *undefined* rule raises `GrammarError`.

```{warning}
Under first match, an alternative that can match the empty string makes every
alternative after it unreachable. Grammars transcribed from RFCs often rely on
longest match and list such an alternative first, so this is not a drop-in
switch — see {doc}`../explanation/alternation-semantics`.
```

See {doc}`../explanation/alternation-semantics` for why this is configurable.

## `Rule.atomic`

Makes a rule match as a single unit: a state machine does the matching, in time
proportional to the length of the match, and the rule's node holds the matched
text with no structure beneath it. What the rule accepts, and what every
enclosing rule gets from it, is unchanged.

As a class attribute it is a sequence of rule names, applied by
`load_grammar_rules` and `load_grammar_rulelist` after the grammar and its
imports are in place:

```python
@load_grammar_rulelist(list(rfc9110.Rule.imported_rules))
class Rule(_Rule):
    grammar = rfc9110.Rule.grammar
    atomic = ("token", "quoted-string", "opaque-tag")
```

On a rule it is a `bool`:

```python
MyGrammar("token").atomic = True
```

Read on the class it gives the names declared; read on a rule, whether that
rule is atomic.

- A name that is not a rule of the class raises `GrammarError`. The RFC 5234
  core rules are shared by all grammars and cannot be listed.
- A rule that cannot be matched by a state machine raises `NotRegularError`,
  for the reasons given under {doc}`../how-to/validate-input`. An exclusion on
  the atomic rule itself is allowed and still applies.
- Like `first_match_alternation`, it cannot be assigned on a class after the
  class is created; that raises `AttributeError`.
- The flag belongs to one rule in one grammar class. A rule imported into
  another class is not atomic there.
- Assigning the rule a new definition rebuilds its state machine. Redefining a
  rule it refers to does not.
- Both backends support it. The Rust engine runs the state machine natively,
  including where the rule is referenced from another rule.
- The class-body list is applied by the `load_grammar_rules` and
  `load_grammar_rulelist` decorators only. A class filled with
  `Rule.load_grammar`, `Rule.from_file` or `Rule.create` ignores it; set
  `atomic = True` on each rule instead.
- The state machine is built with the same default limit as
  `Rule.validator()`, 10,000 states, and the limit cannot be raised. A rule
  that needs more raises `NotRegularError`.

See {doc}`../how-to/speed-up-parsing-with-atomic-rules` for how to choose the
rules.

## `Rule.imported_rules`

A class attribute, read-only by convention: the import list the grammar loader
applied to the class, as a tuple of `(name, rule)` pairs. Empty for a class
built without one.

Together with `Rule.grammar` it is everything needed to load a bundled grammar
again into a class of your own, which is how a variant with atomic rules is
built.

## `ParseCache.max_cache_size` (deprecated)

Formerly bounded the parse cache. There is nothing left to bound: memoisation is
scoped to a single parse and discarded when it returns, so no parse state
survives a call. Assigning it raises a `DeprecationWarning`, as does
`ParseCache.clear_caches()`.

Earlier versions of this page documented the attribute as `Rule.max_cache_size`.
No such attribute ever existed -- it lives on `ParseCache` -- so code following
that advice has always been a no-op.

To reuse a parse result across calls, memoize at the call site:

```python
import functools

parse_host = functools.lru_cache(maxsize=1024)(rfc9110.Rule("Host").parse_all)
```

See {doc}`../explanation/backtracking-and-caching`.

## `ABNF_NO_RUST` (environment variable)

When set (to any value), forces the pure-Python backend even if the optional
`abnf_rust` extension is installed. Useful for debugging, benchmarking, or A/B
comparison. The dispatch is decided once, at import time.

```console
ABNF_NO_RUST=1 python your_script.py
```

See {doc}`../explanation/backends` and {doc}`../how-to/use-the-rust-backend`.

## Line endings

ABNF uses CRLF (`\r\n`) as the delimiter between rules in a rulelist. When loading
a grammar from text (`Rule.create`, `Rule.load_grammar`, `Rule.from_file`), input
is normalized to CRLF by default. Beware that some text editors silently rewrite
line endings.
