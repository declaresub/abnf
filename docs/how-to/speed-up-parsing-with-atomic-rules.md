# Speed up parsing with atomic rules

The examples on this page use the grammar of RFC 9110, HTTP Semantics, which `abnf`
bundles as `abnf.grammars.rfc9110`. Rules such as `token`, `tchar`, `ETag`,
`opaque-tag`, `etagc` and `Host` are rules of that grammar. Nothing here is specific
to it; the same steps apply to any grammar.

Parsing is slow where a rule repeats. In RFC 9110, `token = 1*tchar` builds a node for
every character and, because an enclosing rule may want a shorter match, keeps every
prefix as a candidate. On 2,000 characters that is tens of milliseconds; on 20,000 it
is seconds.

Most applications never look at those nodes. They want the token, not its `tchar`s.
Marking the rule **atomic** tells `abnf` so: the rule is matched by a state machine,
in time proportional to its length, and its node holds the matched text and nothing
beneath it.

```{note}
If you need no parse tree at all — only whether a value is valid — use a validator
instead. It is faster still and changes nothing. See {doc}`validate-input`.
```

Atomic rules work the same way on both backends. Under the Rust backend they need
an `abnf-rust` of the same release as `abnf`; with an older one, `abnf` falls back to
the pure-Python backend and says so in a `RuntimeWarning`.

## What changes and what does not

An atomic rule accepts exactly the strings it accepted before, and every rule that
uses it parses exactly as before, with the same result or the same `ParseError` at the
same offset. Only the inside of the atomic rule's own node differs. Here is RFC 9110's
`ETag`, parsed with the bundled grammar and then with `opaque-tag` made atomic:

```python
from abnf.grammars import rfc9110

rfc9110.Rule("ETag").parse_all('W/"xyzzy"')

# ordinary                          # with opaque-tag atomic
# ETag                              # ETag
#   entity-tag                      #   entity-tag
#     weak: 'W/'                    #     weak: 'W/'
#     opaque-tag: '"xyzzy"'         #     opaque-tag: '"xyzzy"'
#       DQUOTE: '"'                 #       '"xyzzy"'
#       etagc: 'x'
#       etagc: 'y'
#       ... one per character
#       DQUOTE: '"'
```

A visitor method for a rule *inside* an atomic one (`visit_etagc` here) is no longer
called, because those nodes no longer exist. That is the trade, and it is why atomic
is something you choose and not something `abnf` turns on.

## Choosing the rules

Draw a line across the grammar. Above it are the rules whose nodes your code reads;
below it, rules that only need to match. The atomic rules are the ones just below the
line.

The examples are again from RFC 9110, where `ETag = entity-tag`,
`entity-tag = [ weak ] opaque-tag` and `Host = uri-host [ ":" port ]`.

- **Pick the named rule that contains the repetition.** `opaque-tag = DQUOTE *etagc
  DQUOTE` is the one to mark, not `etagc`. Marking a rule that matches a single
  character gains very little, because the cost is in the repetition above it.
- **Keep what you read.** For `Host = uri-host [ ":" port ]`, an application reads the
  host and the port: make `uri-host` and `port` atomic and leave `Host` alone. Making
  `Host` itself atomic would be faster but would hand you one string to split
  yourself.
- **Take finer pieces from the text.** The grammar has no name for the part of an
  `opaque-tag` between the quotes, so there is no rule to keep for it. Make
  `opaque-tag` atomic and use `node.value[1:-1]`. Do not rewrite the grammar to
  introduce a name: that changes the tree for every user of the grammar and is one
  more thing to keep in step with the RFC.
- **Recursive rules cannot be atomic.** RFC 9110's `comment` nests, so it stays as it is, along
  with anything else `validator()` would refuse (see {doc}`validate-input`). An
  exclusion on the atomic rule itself is the one exception: it still applies.

## Declaring them: a variant of a bundled grammar

Setting `atomic` on a rule of a bundled grammar changes that grammar for everything
in the process, including libraries that expect its full trees. Build your own
grammar class instead. It takes two values from the bundled one — its text and its
import list — and adds the names to make atomic:

```python
# myapp/http_grammar.py
from abnf.grammars import rfc9110
from abnf.grammars.misc import load_grammar_rulelist
from abnf.parser import Rule as _Rule


@load_grammar_rulelist(list(rfc9110.Rule.imported_rules))
class Rule(_Rule):
    """RFC 9110, with the rules this application reads as text made atomic."""

    grammar = rfc9110.Rule.grammar
    atomic = ("token", "quoted-string", "opaque-tag", "uri-host", "port")
```

`Rule("ETag")`, `Rule("Host")` and the rest now parse through the atomic rules, and
`rfc9110.Rule` is untouched. Building the class reloads the grammar, which takes about
0.2 seconds for RFC 9110.

Use `load_grammar_rules` in place of `load_grammar_rulelist` when the bundled module's
`grammar` is a list of rules and not one string.

Mistakes surface when the module is imported: a name that is not a rule of the grammar
raises `GrammarError`, and a rule that cannot be atomic raises `NotRegularError`.

Three things about how grammars are assembled matter here:

- **Reload the text; do not import the rules.** Importing `ETag` from `rfc9110` into a
  new class copies its definition, which still refers to `rfc9110`'s own `opaque-tag`.
  Marking the new class's `opaque-tag` would then have no effect. Loading the grammar
  text makes every reference resolve inside the new class.
- **Rules inside an imported definition belong to the other grammar.** `uri-host` is
  imported into RFC 9110 as a rule, so it can be listed. The `reg-name` inside
  `URI-reference` is a rule of `rfc3986.Rule`; to make it atomic, build a variant of
  RFC 3986 the same way and pass rules from that in the import list.
- **The core rules cannot be listed.** `ALPHA`, `DIGIT` and the others are shared by
  every grammar. They match one character each, so there would be nothing to gain.

## Variants of more than one grammar

A variant speeds up only the rules you take from it. An application that parses
`Cache-Control` with `abnf.grammars.rfc9111` gains nothing from the RFC 9110 variant
above, because `rfc9111.Rule` is a separate class with its own copy of `token`. Each
grammar module you parse with needs a variant of its own.

RFC 9111 imports `token`, `quoted-string` and `field-name` from RFC 9110. An imported
rule is a rule of the grammar that imports it, so list it in that variant's `atomic`,
next to the grammar's own rules:

```python
# myapp/cache_grammar.py
from abnf.grammars import rfc9111
from abnf.grammars.misc import load_grammar_rulelist
from abnf.parser import Rule as _Rule


@load_grammar_rulelist(list(rfc9111.Rule.imported_rules))
class Rule(_Rule):
    """RFC 9111, with the rules this application reads as text made atomic."""

    grammar = rfc9111.Rule.grammar
    atomic = ("token", "quoted-string", "field-name")
```

The import list is the bundled one, unchanged. Do not swap in rules from your RFC 9110
variant in the hope that `token` arrives already atomic: an import copies a rule's
definition and not its flag, so the copy would be an ordinary rule until this class
lists it. Replacing an entry of the import list is only for the case in the second
point above, a rule *inside* an imported definition.

Each variant builds its automata when its module is imported. That took about 0.14
seconds for two dozen atomic rules of RFC 9110, so list the rules that gain something
and not every rule that could be listed.

## Setting it on one rule

For a grammar of your own, or to experiment. `MyGrammar` stands for your own `Rule`
subclass:

```python
MyGrammar("token").atomic = True
MyGrammar("token").atomic        # True
MyGrammar("token").atomic = False   # back to the ordinary parser
```

The state machine is built from the rule as it stands at that moment. Giving the rule
itself a new definition rebuilds it. Redefining a rule it *refers to* does not, so set
the flag once the grammar is complete.

## What to expect

Measured on RFC 9110, using the variant above. Times are in milliseconds.

| Parse | Python: ordinary | Python: atomic | Rust: ordinary | Rust: atomic |
|---|---|---|---|---|
| `ETag: W/"xyzzy"` | 0.045 | 0.011 | 0.0075 | 0.0041 |
| `Host: example.com:8080` | 0.28 | 0.057 | 0.020 | 0.0086 |
| `Content-Type: text/html; charset=utf-8` | 0.49 | 0.17 | 0.036 | 0.021 |
| `Accept` with four media ranges | 1.7 | 0.78 | 0.13 | 0.093 |
| `ETag` of 2,000 characters | 40 | 0.13 | 49 | 0.007 |
| `token` of 2,000 characters | 41 | 0.16 | 44 | 0.017 |
| `Content-Type` with a 2,000-character type and subtype | 290 | 27 | 95 | 2.4 |

Ordinary values get two to five times faster on the pure-Python backend and about
one and a half to two times faster on the Rust backend, which had less to gain. A
long value becomes linear when the atomic rule can end in only one place, as
`opaque-tag` does at its closing quote.

The last row shows the remaining cost. A `token` of 2,000 characters could end after
any of them, and an atomic rule reports every such position so that results stay
identical to the ordinary parser's. The enclosing rule then considers each one. That
is far cheaper than before, but it is not linear, so a limit on the length of
untrusted input is still worth having.

## Checking a variant

The ordinary grammar is the reference. Parse the same strings with both and compare:
each must accept or reject the same inputs, fail at the same offset, and agree on the
`value` of every node the atomic tree keeps. `abnf`'s own tests do exactly this, over
its fuzz corpora and over randomly generated grammars.
