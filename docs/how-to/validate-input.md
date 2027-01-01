# Validate input against a grammar

To check that a whole string conforms to a rule, use `parse_all`: it parses from the
start and raises `ParseError` unless the entire input is consumed.

```python
from abnf.grammars import rfc5322
from abnf import ParseError

def is_valid_email(src: str) -> bool:
    try:
        rfc5322.Rule("address").parse_all(src)
        return True
    except ParseError:
        return False

is_valid_email("test@example.com")          # True
is_valid_email("not an address")            # False
```

## Validate without parsing

`parse_all` builds a parse tree, and for validation the tree is thrown away. Building
it is also where the time goes: the parser keeps every way a rule could match so that
an enclosing rule can choose among them, and on long input that is quadratic or worse.
A 1,000-character `field-value` takes seconds.

When all you need is yes or no, ask the rule for a validator:

```python
from abnf.grammars import rfc9110

field_value = rfc9110.Rule("field-value").validator()

field_value.is_valid("application/json")    # True
field_value.is_valid("bad\nvalue")          # False
```

`is_valid(source)` is `True` exactly when `parse_all(source)` would succeed. It reads
the input once and takes time proportional to its length, whatever the grammar: the
same 1,000-character `field-value` takes about 40 microseconds on the pure-Python
backend and about 1 microsecond on the Rust backend, which runs the check natively.

Three things to know:

- **Build once, use many times.** `validator()` does the work of turning the rule into
  a state machine — around a millisecond for a typical header rule, up to a second for
  the largest — and returns a new object on every call. Keep it in a module-level
  variable or a dictionary keyed by rule name.
- **A validator is a snapshot.** It reflects the rule as it was when `validator()` was
  called. If you change the rule afterwards, build a new one.
- **It answers yes or no and nothing else.** There is no error position. If you need
  to know where an invalid string went wrong, parse it — but that is the slow path the
  validator avoided, so cap the length of anything untrusted before you do.

A typical arrangement for HTTP is to validate each header value as it arrives, reject
the request if one fails, and parse only the headers the application goes on to read.
To make that parsing faster as well, see {doc}`speed-up-parsing-with-atomic-rules`.

### Rules that have no validator

Not every rule can be turned into a state machine. `validator()` raises
`NotRegularError`, a subclass of `GrammarError`, when the rule or anything it refers
to:

- is **recursive** — `comment` in RFC 9110, which nests, and with it `User-Agent`,
  `Server`, `Via` and `From`;
- has an **exclusion** (see {doc}`exclude-matches-from-a-rule`);
- uses **first-match alternation** (see {doc}`../explanation/alternation-semantics`);
- contains a **prose value** or a parser you wrote yourself;
- is **undefined**;
- would need more than `max_states` states.

The message says which. `parse_all` works as before for all of them.

```python
from abnf import NotRegularError

try:
    validator = rule.validator()
except NotRegularError:
    validator = None        # fall back to parse_all for this rule
```

`max_states` bounds the work done while building, so that a pathological grammar
fails quickly instead of exhausting memory. The default of 10,000 admits all but a
handful of the bundled rules that can be validated at all; the exceptions are RFC 9051
rules built on `literal`, whose trailing `*CHAR8` can swallow the delimiters around
it. A larger value builds some of them, at a cost:

```python
rfc9051.Rule("env-from").validator(max_states=50_000)   # a second or two
```

## `parse` vs. `parse_all`

- `parse(source, start)` returns `(node, offset)` and stops at the longest match it
  finds — it does **not** require consuming the whole string. Use it when the rule is
  a prefix of a larger input, and inspect the returned `offset`.
- `parse_all(source)` returns the `node` and raises `ParseError` if any input is left
  over. Use it for validation, when the entire string must match.

```python
node, offset = rfc5322.Rule("address").parse("test@example.com and more", 0)
# offset points just past the address; parse_all would have raised here
```

```{note}
A `ParseError` carries the parser and offset at which parsing failed. A
`GrammarError` (a different exception) means the grammar itself is unusable at
that point — an undefined rule — not that the input was invalid.
```

```{warning}
A **prose value** raises `ParseError`, not `GrammarError`. RFC grammars are full
of prose (`<any CHAR except CTLs>`), and `abnf` cannot implement English: a rule
containing one always fails, and it fails the same way a mismatched input does.

That is worth knowing because the failure need not surface as a rejection. If
the rule sits in an alternation, or is optional, some other alternative absorbs
the input and the parse *succeeds* with the prose rule missing from the tree:

```python
# RFC 9051 before issue #245: `resp-text-code` ended in a prose value, so
# `resp-text` fell through to `[text]`, which admits almost anything.
node = rfc9051.Rule("resp-text").parse_all("[MYCODE some text] hello")
[child.name for child in node.children]     # ['text'] -- no resp-text-code
```

Replace prose with the character set it describes. All the bundled grammars do,
and a test asserts none of them reaches a prose value.
```
