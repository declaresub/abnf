"""`Rule.validator` and `Validator.is_valid` (issue #307).

The contract under test is one sentence: `is_valid(s)` is True exactly when
`parse_all(s)` succeeds.  Most tests here therefore ask the parser what the
answer should be rather than stating it.
"""

import itertools
import random

import pytest

import abnf.parser as _parser
from abnf import (
    GrammarError,
    GrammarWarning,
    NotRegularError,
    ParseError,
    Rule,
    Validator,
)
from abnf.grammars import rfc9110
from abnf.parser import Literal, Option


def _grammar(*rules: str, **attrs: object) -> type[Rule]:
    """A fresh rule class, so no test sees another's rules."""

    cls = type("_Grammar", (Rule,), dict(attrs))
    for rule in rules:
        cls.create(rule)
    return cls


def _parses(rule: Rule, source: str) -> bool:
    try:
        rule.parse_all(source)
    except ParseError:
        return False
    return True


def _strings(alphabet: str, longest: int) -> list[str]:
    return [
        "".join(chars)
        for n in range(longest + 1)
        for chars in itertools.product(alphabet, repeat=n)
    ]


def _assert_agrees(rule: Rule, sources: list[str]) -> None:
    validator = rule.validator()
    wrong = [s for s in sources if validator.is_valid(s) != _parses(rule, s)]
    assert not wrong, f"{rule.name}: validator and parser disagree on {wrong[:5]!r}"


# -- what it accepts ---------------------------------------------------------


@pytest.mark.parametrize(
    "definition",
    [
        '"a"',
        '""',
        '*"a"',
        '1*"a"',
        '2*3"a"',
        '3"a"',
        '*2"a"',
        '0"a"',
        '["a"] "b"',
        '"a" / "ab" / "abc"',
        '*"a" ["ab"]',
        '*("a" / "ab") "b"',
        '1*2("a" ["b"]) "c"',
        '*(*"a" "b")',
        "%x61-63",
        '%s"a" "B"',
        '*("a" / "") "b"',
    ],
)
def test_agrees_with_parse_all(definition: str):
    g = _grammar(f"r = {definition}")
    _assert_agrees(g("r"), _strings("abcAB", 5))


def test_follows_rule_references():
    g = _grammar(
        'r = 1*item *("," item)', 'item = word / "(" word ")"', "word = 1*%x61-62"
    )
    _assert_agrees(g("r"), _strings("ab,()", 6))


def test_definition_that_is_itself_a_rule():
    g = _grammar('inner = 1*"a"')
    g("outer").definition = g("inner")
    _assert_agrees(g("outer"), _strings("ab", 3))


def test_the_whole_string_must_match():
    validator = _grammar('r = "ab"')("r").validator()
    assert validator.is_valid("ab")
    assert not validator.is_valid("abc")
    assert not validator.is_valid("a")
    assert not validator.is_valid("")


def test_case_insensitivity_is_ascii_only():
    """`Literal` folds US-ASCII and nothing else; so must the validator.
    U+212A KELVIN SIGN lowercases to "k" under Unicode rules."""
    g = _grammar('loose = "k"', 'strict = %s"k"')
    _assert_agrees(g("loose"), ["k", "K", "K", ""])
    _assert_agrees(g("strict"), ["k", "K", "K", ""])
    assert g("loose").validator().is_valid("K")
    assert not g("loose").validator().is_valid("K")
    assert not g("strict").validator().is_valid("K")


def test_code_points_beyond_latin_1():
    g = _grammar("r = *(%x61 / %x100-10FFFF)")
    _assert_agrees(g("r"), ["", "a", "Ā", "a\U0010ffff中", "\xff", "a\xffa"])


def test_transition_cache_ignores_characters_it_was_not_built_for():
    """The per-character cache must not grow with hostile input: a rule
    admitting all of Unicode would otherwise let one request fill memory."""
    validator = _grammar("r = *%x00-10FFFF")("r").validator()
    assert validator.is_valid("".join(map(chr, range(0x80, 0x2000))))
    cached = {ch for table in validator._tables for ch in table}
    assert cached
    assert max(cached) < "Ā"


def test_bundled_rules():
    token = rfc9110.Rule("token").validator()
    assert token.is_valid("gzip")
    assert not token.is_valid("gz ip")
    assert not token.is_valid("")
    field_value = rfc9110.Rule("field-value").validator()
    assert field_value.is_valid("a" * 50_000)
    assert not field_value.is_valid("a" * 50_000 + "\n")
    credentials = rfc9110.Rule("Authorization").validator()
    assert credentials.is_valid("Bearer " + "a" * 50_000)
    assert not credentials.is_valid("Bearer " + "a" * 50_000 + "==x")
    _assert_agrees(
        rfc9110.Rule("Authorization"),
        ["Bearer aa", "Bearer aa==x", "Bearer aa=x", "Bearer", "Bearer  a=b, c=d"],
    )


def test_random_grammars_agree_with_the_parser():
    """Small grammars built at random from every construct the validator
    translates, each checked against the parser on every short string."""

    rng = random.Random(307)

    def element(depth: int, known: list[str]) -> str:
        choices = ["lit", "lit", "range", "sensitive"]
        if known:
            choices += ["ref", "ref"]
        if depth < 2:
            choices += ["group", "option", "repeat", "repeat"]
        kind = rng.choice(choices)
        if kind == "lit":
            return '"' + "".join(rng.choices("ab", k=rng.randint(0, 2))) + '"'
        if kind == "sensitive":
            return '%s"' + "".join(rng.choices("abA", k=rng.randint(1, 2))) + '"'
        if kind == "range":
            return rng.choice(["%x61-62", "%x41-61", "%x62"])
        if kind == "ref":
            return rng.choice(known)
        if kind == "group":
            return "(" + alternation(depth + 1, known) + ")"
        if kind == "option":
            return "[" + alternation(depth + 1, known) + "]"
        low, high = sorted((rng.randint(0, 2), rng.randint(0, 3)))
        bounds = rng.choice([f"{low}*{high}", f"{low}*", "*", f"{low}"])
        repeated = element(depth + 1, known)
        # `2` directly before `3*"a"` would read as `23*"a"`.
        return bounds + (f"({repeated})" if repeated[0] in "0123456789*" else repeated)

    def alternation(depth: int, known: list[str]) -> str:
        return " / ".join(
            " ".join(element(depth, known) for _ in range(rng.randint(1, 3)))
            for _ in range(rng.randint(1, 3))
        )

    sources = _strings("abA", 5)
    checked = 0
    for _ in range(150):
        names: list[str] = []
        rules = []
        for index in range(rng.randint(1, 3)):
            rules.append(f"r{index} = {alternation(0, names)}")
            names.append(f"r{index}")
        g = _grammar(*rules)
        rule = g(names[-1])
        try:
            validator = rule.validator(max_states=3000)
        except NotRegularError:
            # Random grammars over two letters are far more ambiguous than a
            # real one, and a few need automata too large to be worth building
            # here.  Which ones is not the point of this test.
            continue
        checked += 1
        wrong = [s for s in sources if validator.is_valid(s) != _parses(rule, s)]
        assert not wrong, f"{rules}: disagree on {wrong[:5]!r}"
    assert checked >= 120


# -- the object ---------------------------------------------------------------


def test_validator_is_a_snapshot():
    g = _grammar('r = "a" tail', 'tail = "b"')
    before = g("r").validator()
    with pytest.warns(GrammarWarning, match="redefines"):
        g.create('tail = "c"')
    after = g("r").validator()
    assert before.is_valid("ab")
    assert not before.is_valid("ac")
    assert after.is_valid("ac")
    assert not after.is_valid("ab")


def test_each_call_builds_a_new_validator():
    rule = _grammar('r = "a"')("r")
    assert rule.validator() is not rule.validator()


def test_validator_can_be_constructed_directly():
    rule = _grammar('r = "a"')("r")
    assert isinstance(rule.validator(), Validator)
    assert Validator(rule).is_valid("a")


# -- what it refuses ----------------------------------------------------------


def test_not_regular_error_is_a_grammar_error():
    assert issubclass(NotRegularError, GrammarError)


def test_refuses_a_recursive_rule():
    g = _grammar('r = "(" [r] ")"')
    with pytest.raises(NotRegularError, match="rule 'r' is recursive"):
        g("r").validator()


def test_refuses_recursion_reached_through_other_rules_and_names_it():
    g = _grammar('top = "x" a', 'a = "(" *b ")"', 'b = "y" / a')
    with pytest.raises(NotRegularError, match="rule 'a' is recursive"):
        g("top").validator()


def test_a_rule_used_twice_is_not_recursion():
    g = _grammar('r = a "," a', 'a = b / "x"', 'b = "y"')
    _assert_agrees(g("r"), ["x,y", "y,y", "x", "x,", "x,yy"])


def test_recursion_is_reported_as_recursion_whatever_the_limit():
    """The refusal walk runs before any construction, so a recursive rule is
    never misreported as too large."""
    with pytest.raises(NotRegularError, match="is recursive"):
        rfc9110.Rule("comment").validator(max_states=1)


def test_refuses_an_exclusion():
    g = _grammar("identifier = 1*%x61-7a", 'keyword = "if"', "statement = identifier")
    g("identifier").exclude_rule(g("keyword"))
    with pytest.raises(NotRegularError, match="rule 'identifier' has an exclusion"):
        g("identifier").validator()
    with pytest.raises(NotRegularError, match="rule 'identifier' has an exclusion"):
        g("statement").validator()
    g("identifier").exclude = None
    assert g("statement").validator().is_valid("if")


def test_refuses_grammar_wide_first_match_alternation():
    g = _grammar('r = "a" ("b" / "bc")', first_match_alternation=True)
    with pytest.raises(NotRegularError, match="rule 'r' uses first-match"):
        g("r").validator()


def test_refuses_first_match_alternation_set_on_one_rule():
    g = _grammar("outer = inner", 'inner = "b" / "bc"')
    g("inner").first_match_alternation = True
    with pytest.raises(NotRegularError, match="rule 'inner' uses first-match"):
        g("outer").validator()


def test_refuses_a_prose_value():
    g = _grammar('r = "a" <anything at all>')
    with pytest.raises(NotRegularError, match="rule 'r' contains a prose value"):
        g("r").validator()


def test_refuses_a_parser_abnf_did_not_build():
    class Custom:
        def lparse(self, source, start):  # pragma: no cover - never called
            raise ParseError(self, start)

    g = _grammar("outer = inner")
    g("inner").definition = Custom()
    with pytest.raises(NotRegularError, match="rule 'inner' contains a prose value"):
        g("outer").validator()


@pytest.mark.skipif(
    _parser._BACKEND != "python", reason="The Rust Literal rejects this itself."
)
def test_refuses_a_range_whose_ends_are_not_single_characters():
    g = _grammar()
    g("r").definition = Literal(("a", "zz"))
    with pytest.raises(NotRegularError, match="rule 'r' contains"):
        g("r").validator()


def test_refuses_an_undefined_rule():
    g = _grammar("r = missing")
    with pytest.raises(NotRegularError, match="rule 'missing' is undefined"):
        g("r").validator()
    with pytest.raises(NotRegularError, match="rule 'missing' is undefined"):
        g("missing").validator()


def test_max_states_refuses_and_says_how_to_allow_it():
    rule = rfc9110.Rule("Authorization")
    with pytest.raises(NotRegularError, match=r"more than 20 states.*max_states"):
        rule.validator(max_states=20)
    assert rule.validator(max_states=100_000).is_valid("Basic abc=")


def test_max_states_is_shared_by_everything_the_rule_reaches():
    """The limit bounds the whole build, not each sub-rule separately."""
    g = _grammar("r = a b c d", *(f'{n} = 1*8"{n}" "x"' for n in "abcd"))
    smallest = next(n for n in range(1, 500) if _builds(g("r"), n))
    assert not _builds(g("r"), smallest - 1)
    assert smallest > max(
        next(n for n in range(1, 500) if _builds(g(name), n)) for name in "abcd"
    )


def _builds(rule: Rule, max_states: int) -> bool:
    try:
        rule.validator(max_states=max_states)
    except NotRegularError:
        return False
    return True


def test_a_huge_repeat_count_is_refused_promptly():
    """`max_states` counts deterministic states, which a long run of literals
    never reaches: without a second bound this would lay out a million
    fragments first."""
    g = _grammar('r = 1000000"a"')
    with pytest.raises(NotRegularError, match="more than 10000 states"):
        g("r").validator()


def test_nesting_too_deep_to_walk_is_refused():
    parser = Literal("a")
    for _ in range(20_000):
        parser = Option(parser)
    g = _grammar()
    g("r").definition = parser
    with pytest.raises(NotRegularError, match="nested too deeply"):
        g("r").validator()
