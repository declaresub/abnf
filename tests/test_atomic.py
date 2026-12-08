"""Atomic rules (issue #307): `Rule.atomic` and the `atomic` class attribute.

An atomic rule must be indistinguishable from the ordinary one in every way
but two: its node holds no structure, and it is fast.  So most tests here
build the same grammar twice, once with atomic rules and once without, and
require the two to agree on everything except the inside of an atomic node.
"""

import functools
import itertools
import typing

import pytest

import abnf.parser as _parser
from abnf import GrammarError, NotRegularError, ParseError, Rule
from abnf.grammars import rfc9110
from abnf.grammars.misc import load_grammar_rulelist, load_grammar_rules

from .random_grammars import random_grammars

_RUST = _parser._BACKEND == "rust"


def _grammar(*rules: str, atomic: tuple[str, ...] = ()) -> type[Rule]:
    cls = type("_Grammar", (Rule,), {})
    for rule in rules:
        cls.create(rule)
    for name in atomic:
        cls(name).atomic = True
    return cls


def _span(node: typing.Any) -> tuple[int, int]:
    """Where a literal node sits.  `children` is typed as nodes in general,
    which have no offset of their own."""

    return node.offset, node.length


def _shape(node, atomic: frozenset[str]):
    """A tree as nested tuples, with the inside of each atomic rule's node
    left out -- which is the one place the two grammars may differ."""

    name = getattr(node, "name", None)
    if name is None:
        return ("literal", node.value, node.offset, node.length)
    if name.casefold() in atomic:
        return (name, node.value)
    return (name, node.value, tuple(_shape(child, atomic) for child in node.children))


def _outcome(rule: Rule, source: str, atomic: frozenset[str]):
    try:
        return _shape(rule.parse_all(source), atomic)
    except ParseError as exc:
        return ("ParseError", exc.start)


def _strings(alphabet: str, longest: int) -> list[str]:
    return [
        "".join(chars)
        for n in range(longest + 1)
        for chars in itertools.product(alphabet, repeat=n)
    ]


def _assert_same(plain: Rule, atomic_rule: Rule, names, sources) -> None:
    folded = frozenset(name.casefold() for name in names)
    wrong = [
        s
        for s in sources
        if _outcome(plain, s, folded) != _outcome(atomic_rule, s, folded)
    ]
    assert not wrong, f"{plain.name}: differs on {wrong[:5]!r}"


# -- what an atomic rule produces ----------------------------------------------


def test_node_holds_the_text_and_nothing_else():
    g = _grammar("word = 1*letter", "letter = %x61-7a", atomic=("word",))
    node = g("word").parse_all("abc")
    assert node.name == "word"
    assert node.value == "abc"
    (child,) = node.children
    assert (child.value, *_span(child)) == ("abc", 0, 3)
    assert child.children == []


def test_offsets_are_those_of_the_source():
    g = _grammar('pair = word "=" word', "word = 1*%x61-7a", atomic=("word",))
    node = g("pair").parse_all("ab=cde")
    first, _, second = node.children
    assert _span(first.children[0]) == (0, 2)
    assert _span(second.children[0]) == (3, 3)


def test_parse_reports_the_longest_match_and_where_it_ended():
    g = _grammar("word = 1*%x61-7a", atomic=("word",))
    node, end = g("word").parse("abc def", 0)
    assert (node.value, end) == ("abc", 3)
    node, end = g("word").parse("abc def", 4)
    assert (node.value, end) == ("def", 7)


def test_enclosing_rule_can_still_take_a_shorter_match():
    """`word` would take all of "aaa", leaving nothing for the literal.  An
    atomic rule reports every place it could end, so the parse still works."""
    rules = ('r = word "a"', 'word = 1*"a"')
    plain, atomic = _grammar(*rules), _grammar(*rules, atomic=("word",))
    assert atomic("r").parse_all("aaa").value == "aaa"
    _assert_same(plain("r"), atomic("r"), ["word"], _strings("ab", 5))


def test_empty_match_is_reported():
    rules = ('r = word "b"', 'word = *"a"')
    plain, atomic = _grammar(*rules), _grammar(*rules, atomic=("word",))
    assert atomic("r").parse_all("b").value == "b"
    _assert_same(plain("r"), atomic("r"), ["word"], _strings("ab", 4))


@pytest.mark.parametrize(
    ("rules", "names"),
    [
        (('r = *(item ",") item', "item = 1*%x61-62"), ["item"]),
        (('r = "(" inner ")"', 'inner = *("a" / "ab") ["b"]'), ["inner"]),
        (("r = a b", 'a = *"a" ["ab"]', 'b = *"b" "a"'), ["a", "b"]),
        (("r = 1*3word", 'word = 1*2"a" ["b"]'), ["word"]),
        (('r = outer "a"', "outer = inner inner", 'inner = *"a"'), ["outer"]),
        (('r = outer "a"', "outer = inner inner", 'inner = *"a"'), ["inner"]),
        (("r = word", 'word = %s"aB" / "ab"'), ["word"]),
        (("r = whole", 'whole = "a" *"b"'), ["r", "whole"]),
    ],
)
def test_agrees_with_the_ordinary_parser(rules, names):
    plain, atomic = _grammar(*rules), _grammar(*rules, atomic=tuple(names))
    _assert_same(plain("r"), atomic("r"), names, _strings("abAB,()", 5))


def test_random_grammars_agree_with_the_ordinary_parser():
    """The grammars `test_validator` uses, each built twice.  Every rule that
    can be atomic takes its turn, alone and all together."""

    sources = _strings("abA", 5)
    compared = 0
    for rules in random_grammars(seed=3070, count=60):
        names = [rule.split(" = ")[0] for rule in rules]
        plain = _grammar(*rules)
        for chosen in [*([name] for name in names), names]:
            try:
                atomic = _grammar(*rules, atomic=tuple(chosen))
            except NotRegularError:
                continue
            compared += 1
            folded = frozenset(chosen)
            wrong = [
                s
                for s in sources
                if _outcome(plain(names[-1]), s, folded)
                != _outcome(atomic(names[-1]), s, folded)
            ]
            assert not wrong, f"{rules} atomic={chosen}: differs on {wrong[:5]!r}"
    assert compared >= 120


def test_time_is_linear_in_the_length_of_the_match():
    """Not a benchmark: 200,000 characters of `token` would take minutes
    through the ordinary parser, so finishing at all is the assertion."""
    g = _grammar("token = 1*%x61-7a", atomic=("token",))
    assert g("token").parse_all("a" * 200_000).value == "a" * 200_000


# -- switching it on and off ---------------------------------------------------


def test_flag_reads_back_and_can_be_cleared():
    g = _grammar("word = 1*letter", "letter = %x61-7a")
    word = g("word")
    assert word.atomic is False
    word.atomic = True
    assert word.atomic is True
    assert len(word.parse_all("abc").children) == 1
    word.atomic = False
    assert word.atomic is False
    assert [child.name for child in word.parse_all("abc").children] == ["letter"] * 3


def test_flag_must_be_a_bool():
    word = _grammar("word = 1*%x61-7a")("word")
    with pytest.raises(TypeError, match="True or False"):
        word.atomic = "yes"
    assert word.atomic is False


def test_definition_is_left_in_place():
    g = _grammar("word = 1*%x61-7a")
    word = g("word")
    definition = word.definition
    word.atomic = True
    assert word.definition is definition


def test_validator_still_works_through_an_atomic_rule():
    g = _grammar('r = word "!"', "word = 1*%x61-7a", atomic=("word",))
    assert g("r").validator().is_valid("abc!")
    assert g("word").validator().is_valid("abc")


def test_a_new_definition_rebuilds_the_automaton():
    g = _grammar('word = 1*"a"', atomic=("word",))
    word = g("word")
    assert word.parse_all("aa").value == "aa"
    with pytest.warns(Warning, match="redefines"):
        g.create('word = 1*"b"')
    assert word.atomic is True
    assert word.parse_all("bb").value == "bb"
    with pytest.raises(ParseError):
        word.parse_all("aa")


def test_an_incremental_alternative_rebuilds_the_automaton():
    g = _grammar('word = 1*"a"', atomic=("word",))
    g.create('word =/ 1*"b"')
    assert g("word").parse_all("bb").value == "bb"
    assert g("word").parse_all("aa").value == "aa"
    assert len(g("word").parse_all("aa").children) == 1


def test_a_definition_that_cannot_be_atomic_is_refused_when_assigned():
    g = _grammar('word = 1*"a"', atomic=("word",))
    with (
        pytest.raises(NotRegularError, match="rule 'word' is recursive"),
        pytest.warns(Warning, match="redefines"),
    ):
        g.create('word = "(" [word] ")"')


def test_change_to_a_referenced_rule_is_not_followed():
    """Documented: the automaton is a snapshot of everything beneath the rule."""
    g = _grammar("word = 1*letter", 'letter = "a"', atomic=("word",))
    with pytest.warns(Warning, match="redefines"):
        g.create('letter = "b"')
    assert g("word").parse_all("aa").value == "aa"
    g("word").atomic = True
    assert g("word").parse_all("bb").value == "bb"


# -- what cannot be atomic -----------------------------------------------------


def test_recursive_rule_is_refused_and_left_as_it_was():
    g = _grammar('nest = "(" [nest] ")"')
    with pytest.raises(NotRegularError, match="rule 'nest' is recursive"):
        g("nest").atomic = True
    assert g("nest").atomic is False
    assert g("nest").parse_all("(())").value == "(())"


def test_undefined_rule_is_refused():
    g = _grammar("r = missing")
    with pytest.raises(NotRegularError, match="rule 'missing' is undefined"):
        g("r").atomic = True


def test_exclusion_on_a_referenced_rule_is_refused():
    g = _grammar("outer = inner", "inner = 1*%x61-7a", 'keyword = "if"')
    g("inner").exclude_rule(g("keyword"))
    with pytest.raises(NotRegularError, match="rule 'inner' has an exclusion"):
        g("outer").atomic = True


def test_exclusion_on_the_atomic_rule_itself_still_applies():
    rules = ('r = identifier "("', "identifier = 1*%x61-7a", 'keyword = "if"')
    plain, atomic = _grammar(*rules), _grammar(*rules)
    for g in (plain, atomic):
        g("identifier").exclude_rule(g("keyword"))
    atomic("identifier").atomic = True
    assert atomic("identifier").parse_all("iffy").value == "iffy"
    with pytest.raises(ParseError):
        atomic("identifier").parse_all("if")
    _assert_same(
        plain("r"), atomic("r"), ["identifier"], ["if(", "iffy(", "i(", "(", "if"]
    )


def test_exclusion_added_after_the_flag_still_applies():
    g = _grammar("identifier = 1*%x61-7a", 'keyword = "if"', atomic=("identifier",))
    g("identifier").exclude_rule(g("keyword"))
    with pytest.raises(ParseError):
        g("identifier").parse_all("if")
    assert g("identifier").parse_all("of").value == "of"


# -- the class attribute -------------------------------------------------------


def test_class_attribute_with_a_rule_list_grammar():
    @load_grammar_rules()
    class Grammar(Rule):
        grammar = ['pair = word "=" word', "word = 1*letter", "letter = %x61-7a"]
        atomic = ["word"]

    assert Grammar.atomic == ("word",)
    assert Grammar("word").atomic is True
    assert Grammar("pair").atomic is False
    node = Grammar("pair").parse_all("ab=cd")
    assert [len(child.children) for child in node.children] == [1, 0, 1]


def test_class_attribute_with_a_rulelist_grammar():
    @load_grammar_rulelist()
    class Grammar(Rule):
        grammar = """
pair = word "=" word
word = 1*letter
letter = %x61-7a
"""
        atomic = ("WORD",)

    assert Grammar("word").atomic is True


def test_class_without_the_attribute_declares_nothing():
    assert Rule.atomic == ()
    assert rfc9110.Rule.atomic == ()


def test_per_rule_flag_works_on_a_class_that_declared_a_list():
    @load_grammar_rules()
    class Grammar(Rule):
        grammar = ["a = 1*%x61", "b = 1*%x62"]
        atomic = ["a"]

    assert Grammar("b").atomic is False
    Grammar("b").atomic = True
    assert Grammar("b").atomic is True
    Grammar("a").atomic = False
    assert Grammar("a").atomic is False


@pytest.mark.parametrize("value", ["word", [1], [b"word"]])
def test_class_attribute_must_be_a_list_of_names(value):
    with pytest.raises(TypeError, match="list of rule names"):
        type("Grammar", (Rule,), {"atomic": value})


def test_class_attribute_cannot_be_assigned_afterwards():
    class Grammar(Rule):
        pass

    with pytest.raises(AttributeError, match="cannot be assigned on a grammar class"):
        Grammar.atomic = ["word"]


def test_unknown_name_is_an_error_at_class_definition():
    with pytest.raises(GrammarError, match='atomic lists "wrod"'):

        @load_grammar_rules()
        class Grammar(Rule):
            grammar = ["word = 1*%x61-7a"]
            atomic = ["wrod"]


def test_core_rule_cannot_be_listed():
    """`DIGIT` belongs to the base class every grammar shares.  Listing it
    would change it for all of them, so it is not found."""
    with pytest.raises(GrammarError, match='atomic lists "DIGIT"'):

        @load_grammar_rules()
        class Grammar(Rule):
            grammar = ["number = 1*DIGIT"]
            atomic = ["DIGIT"]

    assert Rule("DIGIT").atomic is False


def test_unsuitable_rule_is_an_error_at_class_definition():
    with pytest.raises(NotRegularError, match="rule 'nest' is recursive"):

        @load_grammar_rules()
        class Grammar(Rule):
            grammar = ['nest = "(" [nest] ")"']
            atomic = ["nest"]


# -- a variant of a bundled grammar --------------------------------------------

ATOMIC_9110 = ["token", "opaque-tag", "quoted-string", "uri-host", "port"]


@functools.cache
def _variant() -> type[Rule]:
    """RFC 9110 rebuilt from its own text and imports, with atomic rules --
    what a user's variant module does at import.  Built on first use, so
    that collecting this file costs nothing."""

    @load_grammar_rulelist(list(rfc9110.Rule.imported_rules))
    class Variant(Rule):
        grammar = rfc9110.Rule.grammar
        atomic = ATOMIC_9110

    return Variant


def test_imported_rules_is_public_and_records_the_import_list():
    names = [name for name, _ in rfc9110.Rule.imported_rules]
    assert "uri-host" in names
    assert "port" in names
    assert Rule.imported_rules == ()


def test_variant_leaves_the_bundled_grammar_alone():
    assert all(_variant()(name).atomic for name in ATOMIC_9110)
    assert not any(rfc9110.Rule(name).atomic for name in ATOMIC_9110)
    assert len(rfc9110.Rule("token").parse_all("gzip").children) == 4


def test_variant_trees_keep_what_an_application_reads():
    etag = _variant()("ETag").parse_all('W/"xyzzy"')
    (entity_tag,) = etag.children
    weak, opaque = entity_tag.children
    assert (weak.name, weak.value) == ("weak", "W/")
    assert (opaque.name, opaque.value) == ("opaque-tag", '"xyzzy"')
    assert len(opaque.children) == 1

    host = _variant()("Host").parse_all("example.com:8080")
    assert [(c.value, len(c.children)) for c in host.children] == [
        ("example.com", 1),
        (":", 0),
        ("8080", 1),
    ]


@pytest.mark.parametrize(
    ("rule", "sources"),
    [
        ("ETag", ['"xyzzy"', 'W/"xyzzy"', '""', '"a', 'w/"a"', '"a"b']),
        ("Host", ["example.com", "example.com:8080", "[::1]:443", "a b", ":80", ""]),
        (
            "Content-Type",
            ["text/html", "text/html; charset=utf-8", 'a/b;c="d e"', "text", "a/b;"],
        ),
        ("Accept", ["text/html, application/xml;q=0.9, */*;q=0.8", "", "a/b;q=2"]),
        ("Connection", ["keep-alive, Upgrade", "close", "a b", ","]),
        (
            "Authorization",
            ["Basic abc==", 'Digest a=b, c="d"', "Bearer a.b-c", "Basic a==b"],
        ),
        ("User-Agent", ["curl/8.0 (x86; y) lib/1", "a/b (c (d))", "(x)"]),
        ("Via", ["1.1 foo, HTTP/2 bar (c)", "1.1"]),
    ],
)
def test_variant_agrees_with_the_bundled_grammar(rule, sources):
    _assert_same(rfc9110.Rule(rule), _variant()(rule), ATOMIC_9110, sources)


def test_variant_parses_long_values_quickly():
    """Again not a benchmark: each of these takes the bundled grammar seconds."""
    long = "a" * 20_000
    assert _variant()("ETag").parse_all(f'"{long}"').value == f'"{long}"'
    assert _variant()("token").parse_all(long).value == long
    with pytest.raises(ParseError):
        _variant()("ETag").parse_all(f'"{long}')


def test_atomic_parser_describes_itself():
    g = _grammar("word = 1*%x61-7a", atomic=("word",))
    assert str(g("word")._atomic_parser) == "Atomic('word')"


# -- inside another rule -------------------------------------------------------
#
# Under the Rust backend a nested reference never returns to Python, so the
# engine carries its own copy of the switch.  These pin down that the two
# copies move together.


def _nested() -> type[Rule]:
    return _grammar("pair = word %x3d word", "word = 1*letter", "letter = %x61-7a")


def _word_children(grammar: type[Rule]) -> list[int]:
    pair = grammar("pair").parse_all("ab=cd")
    return [len(child.children) for child in pair.children if child.name == "word"]


def test_reference_from_another_rule_is_atomic_too():
    g = _nested()
    assert _word_children(g) == [2, 2]
    g("word").atomic = True
    assert _word_children(g) == [1, 1]
    pair = g("pair").parse_all("ab=cd")
    literal = pair.children[2].children[0]
    assert (literal.value, *_span(literal)) == ("cd", 3, 2)


def test_clearing_the_flag_reaches_references_too():
    g = _nested()
    g("word").atomic = True
    g("word").atomic = False
    assert _word_children(g) == [2, 2]


def test_new_definition_reaches_references_too():
    g = _nested()
    g("word").atomic = True
    with pytest.warns(Warning, match="redefines"):
        g.create("word = 1*%x30-39")
    assert g("pair").parse_all("12=34").value == "12=34"
    with pytest.raises(ParseError):
        g("pair").parse_all("ab=cd")


def test_exclusion_on_a_referenced_atomic_rule_still_applies():
    g = _grammar(
        "pair = word %x3d word", "word = 1*%x61-7a", 'keyword = "if"', atomic=("word",)
    )
    g("word").exclude_rule(g("keyword"))
    assert g("pair").parse_all("a=b").value == "a=b"
    with pytest.raises(ParseError):
        g("pair").parse_all("a=if")


def test_parse_error_offset_is_the_same_inside_another_rule():
    plain, atomic = _nested(), _nested()
    atomic("word").atomic = True
    for source in ("", "=", "ab", "ab=", "ab=1", "1=ab", "ab=cd!", "ab==cd"):
        assert _outcome(plain("pair"), source, frozenset({"word"})) == _outcome(
            atomic("pair"), source, frozenset({"word"})
        ), source


@pytest.mark.parametrize(
    "text",
    [
        "\u00e9",
        "\u0100",
        "\u4e2d\u6587",
        "\U0001f600",
        "\ud800",
        "a\udfffb",
        "\U0010ffff",
    ],
)
def test_characters_beyond_latin_1(text):
    """Code points above U+00FF take a different path through the automaton
    on both backends; lone surrogates are code points like any other."""

    rules = ("pair = word %x3d word", "word = 1*(%x61-7a / %xe9-10ffff)")
    plain, atomic = _grammar(*rules), _grammar(*rules, atomic=("word",))
    source = f"{text}={text}a"
    node = atomic("pair").parse_all(source)
    assert node.value == source
    assert _outcome(plain("pair"), source, frozenset({"word"})) == _outcome(
        atomic("pair"), source, frozenset({"word"})
    )
    with pytest.raises(ParseError):
        atomic("pair").parse_all(f"{text}\u00e8={text}")


def test_threads_can_share_an_atomic_rule():
    import concurrent.futures

    g = _nested()
    g("word").atomic = True
    sources = [f"{'a' * n}={'b' * n}" for n in range(1, 200)]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        values = list(pool.map(lambda s: g("pair").parse_all(s).value, sources * 4))
    assert values == sources * 4


@pytest.mark.skipif(not _RUST, reason="Rust backend only.")
def test_engine_refuses_malformed_tables():
    """The tables cross a language boundary, so the engine checks them
    instead of trusting them."""

    atomic = _parser._backend.Atomic
    assert atomic("ok", [0, 0x61, 0x62, 0x110000], [[-1, 0, -1]], [True]).states == 1
    for bounds, trans, accept in (
        ([1, 0x110000], [[0]], [True]),  # does not begin at 0
        ([0, 5, 5, 0x110000], [[0, 0, 0]], [True]),  # not ascending
        ([0, 0x110000], [], []),  # no states
        ([0, 0x110000], [[0]], []),  # accept too short
        ([0, 0x110000], [[0, 0]], [True]),  # row too long
        ([0, 0x110000], [[1]], [True]),  # no such state
    ):
        with pytest.raises(ValueError):
            atomic("bad", bounds, trans, accept)
