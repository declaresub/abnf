"""Hold atomic rules to the committed corpora (issue #307).

For each bundled grammar this builds a variant the way a user would -- the
module's own grammar text and import list, loaded into a new class -- and
makes about half of its convertible rules atomic.  Every corpus string must
then get the answer the corpus records: accepted and reproduced whole from
`corpus/` and `corpus_abnfgen/`, rejected from `corpus_neg/`.

Half, chosen by a hash of the rule's name, so that atomic and ordinary rules
are mixed at every level: an atomic rule inside an ordinary one exercises the
reporting of every possible end, and an ordinary rule above an atomic one
exercises the flat node.  Making everything atomic would test little beyond
what `test_validator_corpus.py` already does.
"""

import functools
import importlib
import json
import pathlib
import zlib

import pytest

from abnf import NotRegularError, ParseError, Rule
from abnf.grammars.misc import load_grammar_rulelist, load_grammar_rules
from abnf.validator import _atomic_parser

HERE = pathlib.Path(__file__).parent
ACCEPTED = ("corpus", "corpus_abnfgen")
REJECTED = ("corpus_neg",)
MAX_STATES = 2000


def _params(directories: tuple[str, ...]) -> list:
    params = []
    for directory in directories:
        for path in sorted((HERE / directory).glob("*.json")):
            corpus: dict[str, list[str]] = json.loads(path.read_text(encoding="utf-8"))
            for rule_name, cases in corpus.items():
                params.append(
                    pytest.param(
                        path.stem,
                        rule_name,
                        cases,
                        id=f"{directory}:{path.stem}:{rule_name}",
                    )
                )
    return params


@functools.cache
def _variant(module_name: str) -> tuple[type[Rule], int]:
    """The module's grammar in a new class, with half its convertible rules
    atomic; and how many that turned out to be."""

    source = importlib.import_module(f"abnf.grammars.{module_name}").Rule
    load = (
        load_grammar_rulelist if isinstance(source.grammar, str) else load_grammar_rules
    )
    variant = load(list(source.imported_rules))(
        type("Rule", (Rule,), {"grammar": source.grammar})
    )
    made = 0
    for rule in variant.rules():
        if (variant, rule.name.casefold()) not in variant._obj_map:
            continue  # a core rule, shared with every other grammar
        if zlib.crc32(rule.name.casefold().encode()) % 2:
            continue
        # What `rule.atomic = True` does, with a smaller state limit so the
        # few enormous rules are passed over quickly.
        try:
            parser = _atomic_parser(rule, MAX_STATES)
        except NotRegularError:
            continue
        rule._atomic_parser = parser
        if Rule._set_atomic_hook is not None:
            Rule._set_atomic_hook(rule, parser)
        made += 1
    return variant, made


@pytest.mark.parametrize(("module_name", "rule_name", "cases"), _params(ACCEPTED))
def test_atomic_variant_accepts_the_corpus(
    module_name: str, rule_name: str, cases: list[str]
):
    rule = _variant(module_name)[0](rule_name)
    for src in cases:
        node = rule.parse_all(src)
        assert node.value == src, (
            f"{module_name}:{rule_name} did not round-trip: {src!r} -> {node.value!r}"
        )


@pytest.mark.parametrize(("module_name", "rule_name", "cases"), _params(REJECTED))
def test_atomic_variant_rejects_the_negative_corpus(
    module_name: str, rule_name: str, cases: list[str]
):
    rule = _variant(module_name)[0](rule_name)
    for src in cases:
        with pytest.raises(ParseError):
            rule.parse_all(src)


def test_variants_really_have_atomic_rules():
    modules = sorted({param.values[0] for param in _params(ACCEPTED + REJECTED)})
    counts = {name: _variant(name)[1] for name in modules}
    assert sum(counts.values()) >= 300, counts
    assert all(counts.values()), f"no atomic rules in: {counts}"
