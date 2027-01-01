"""Hold `Validator.is_valid` to the committed corpora (issue #307).

A validator claims to answer exactly as `parse_all` would.  The corpora are
the largest body of settled answers in the repository: `corpus/` and
`corpus_abnfgen/` hold strings each rule must accept, `corpus_neg/` strings it
must reject, and the sibling tests in this directory already hold the parser
to them.  Replaying the same strings through validators makes the two agree
wherever a validator can be built.

Where one cannot -- the rule is recursive, or needs more states than the
modest limit used here to keep the run short -- the case is skipped.
`test_most_corpus_rules_have_a_validator` keeps those skips from quietly
becoming the whole file.
"""

import functools
import importlib
import json
import pathlib

import pytest

from abnf import NotRegularError, Validator

HERE = pathlib.Path(__file__).parent
ACCEPTED = ("corpus", "corpus_abnfgen")
REJECTED = ("corpus_neg",)

#: Enough for nine in ten rules that convert at all, at a fraction of the
#: build time of the default.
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
def _validator(module_name: str, rule_name: str) -> Validator | None:
    module = importlib.import_module(f"abnf.grammars.{module_name}")
    try:
        return module.Rule(rule_name).validator(max_states=MAX_STATES)
    except NotRegularError:
        return None


def _validator_or_skip(module_name: str, rule_name: str) -> Validator:
    validator = _validator(module_name, rule_name)
    if validator is None:
        pytest.skip("no validator for this rule")
    return validator


@pytest.mark.parametrize(("module_name", "rule_name", "cases"), _params(ACCEPTED))
def test_validator_accepts_what_the_parser_accepts(
    module_name: str, rule_name: str, cases: list[str]
):
    validator = _validator_or_skip(module_name, rule_name)
    wrong = [src for src in cases if not validator.is_valid(src)]
    assert not wrong, f"{module_name}:{rule_name} rejected {wrong[:3]!r}"


@pytest.mark.parametrize(("module_name", "rule_name", "cases"), _params(REJECTED))
def test_validator_rejects_what_the_parser_rejects(
    module_name: str, rule_name: str, cases: list[str]
):
    validator = _validator_or_skip(module_name, rule_name)
    wrong = [src for src in cases if validator.is_valid(src)]
    assert not wrong, f"{module_name}:{rule_name} accepted {wrong[:3]!r}"


def test_most_corpus_rules_have_a_validator():
    rules = {
        (param.values[0], param.values[1]) for param in _params(ACCEPTED + REJECTED)
    }
    built = sum(_validator(*rule) is not None for rule in rules)
    assert built >= 0.7 * len(rules), f"only {built} of {len(rules)} rules converted"
