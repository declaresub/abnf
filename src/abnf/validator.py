"""Validate a string against a rule without building a parse tree.

`Rule.validator` turns a rule into a finite automaton and wraps it in a
`Validator`, whose `is_valid` reads its input once, left to right, and keeps
nothing but the current state.  The time taken is proportional to the length
of the input whatever the grammar looks like, where `Rule.parse_all` can take
quadratic time or worse on rules as plain as `1*tchar`
(https://github.com/declaresub/abnf/issues/307).

Not every rule can be turned into an automaton.  `Rule.validator` raises
`NotRegularError` for one that cannot, and says why.

How the automaton is built
--------------------------

1. A first walk over everything the rule reaches refuses what cannot be
   translated: recursion, an exclusion, first-match alternation, a prose value.
   It runs before any construction so that the reason given is the real one,
   not "too large" from an attempt that should never have started.
2. Each combinator becomes a fragment of a nondeterministic automaton
   (Thompson's construction).
3. Each referenced rule, and each group under a repetition, is made
   deterministic and minimized once, then spliced in wherever it is used.
   Building the whole rule as one automaton and shrinking it at the end gives
   the same result but does far more work on the way: a rule referenced forty
   times is expanded forty times.

The walk reads the combinators' children, so it works on either backend.
Under the Rust backend a rule referenced inside a combinator comes back as a
`RuleRef`, not as the `Rule` that was passed in; `rule_ref` gives the
`RuleRef` for a `Rule`, so both spellings of one rule are the same key.
"""

from __future__ import annotations

import bisect
import itertools
import typing
from collections import deque

from abnf import parser as _parser
from abnf.parser import (
    Alternation,
    Concatenation,
    GrammarError,
    Literal,
    LiteralNode,
    Match,
    Matches,
    Option,
    ParseError,
    Parser,
    Repeat,
    Repetition,
    Rule,
)

__all__ = ["NotRegularError", "Validator"]


def _same_rule(rule: Rule) -> typing.Any:
    return rule


_RuleRef: typing.Any = Rule
_rule_key: typing.Callable[[Rule], typing.Any] = _same_rule

if _parser._BACKEND == "rust":
    _RuleRef = _parser._backend.RuleRef
    _rule_key = _parser._backend.rule_ref

#: What a repetition copies as it stands: a literal is already as small as it
#: gets, and a rule is shrunk once wherever it is used.
_NOT_WORTH_SHRINKING: tuple[type, ...] = (Literal, Rule, _RuleRef)


#: One past the largest code point.
_END = 0x110000

#: Transitions are cached per character only below this code point.  The cache
#: exists to skip a binary search on the characters a grammar is actually about;
#: caching every character seen would let hostile input grow it to the size of
#: Unicode times the number of states.
_CACHED_BELOW = "\u0100"

#: Nondeterministic states allowed per unit of `max_states`.  The limit proper
#: counts deterministic states, which a rule such as `100000000DIGIT` never
#: gets as far as creating: it would exhaust memory laying out the fragments
#: first.  No bundled rule that converts comes near this ratio.
_NFA_STATES_PER_STATE = 16

_Ranges = list[tuple[int, int]]  # inclusive code-point ranges
_Fragment = tuple[int, int]  # entry state, exit state


class NotRegularError(GrammarError):
    """Raised by `Rule.validator` for a rule it cannot build a validator for.

    The message names the reason, which is one of:

    * the rule, or one it refers to, is recursive;
    * it has an exclusion (`Rule.exclude`);
    * it uses first-match alternation;
    * it contains a prose value, or a parser `abnf` did not build;
    * it is undefined;
    * the automaton would need more states than ``max_states`` allows.

    The test is conservative.  A recursive rule can still describe a regular
    language -- ``a = "x" [a]`` is just ``1*"x"`` -- but whether an arbitrary
    one does is undecidable, so every recursive rule is refused.

    A subclass of `GrammarError`: the rule is what is unsuitable, not any input.
    """


class _Nfa:
    __slots__ = ("arcs", "eps", "limit")

    def __init__(self, limit: int) -> None:
        self.eps: list[list[int]] = []
        self.arcs: list[list[tuple[_Ranges, int]]] = []
        self.limit = limit

    def state(self) -> int:
        if len(self.eps) >= self.limit:
            raise _TooLarge
        self.eps.append([])
        self.arcs.append([])
        return len(self.eps) - 1


class _TooLarge(Exception):
    pass


class _Dfa:
    """Deterministic automaton over *atoms*: the maximal code-point intervals
    on which no transition changes.  Atom ``i`` is ``bounds[i]`` up to but not
    including ``bounds[i + 1]``.  State 0 is the start; -1 means no transition."""

    __slots__ = ("accept", "bounds", "trans")

    def __init__(self, bounds: list[int], trans: list[list[int]], accept: list[bool]):
        self.bounds = bounds
        self.trans = trans
        self.accept = accept


def _determinize(nfa: _Nfa, start: int, accept: int, limit: int) -> tuple[_Dfa, int]:
    """Subset construction, then minimization.  Returns the automaton and the
    number of states the construction created before equivalent ones were
    merged, which is what `max_states` budgets."""

    cuts = {0, _END}
    for arcs in nfa.arcs:
        for ranges, _ in arcs:
            for lo, hi in ranges:
                cuts.add(lo)
                cuts.add(hi + 1)
    bounds = sorted(cuts)
    natoms = len(bounds) - 1

    closures: dict[int, frozenset[int]] = {}

    def closure_of(state: int) -> frozenset[int]:
        found = closures.get(state)
        if found is None:
            todo, seen = [state], {state}
            while todo:
                for target in nfa.eps[todo.pop()]:
                    if target not in seen:
                        seen.add(target)
                        todo.append(target)
            found = closures[state] = frozenset(seen)
        return found

    def closure(states: typing.Iterable[int]) -> frozenset[int]:
        out: set[int] = set()
        for state in states:
            out |= closure_of(state)
        return frozenset(out)

    # Per nondeterministic state: atom index -> targets.
    atom_arcs: list[dict[int, list[int]]] = []
    for arcs in nfa.arcs:
        by_atom: dict[int, list[int]] = {}
        for ranges, target in arcs:
            for lo, hi in ranges:
                first = bisect.bisect_left(bounds, lo)
                last = bisect.bisect_left(bounds, hi + 1)
                for atom in range(first, last):
                    by_atom.setdefault(atom, []).append(target)
        atom_arcs.append(by_atom)

    initial = closure((start,))
    ids = {initial: 0}
    trans: list[list[int]] = []
    accepting: list[bool] = []
    queue = deque([initial])
    while queue:
        current = queue.popleft()
        row = [-1] * natoms
        moves: dict[int, set[int]] = {}
        for state in current:
            for atom, targets in atom_arcs[state].items():
                moves.setdefault(atom, set()).update(targets)
        for atom, targets in moves.items():
            following = closure(targets)
            found = ids.get(following)
            if found is None:
                if len(ids) >= limit:
                    raise _TooLarge
                found = ids[following] = len(ids)
                queue.append(following)
            row[atom] = found
        trans.append(row)
        accepting.append(accept in current)
    return _minimize(bounds, trans, accepting), len(trans)


def _minimize(bounds: list[int], trans: list[list[int]], accept: list[bool]) -> _Dfa:
    """Merge states no input can tell apart (Moore's partition refinement).
    The missing transition, -1, is a block of its own throughout."""

    block = [int(a) for a in accept]
    count = len(set(block))
    while True:
        signatures: dict[tuple[int, tuple[int, ...]], int] = {}
        block = [
            signatures.setdefault(
                (block[state], tuple(-1 if t < 0 else block[t] for t in row)),
                len(signatures),
            )
            for state, row in enumerate(trans)
        ]
        if len(signatures) == count:
            break
        count = len(signatures)
    # Blocks are numbered in order of first appearance, so the start state's
    # block is 0.
    merged: list[list[int]] = [[] for _ in range(count)]
    merged_accept = [False] * count
    for state, row in enumerate(trans):
        merged[block[state]] = [-1 if t < 0 else block[t] for t in row]
        merged_accept[block[state]] = accept[state]
    return _Dfa(bounds, merged, merged_accept)


def _check(rule: Rule, *, own_exclusion_allowed: bool = False) -> None:
    """Raise `NotRegularError` if anything `rule` reaches cannot be translated.

    `own_exclusion_allowed` passes an exclusion on `rule` itself, for a
    caller that applies it separately.  One on a rule it refers to is still
    refused."""

    done: set[typing.Any] = set()

    def visit_rule(p: typing.Any, path: tuple[typing.Any, ...]) -> None:
        key = _rule_key(p) if isinstance(p, Rule) else p
        if key in done:
            return
        if key in path:
            msg = f"rule {key.name!r} is recursive"
            raise NotRegularError(msg)
        if key.exclude is not None and (path or not own_exclusion_allowed):
            msg = f"rule {key.name!r} has an exclusion"
            raise NotRegularError(msg)
        # A Python `Rule` that was never defined has no attribute to read; a
        # `RuleRef` reports the same thing as `None`.
        definition = getattr(key, "definition", None)
        if definition is None:
            msg = f"rule {key.name!r} is undefined"
            raise NotRegularError(msg)
        visit(definition, key, (*path, key))
        done.add(key)

    def visit(p: typing.Any, owner: typing.Any, path: tuple[typing.Any, ...]) -> None:
        match p:
            case Rule() | _RuleRef():
                visit_rule(p, path)
            case Alternation(first_match=True):
                msg = f"rule {owner.name!r} uses first-match alternation"
                raise NotRegularError(msg)
            case Alternation(parsers=children) | Concatenation(parsers=children):
                for child in children:
                    visit(child, owner, path)
            case Option(alternation=child) | Repetition(element=child):
                visit(child, owner, path)
            case Literal(value=str()):
                pass
            case Literal(value=(str(lo), str(hi))) if len(lo) == len(hi) == 1:
                pass
            case _:
                # `Prose`, a parser the caller wrote, or a range whose ends
                # are not single characters.  The Rust backend presents the
                # first two identically, so they share a message.
                msg = (
                    f"rule {owner.name!r} contains a prose value or a parser "
                    "abnf did not build"
                )
                raise NotRegularError(msg)

    visit_rule(rule, ())


class _Builder:
    """Translates rules `_check` has passed.  It therefore handles only what
    `_check` lets through, and trusts that references do not loop."""

    def __init__(self, max_states: int):
        self.remaining = max_states
        self.nfa_limit = max_states * _NFA_STATES_PER_STATE
        self.rules: dict[typing.Any, _Dfa] = {}

    def rule(self, p: typing.Any) -> _Dfa:
        key = _rule_key(p) if isinstance(p, Rule) else p
        found = self.rules.get(key)
        if found is None:
            found = self.rules[key] = self.shrink(key.definition)
        return found

    def shrink(self, p: typing.Any) -> _Dfa:
        """The minimal automaton for one parser, charged to the budget."""

        nfa = _Nfa(self.nfa_limit)
        start, accept = self.fragment(nfa, p)
        dfa, created = _determinize(nfa, start, accept, self.remaining)
        self.remaining -= created
        return dfa

    @staticmethod
    def chars(nfa: _Nfa, ranges: _Ranges) -> _Fragment:
        start, end = nfa.state(), nfa.state()
        nfa.arcs[start].append((ranges, end))
        return start, end

    @staticmethod
    def sequence(nfa: _Nfa, fragments: list[_Fragment]) -> _Fragment:
        if not fragments:
            state = nfa.state()
            return state, state
        for (_, end), (start, _) in itertools.pairwise(fragments):
            nfa.eps[end].append(start)
        return fragments[0][0], fragments[-1][1]

    @staticmethod
    def embed(nfa: _Nfa, dfa: _Dfa) -> _Fragment:
        """Splice a finished automaton into `nfa` as a fragment."""

        base = len(nfa.eps)
        for _ in dfa.trans:
            nfa.state()
        end = nfa.state()
        for state, row in enumerate(dfa.trans):
            if dfa.accept[state]:
                nfa.eps[base + state].append(end)
            by_target: dict[int, _Ranges] = {}
            for atom, target in enumerate(row):
                if target < 0:
                    continue
                ranges = by_target.setdefault(target, [])
                lo, hi = dfa.bounds[atom], dfa.bounds[atom + 1] - 1
                if ranges and ranges[-1][1] + 1 == lo:
                    ranges[-1] = (ranges[-1][0], hi)
                else:
                    ranges.append((lo, hi))
            for target, ranges in by_target.items():
                nfa.arcs[base + state].append((ranges, base + target))
        return base, end

    def fragment(self, nfa: _Nfa, p: typing.Any) -> _Fragment:
        match p:
            case Rule() | _RuleRef():
                return self.embed(nfa, self.rule(p))
            case Alternation(parsers=alternatives):
                start, end = nfa.state(), nfa.state()
                for alternative in alternatives:
                    a, b = self.fragment(nfa, alternative)
                    nfa.eps[start].append(a)
                    nfa.eps[b].append(end)
                return start, end
            case Concatenation(parsers=parts):
                return self.sequence(nfa, [self.fragment(nfa, part) for part in parts])
            case Option(alternation=inner):
                a, b = self.fragment(nfa, inner)
                start, end = nfa.state(), nfa.state()
                nfa.eps[start] += [a, end]
                nfa.eps[b].append(end)
                return start, end
            case Repetition(repeat=Repeat(min=least, max=most), element=element):
                return self.repetition(nfa, least, most, element)
            case Literal(value=(str(lo), str(hi))):
                return self.chars(nfa, [(ord(lo), ord(hi))])
            case _:
                return self.text(nfa, p.value, p.case_sensitive)

    def repetition(
        self, nfa: _Nfa, least: int, most: int | None, element: typing.Any
    ) -> _Fragment:
        copies = least + (1 if most is None else most - least)
        if copies > 1 and not isinstance(element, _NOT_WORTH_SHRINKING):
            # Shrink the repeated group once and copy the small result.
            shrunk = self.shrink(element)

            def copy() -> _Fragment:
                return self.embed(nfa, shrunk)
        else:

            def copy() -> _Fragment:
                return self.fragment(nfa, element)

        fragments = [copy() for _ in range(least)]
        if most is None:
            a, b = copy()
            start, end = nfa.state(), nfa.state()
            nfa.eps[start] += [a, end]
            nfa.eps[b] += [a, end]
            return self.sequence(nfa, [*fragments, (start, end)])
        end = nfa.state()
        for _ in range(most - least):
            a, b = copy()
            start = nfa.state()
            nfa.eps[start] += [a, end]
            fragments.append((start, b))
        return self.sequence(nfa, [*fragments, (end, end)])

    def text(self, nfa: _Nfa, value: str, case_sensitive: bool) -> _Fragment:
        fragments: list[_Fragment] = []
        for ch in value:
            # Case-insensitivity covers US-ASCII letters and nothing else,
            # as it does in `Literal`.
            if not case_sensitive and ch.isascii() and ch.isalpha():
                upper, lower = ord(ch.upper()), ord(ch.lower())
                fragments.append(self.chars(nfa, [(upper, upper), (lower, lower)]))
            else:
                fragments.append(self.chars(nfa, [(ord(ch), ord(ch))]))
        return self.sequence(nfa, fragments)


class _Automaton:
    """A finished automaton and the per-character cache that makes running it
    cheap.  Shared by `Validator`, which asks whether a whole string matches,
    and by atomic rules, which ask where a match could end."""

    __slots__ = ("accept", "bounds", "tables", "trans")

    def __init__(self, dfa: _Dfa):
        self.bounds = dfa.bounds
        self.trans = dfa.trans
        self.accept = dfa.accept
        # Per state: character -> next state, filled in as characters are met.
        self.tables: list[dict[str, int]] = [{} for _ in dfa.trans]

    def step(self, state: int, ch: str) -> int:
        following = self.trans[state][bisect.bisect_right(self.bounds, ord(ch)) - 1]
        if ch < _CACHED_BELOW:
            self.tables[state][ch] = following
        return following

    def accepts(self, source: str) -> bool:
        tables = self.tables
        state = 0
        for ch in source:
            following = tables[state].get(ch)
            if following is None:
                following = self.step(state, ch)
            if following < 0:
                return False
            state = following
        return self.accept[state]

    def ends(self, source: str, start: int) -> list[int]:
        """Every offset at which a match beginning at `start` can end, in
        ascending order.  One pass, however many there are."""

        tables, accept = self.tables, self.accept
        state = 0
        found = [start] if accept[0] else []
        for index in range(start, len(source)):
            ch = source[index]
            following = tables[state].get(ch)
            if following is None:
                following = self.step(state, ch)
            if following < 0:
                break
            state = following
            if accept[state]:
                found.append(index + 1)
        return found


def _automaton(
    rule: Rule, max_states: int, *, own_exclusion_allowed: bool = False
) -> _Automaton:
    try:
        _check(rule, own_exclusion_allowed=own_exclusion_allowed)
        return _Automaton(_Builder(max_states).rule(rule))
    except _TooLarge:
        msg = (
            f"rule {rule.name!r} needs more than {max_states} states; "
            "pass a larger max_states to allow it"
        )
        raise NotRegularError(msg) from None
    except RecursionError:
        msg = f"rule {rule.name!r} is nested too deeply"
        raise NotRegularError(msg) from None


class Validator:
    """Checks strings against one rule, in time proportional to their length.

    Obtain one from `Rule.validator`.

    A validator is a snapshot of the rule as it was when the validator was
    built.  Changing the rule, or any rule it refers to, afterwards does not
    change the validator; build a new one.

    Building takes much longer than validating, typically milliseconds
    against microseconds, so build once and keep the result.  A validator
    may be shared between threads.

    :param rule: the rule to validate against.
    :param max_states: see `Rule.validator`.
    :raises NotRegularError: if no validator can be built for ``rule``.
    """

    __slots__ = ("_automaton",)

    def __init__(self, rule: Rule, *, max_states: int = 10_000):
        self._automaton = _native(rule.name, _automaton(rule, max_states))

    def is_valid(self, source: str) -> bool:
        """Whether ``source``, in its entirety, matches the rule.

        ``True`` exactly when ``rule.parse_all(source)`` would return a tree,
        and ``False`` exactly when it would raise `ParseError`.

        There is no report of where or why an invalid string fails; that is
        what parsing is for.  Bear in mind that parsing a string this method
        rejected is the slow case that validating avoided, so put a limit on
        its length first if it came from somewhere untrusted.

        As with `Rule.parse_all`, ``source`` is a sequence of code points:
        decode wire data with latin-1 to validate it octet by octet.
        """

        return self._automaton.accepts(source)


class _AtomicParser:
    """What an atomic rule parses with in place of its definition.

    It reports every place the rule could end, longest first, exactly as the
    definition would, so an enclosing rule that needs a shorter match than
    the longest still finds it.  What it leaves out is the structure inside:
    each match is one literal node holding the matched text.
    """

    __slots__ = ("_automaton", "_name")

    def __init__(self, rule: Rule, max_states: int):
        self._name = rule.name
        self._automaton = _automaton(rule, max_states, own_exclusion_allowed=True)

    def lparse(self, source: str, start: int) -> Matches:
        ends = self._automaton.ends(source, start)
        if not ends:
            raise ParseError(self, start)
        for end in reversed(ends):
            yield Match([LiteralNode(source[start:end], start, end - start)], end)

    def __str__(self) -> str:
        return f"Atomic({self._name!r})"


def _native(name: str, automaton: _Automaton) -> typing.Any:
    """The automaton as the active backend runs it: under Rust, the engine's
    own copy of the tables, which it checks and then runs natively; otherwise
    `automaton` itself.  Either way the result has `accepts`."""

    if _parser._BACKEND == "rust":
        return _parser._backend.Atomic(
            name, automaton.bounds, automaton.trans, automaton.accept
        )
    return automaton


def _atomic_parser(rule: Rule, max_states: int = 10_000) -> Parser:
    """The parser `Rule.atomic` installs.  The rule's own exclusion is not a
    reason to refuse: `Rule.lparse` applies it to whatever this yields, just
    as it does for the definition.

    Under the Rust backend the automaton is built here all the same -- the
    construction is shared -- and then handed to the engine, which runs it
    natively and behaves as `_AtomicParser` does."""

    if _parser._BACKEND == "rust":
        automaton = _automaton(rule, max_states, own_exclusion_allowed=True)
        return typing.cast("Parser", _native(rule.name, automaton))
    return _AtomicParser(rule, max_states)
