"""Small random grammars for differential tests.

Built from every construct an automaton can express -- literals, ranges,
case-sensitive strings, groups, options, repetitions, references to earlier
rules -- over a two-letter alphabet, so that every short string can be tried.
Deterministic for a given seed.
"""

import random
from collections.abc import Iterator


def random_grammars(seed: int, count: int) -> Iterator[list[str]]:
    """Yield `count` grammars, each a list of one to three rules named
    ``r0``, ``r1``, ...; a rule refers only to those before it, and the last
    is the one to parse with."""

    rng = random.Random(seed)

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

    for _ in range(count):
        names: list[str] = []
        rules: list[str] = []
        for index in range(rng.randint(1, 3)):
            rules.append(f"r{index} = {alternation(0, names)}")
            names.append(f"r{index}")
        yield rules
