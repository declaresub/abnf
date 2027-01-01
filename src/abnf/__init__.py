"""Parser generator for ABNF grammars."""

from importlib.metadata import PackageNotFoundError, metadata  # pragma: no cover

from abnf.parser import (
    GrammarError,
    GrammarWarning,
    LiteralNode,
    Node,
    NodeVisitor,
    ParseError,
    Parser,
    Rule,
)
from abnf.validator import NotRegularError, Validator

__all__ = [
    "GrammarError",
    "GrammarWarning",
    "LiteralNode",
    "Node",
    "NodeVisitor",
    "NotRegularError",
    "ParseError",
    "Parser",
    "Rule",
    "Validator",
    "__version__",
]

try:
    __version__ = metadata(__name__)["version"]
except PackageNotFoundError:  # pragma: no cover
    # package is not installed
    __version__ = ""
