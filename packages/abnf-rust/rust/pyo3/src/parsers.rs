//! Combinator pyclasses — the Rust-backed `Alternation`,
//! `Concatenation`, `Repetition`, `Option`, `Literal`, `Prose`, and
//! `Repeat`.  Constructor signatures and observable attributes match
//! the Python originals so the dispatch shim in `abnf.parser` can
//! rebind these names transparently.

use std::sync::Arc;

use pyo3::exceptions::PyTypeError;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyFloat, PyInt, PyString, PyTuple, PyType};

use abnf_core::{
    arc, Alternation, ArcParser, Concatenation, Literal, LiteralKind, NamedRule, OptionParser,
    Parser, Prose, Repeat, Repetition,
};

use crate::errors::parse_error_to_pyerr;

use crate::external::PyCallbackParser;
use crate::iter::{lparse_iter, LparseIter};
use crate::source::CodePoints;

// ----------------------------------------------------------------
// Repeat (config object)
// ----------------------------------------------------------------

#[pyclass(name = "Repeat", module = "abnf_rust._ext", from_py_object)]
#[derive(Clone, Debug)]
pub struct PyRepeat {
    #[pyo3(get)]
    pub min: usize,
    #[pyo3(get)]
    pub max: Option<usize>,
}

#[pymethods]
impl PyRepeat {
    #[new]
    #[pyo3(signature = (min=None, max=None))]
    fn new(
        py: Python<'_>,
        min: Option<&Bound<'_, PyAny>>,
        max: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        // A negative `min` is not an error.  The pure-Python `Repeat`
        // accepts one, and `Repetition` then builds no mandatory
        // prefix at all -- so it behaves as zero, which is what this
        // clamps to (issue #221).  Rejecting it made the backends
        // disagree over a value neither treats as meaningful.
        let min: usize = match min {
            None => 0,
            Some(obj) => match obj.extract::<usize>() {
                Ok(value) => value,
                Err(err) => {
                    if obj.cast::<PyInt>().is_ok() && obj.lt(0i64)? {
                        0
                    } else {
                        return Err(err);
                    }
                }
            },
        };
        // A bound too large for `usize` saturates rather than raising.
        // Python's ints are unbounded, so `2*99999999999999999999"x"`
        // is odd but valid ABNF that the pure-Python backend parses
        // happily -- the bound is simply never reached.  Raising
        // `OverflowError` here made the two backends disagree, and
        // `OverflowError` is neither `GrammarError` nor `ParseError`,
        // so it escaped the documented exception contract as well.
        // No input can reach `usize::MAX` repetitions, so saturating
        // is indistinguishable from the unbounded value.
        let max: Option<usize> = match max {
            None => None,
            Some(obj) if obj.is_none() => None,
            Some(obj) => match obj.extract::<usize>() {
                Ok(value) => Some(value),
                // A float bound is not an error either.  Pure Python
                // compares `max` against the repetition count, so a
                // non-integral float never equals it and the
                // repetition is unbounded; an integral one caps where
                // the integer would.  Mirror both.
                // Test for a *float* specifically: an int converts to
                // f64 too, and routing negative ints through here would
                // swallow the `max < min` check below.
                Err(_) if obj.is_instance_of::<PyFloat>() => {
                    let value = obj.extract::<f64>()?;
                    if value.is_finite() && value.fract() == 0.0 && value >= 0.0 {
                        Some(value as usize)
                    } else {
                        None
                    }
                }
                // Not an integer at all: report that, not a bound problem.
                Err(err) if obj.cast::<PyInt>().is_err() => return Err(err),
                // An integer outside `usize`.  Negative falls through to
                // the `max < min` check below, exactly as in Python;
                // anything else is bigger than any input can reach.
                Err(_) if obj.lt(0i64)? => {
                    let msg = format!(
                        "Repeat max ({}) is less than min ({min}); \
                         a repetition of {min}*{} can never match.",
                        obj.str()?,
                        obj.str()?
                    );
                    return Err(crate::errors::grammar_error(py, &msg));
                }
                Err(_) => Some(usize::MAX),
            },
        };

        // Mirrors the check in the pure-Python `Repeat.__init__`:
        // `3*2` is an impossible range, and leaving it unvalidated
        // silently behaves as `3*`.  Both backends must reject it
        // identically, so this raises the same `GrammarError`.
        if let Some(max) = max {
            if max < min {
                let msg = format!(
                    "Repeat max ({max}) is less than min ({min}); \
                     a repetition of {min}*{max} can never match."
                );
                return Err(crate::errors::grammar_error(py, &msg));
            }
        }
        Ok(Self { min, max })
    }

    fn __str__(&self) -> String {
        let m = self
            .max
            .map(|v| v.to_string())
            .unwrap_or_else(|| "None".to_string());
        format!("Repeat({}, {})", self.min, m)
    }
}

impl PyRepeat {
    pub fn to_core(&self) -> Repeat {
        Repeat::new(self.min, self.max)
    }
}

// ----------------------------------------------------------------
// Alternation
// ----------------------------------------------------------------

#[pyclass(name = "Alternation", module = "abnf_rust._ext", from_py_object)]
#[derive(Clone, Debug)]
pub struct PyAlternation {
    pub inner: ArcParser,
}

#[pymethods]
impl PyAlternation {
    #[new]
    #[pyo3(signature = (*parsers, first_match=false))]
    fn new(parsers: &Bound<'_, PyTuple>, first_match: bool) -> PyResult<Self> {
        let children = extract_parsers(parsers)?;
        let alt = Alternation::with_first_match(children, first_match);
        Ok(Self { inner: alt.into() })
    }

    fn lparse(
        &self,
        py: Python<'_>,
        source: &Bound<'_, PyString>,
        start: usize,
    ) -> PyResult<Py<LparseIter>> {
        let cps = CodePoints::new(source)?;
        let result = crate::recursion::call_lparse(source.as_ptr() as usize, || {
            self.inner.lparse(cps.as_slice(), start)
        })?;
        lparse_iter(py, result, source)
    }

    /// The alternatives, in declaration order.  Read-only: the list is
    /// built fresh on each access, so mutating it changes nothing.
    #[getter]
    fn parsers(&self, py: Python<'_>) -> PyResult<Vec<Py<PyAny>>> {
        let Parser::Alternation(a) = &*self.inner else {
            return Err(PyTypeError::new_err("not an Alternation"));
        };
        wrap_children(py, &a.parsers)
    }

    #[getter]
    fn first_match(&self) -> bool {
        if let Parser::Alternation(a) = &*self.inner {
            a.first_match()
        } else {
            false
        }
    }

    #[setter]
    fn set_first_match(&self, value: bool) {
        if let Parser::Alternation(a) = &*self.inner {
            a.set_first_match(value);
        }
    }

    fn __str__(&self) -> String {
        "Alternation(...)".to_string()
    }
}

// ----------------------------------------------------------------
// Concatenation
// ----------------------------------------------------------------

#[pyclass(name = "Concatenation", module = "abnf_rust._ext", from_py_object)]
#[derive(Clone, Debug)]
pub struct PyConcatenation {
    pub inner: ArcParser,
}

#[pymethods]
impl PyConcatenation {
    #[new]
    #[pyo3(signature = (*parsers))]
    fn new(parsers: &Bound<'_, PyTuple>) -> PyResult<Self> {
        let children = extract_parsers(parsers)?;
        Ok(Self {
            inner: Concatenation::new(children).into(),
        })
    }

    fn lparse(
        &self,
        py: Python<'_>,
        source: &Bound<'_, PyString>,
        start: usize,
    ) -> PyResult<Py<LparseIter>> {
        let cps = CodePoints::new(source)?;
        let result = crate::recursion::call_lparse(source.as_ptr() as usize, || {
            self.inner.lparse(cps.as_slice(), start)
        })?;
        lparse_iter(py, result, source)
    }

    /// The concatenated elements, in order, as a tuple -- which is what
    /// the pure-Python `Concatenation.parsers` is.
    #[getter]
    fn parsers(&self, py: Python<'_>) -> PyResult<Py<PyTuple>> {
        let Parser::Concatenation(c) = &*self.inner else {
            return Err(PyTypeError::new_err("not a Concatenation"));
        };
        Ok(PyTuple::new(py, wrap_children(py, &c.parsers)?)?.unbind())
    }

    fn __str__(&self) -> String {
        "Concatenation(...)".to_string()
    }
}

// ----------------------------------------------------------------
// Repetition
// ----------------------------------------------------------------

#[pyclass(name = "Repetition", module = "abnf_rust._ext", from_py_object)]
#[derive(Clone, Debug)]
pub struct PyRepetition {
    pub inner: ArcParser,
}

#[pymethods]
impl PyRepetition {
    #[new]
    fn new(repeat: PyRepeat, element: &Bound<'_, PyAny>) -> PyResult<Self> {
        let child = extract_parser(element)?;
        Ok(Self {
            inner: Repetition::new(repeat.to_core(), child).into(),
        })
    }

    fn lparse(
        &self,
        py: Python<'_>,
        source: &Bound<'_, PyString>,
        start: usize,
    ) -> PyResult<Py<LparseIter>> {
        let cps = CodePoints::new(source)?;
        let result = crate::recursion::call_lparse(source.as_ptr() as usize, || {
            self.inner.lparse(cps.as_slice(), start)
        })?;
        lparse_iter(py, result, source)
    }

    #[getter]
    fn repeat(&self) -> PyResult<PyRepeat> {
        let Parser::Repetition(r) = &*self.inner else {
            return Err(PyTypeError::new_err("not a Repetition"));
        };
        Ok(PyRepeat {
            min: r.repeat.min,
            max: r.repeat.max,
        })
    }

    #[getter]
    fn element(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let Parser::Repetition(r) = &*self.inner else {
            return Err(PyTypeError::new_err("not a Repetition"));
        };
        wrap_arc_parser(py, r.element.clone())
    }

    fn __str__(&self) -> String {
        "Repetition(...)".to_string()
    }
}

// ----------------------------------------------------------------
// Option
// ----------------------------------------------------------------

#[pyclass(name = "Option", module = "abnf_rust._ext", from_py_object)]
#[derive(Clone, Debug)]
pub struct PyOption {
    pub inner: ArcParser,
}

#[pymethods]
impl PyOption {
    #[new]
    fn new(alternation: &Bound<'_, PyAny>) -> PyResult<Self> {
        let child = extract_parser(alternation)?;
        Ok(Self {
            inner: OptionParser::new(child).into(),
        })
    }

    fn lparse(
        &self,
        py: Python<'_>,
        source: &Bound<'_, PyString>,
        start: usize,
    ) -> PyResult<Py<LparseIter>> {
        let cps = CodePoints::new(source)?;
        let result = crate::recursion::call_lparse(source.as_ptr() as usize, || {
            self.inner.lparse(cps.as_slice(), start)
        })?;
        lparse_iter(py, result, source)
    }

    #[getter]
    fn alternation(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let Parser::Option(o) = &*self.inner else {
            return Err(PyTypeError::new_err("not an Option"));
        };
        wrap_arc_parser(py, o.alternation.clone())
    }

    fn __str__(&self) -> String {
        "Option(...)".to_string()
    }
}

// ----------------------------------------------------------------
// Literal
// ----------------------------------------------------------------

#[pyclass(name = "Literal", module = "abnf_rust._ext", from_py_object)]
#[derive(Clone, Debug)]
pub struct PyLiteral {
    pub inner: ArcParser,
    #[pyo3(get)]
    pub case_sensitive: bool,
}

#[pymethods]
impl PyLiteral {
    #[new]
    #[pyo3(signature = (value, case_sensitive=false))]
    fn new(value: &Bound<'_, PyAny>, case_sensitive: bool) -> PyResult<Self> {
        // Read the literal as code points rather than as a Rust
        // `String`: `%xD800` and friends are legal ABNF, and a `str`
        // holding one extracts to no Rust text type (issue #173).
        if let Ok(s) = value.cast::<PyString>() {
            let cps = CodePoints::new(s)?;
            return Ok(Self {
                inner: Literal::from_code_points(cps.as_slice().to_vec(), case_sensitive).into(),
                case_sensitive,
            });
        }
        if let Ok((lo, hi)) = value.extract::<(Bound<'_, PyAny>, Bound<'_, PyAny>)>() {
            if let (Ok(lo), Ok(hi)) = (lo.cast::<PyString>(), hi.cast::<PyString>()) {
                let lo = CodePoints::new(lo)?;
                let hi = CodePoints::new(hi)?;
                let (Some(lo), Some(hi)) = (lo.as_slice().first(), hi.as_slice().first()) else {
                    return Err(PyTypeError::new_err(
                        "Literal range bounds must be single characters",
                    ));
                };
                return Ok(Self {
                    inner: Literal::range(*lo, *hi).into(),
                    // A range compares by code point either way, so
                    // this attribute is inert -- but the pure-Python
                    // constructor leaves it at its default, and the
                    // two backends should read alike.
                    case_sensitive,
                });
            }
        }
        Err(PyTypeError::new_err(
            "value argument must be a string or a 2-tuple of strings.",
        ))
    }

    fn lparse(
        &self,
        py: Python<'_>,
        source: &Bound<'_, PyString>,
        start: usize,
    ) -> PyResult<Py<LparseIter>> {
        let cps = CodePoints::new(source)?;
        let result = crate::recursion::call_lparse(source.as_ptr() as usize, || {
            self.inner.lparse(cps.as_slice(), start)
        })?;
        lparse_iter(py, result, source)
    }

    fn __str__(&self) -> String {
        "Literal(...)".to_string()
    }

    /// Return the original value: a string for string literals, a
    /// 2-tuple of single-character strings for range literals.
    #[getter]
    fn value(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let Parser::Literal(lit) = &*self.inner else {
            return Err(PyTypeError::new_err("not a Literal"));
        };
        Ok(match &lit.kind {
            LiteralKind::String { value, .. } => crate::source::from_code_points(py, value)?
                .into_any()
                .unbind(),
            LiteralKind::Range { lo, hi, .. } => {
                (
                    crate::source::from_code_points(py, &[*lo])?,
                    crate::source::from_code_points(py, &[*hi])?,
                )
                    .into_pyobject(py)?
                    .into_any()
                    .unbind()
            }
        })
    }
}

// ----------------------------------------------------------------
// Prose
// ----------------------------------------------------------------

#[pyclass(name = "Prose", module = "abnf_rust._ext", from_py_object)]
#[derive(Clone, Debug)]
pub struct PyProse {
    pub inner: ArcParser,
}

#[pymethods]
impl PyProse {
    #[new]
    fn new() -> Self {
        Self {
            inner: Prose.into(),
        }
    }

    /// Prose is the one combinator the Python implementation does
    /// *not* implement as a generator: it raises synchronously on
    /// call.  Mirror that here so `with pytest.raises(ParseError):
    /// Prose().lparse(...)` works as written.
    fn lparse(
        &self,
        py: Python<'_>,
        source: &Bound<'_, PyString>,
        start: usize,
    ) -> PyResult<Py<LparseIter>> {
        let cps = CodePoints::new(source)?;
        match crate::recursion::call_lparse(source.as_ptr() as usize, || {
            self.inner.lparse(cps.as_slice(), start)
        })? {
            Ok(_) => lparse_iter(py, Ok(smallvec::SmallVec::new()), source),
            Err(err) => Err(parse_error_to_pyerr(py, err)),
        }
    }

    fn __str__(&self) -> String {
        "Prose()".to_string()
    }
}

// ----------------------------------------------------------------
// RuleRef
// ----------------------------------------------------------------

/// A reference to a rule, as it appears inside a built combinator.
///
/// A Python `Rule` handed to a combinator is replaced by its engine-side
/// `NamedRule` and the Python object is not retained, so the children
/// getters above cannot hand the original back.  This is what they
/// return in its place: enough to walk the tree -- the name, the
/// current definition, the exclusion -- and an identity, so a walker
/// can tell when it has come back to a rule it is already inside.
///
/// Two `RuleRef`s are equal exactly when they denote the same rule.
/// The attributes are read live from the engine, so they reflect a
/// later `rule.definition = ...` or `exclude_rule`.
#[pyclass(name = "RuleRef", module = "abnf_rust._ext", frozen, from_py_object)]
#[derive(Clone, Debug)]
pub struct PyRuleRef {
    pub inner: Arc<NamedRule>,
}

#[pymethods]
impl PyRuleRef {
    #[getter]
    fn name(&self) -> String {
        self.inner.name.to_string()
    }

    /// The rule's definition, or `None` while it has none.
    #[getter]
    fn definition(&self, py: Python<'_>) -> PyResult<Option<Py<PyAny>>> {
        self.inner
            .definition()
            .map(|def| wrap_arc_parser(py, def))
            .transpose()
    }

    /// The rule excluded via `Rule.exclude_rule`, or `None`.
    #[getter]
    fn exclude(&self) -> Option<PyRuleRef> {
        self.inner.exclude().map(|inner| PyRuleRef { inner })
    }

    fn lparse(
        &self,
        py: Python<'_>,
        source: &Bound<'_, PyString>,
        start: usize,
    ) -> PyResult<Py<LparseIter>> {
        let cps = CodePoints::new(source)?;
        let result = crate::recursion::call_lparse(source.as_ptr() as usize, || {
            self.inner.lparse(cps.as_slice(), start)
        })?;
        lparse_iter(py, result, source)
    }

    fn __eq__(&self, other: &Bound<'_, PyAny>) -> bool {
        other
            .cast::<PyRuleRef>()
            .is_ok_and(|o| Arc::ptr_eq(&self.inner, &o.get().inner))
    }

    fn __hash__(&self) -> usize {
        Arc::as_ptr(&self.inner) as usize
    }

    fn __repr__(&self) -> String {
        format!("RuleRef({:?})", &*self.inner.name)
    }
}

/// Whether `obj` is an `abnf` `Rule`.  `isinstance`, not attribute
/// shape -- see the note in [`extract_parser`].
fn is_rule(obj: &Bound<'_, PyAny>) -> PyResult<bool> {
    static RULE_TYPE: PyOnceLock<Py<PyType>> = PyOnceLock::new();
    let rule_type = RULE_TYPE.import(obj.py(), "abnf._parser_python", "Rule")?;
    obj.is_instance(rule_type)
}

/// The [`PyRuleRef`] for a Python `Rule` -- the same object a children
/// getter yields wherever that rule is referenced, so a tree walk can
/// start from a rule and recognise it again further down.
#[pyfunction]
pub fn rule_ref(rule: &Bound<'_, PyAny>) -> PyResult<PyRuleRef> {
    if !is_rule(rule)? {
        return Err(PyTypeError::new_err(format!(
            "expected a Rule, got {}",
            rule.get_type().name()?,
        )));
    }
    Ok(PyRuleRef {
        inner: crate::bridge::get_or_create(rule)?,
    })
}

fn wrap_children(py: Python<'_>, parsers: &[ArcParser]) -> PyResult<Vec<Py<PyAny>>> {
    parsers
        .iter()
        .map(|p| wrap_arc_parser(py, p.clone()))
        .collect()
}

// ----------------------------------------------------------------
// Parser extraction
// ----------------------------------------------------------------

/// Extract an `ArcParser` from a Python value.  Recognises every
/// Rust-backed combinator pyclass directly; falls back to wrapping
/// the value as a `PyCallbackParser` for anything else (such as a
/// Python `Rule` instance) that exposes a `lparse(source, start)`
/// method.
pub fn extract_parser(obj: &Bound<'_, PyAny>) -> PyResult<ArcParser> {
    if let Ok(p) = obj.cast::<PyAlternation>() {
        return Ok(p.borrow().inner.clone());
    }
    if let Ok(p) = obj.cast::<PyConcatenation>() {
        return Ok(p.borrow().inner.clone());
    }
    if let Ok(p) = obj.cast::<PyRepetition>() {
        return Ok(p.borrow().inner.clone());
    }
    if let Ok(p) = obj.cast::<PyOption>() {
        return Ok(p.borrow().inner.clone());
    }
    if let Ok(p) = obj.cast::<PyLiteral>() {
        return Ok(p.borrow().inner.clone());
    }
    if let Ok(p) = obj.cast::<PyProse>() {
        return Ok(p.borrow().inner.clone());
    }
    // If the value is a Python `Rule`, look up — or lazily create —
    // its shadow Rust `NamedRule` in the bridge registry.  This is the
    // fast path that keeps rule references purely in Rust at parse
    // time, instead of dispatching every reference through Python.
    //
    // The test is `isinstance`, not the presence of `name` + `lparse`.
    // Attribute shape caught anything with a `name`, which was wrong
    // twice over (issue #203): such an object became a
    // definition-less `NamedRule` whose own `lparse` was then never
    // called, and it was entered into a registry keyed by the object's
    // *address* — sound only because `Rule._obj_map` makes rules
    // immortal, which is not true of an arbitrary user object.  A
    // freed one's address could be handed to a new `Rule`, which then
    // inherited its stale handle; defining that rule wrote into a
    // parser tree built from an unrelated object.
    if is_rule(obj)? {
        let handle = crate::bridge::get_or_create(obj)?;
        return Ok(arc(handle));
    }
    // A `RuleRef` came out of a children getter and already names its
    // `NamedRule`; passing one back in must reach that same rule.
    if let Ok(p) = obj.cast::<PyRuleRef>() {
        return Ok(arc(p.get().inner.clone()));
    }
    // Any other object with an `lparse` method is wrapped as a
    // `PyCallbackParser`, which holds a reference to it -- so unlike a
    // bridge entry, it cannot outlive the object it refers to.  This
    // is where every duck-typed parser goes, with or without a `name`.
    if obj.hasattr("lparse")? {
        let callback = PyCallbackParser::new(obj.clone().unbind(), "PyCallback");
        let parser: Parser = Parser::External(Arc::new(callback));
        return Ok(arc(parser));
    }
    Err(PyTypeError::new_err(format!(
        "expected a parser object, got {}",
        obj.get_type().name()?,
    )))
}

// `From<Parser> for ArcParser` is satisfied by the inherent `arc()`
// helper at the call site above; the impl already lives in
// `abnf-core`'s `parser.rs` via `From<X> for Parser` chained through
// `arc(p)` -> `Arc::new(p.into())`.

fn extract_parsers(parsers: &Bound<'_, PyTuple>) -> PyResult<Vec<ArcParser>> {
    parsers.iter().map(|p| extract_parser(&p)).collect()
}

/// Wrap an `ArcParser` as the matching Python pyclass.  Used by the
/// `bootstrap` function to install meta-grammar definitions onto the
/// Python `Rule` subclass.
pub fn wrap_arc_parser(py: Python<'_>, parser: ArcParser) -> PyResult<Py<PyAny>> {
    Ok(match &*parser {
        Parser::Alternation(_) => Py::new(py, PyAlternation { inner: parser.clone() })?.into_any(),
        Parser::Concatenation(_) => {
            Py::new(py, PyConcatenation { inner: parser.clone() })?.into_any()
        }
        Parser::Repetition(_) => Py::new(py, PyRepetition { inner: parser.clone() })?.into_any(),
        Parser::Option(_) => Py::new(py, PyOption { inner: parser.clone() })?.into_any(),
        Parser::Literal(l) => {
            let case_sensitive = l.case_sensitive;
            Py::new(
                py,
                PyLiteral {
                    inner: parser.clone(),
                    case_sensitive,
                },
            )?
            .into_any()
        }
        Parser::Prose(_) => Py::new(py, PyProse { inner: parser.clone() })?.into_any(),
        Parser::Rule(rule) => Py::new(py, PyRuleRef { inner: rule.clone() })?.into_any(),
        Parser::External(_) => {
            // A parser supplied from Python as a duck-typed object.
            // The engine holds it behind a trait object, so there is
            // nothing to hand back but an opaque wrapper: its
            // `lparse` still dispatches into the engine via the inner
            // ArcParser, and a tree walker sees a leaf it cannot look
            // inside.
            Py::new(py, PyProse { inner: parser.clone() })?.into_any()
        }
    })
}
