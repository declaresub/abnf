//! `Atomic` — the automaton an atomic rule parses with (issue #307).
//!
//! `abnf.validator` derives the automaton from a rule's built
//! combinators and constructs one of these from the finished tables.
//! A `Validator` holds one and asks it whether a whole string matches.
//! An atomic rule uses it in two places.  `Rule._atomic_parser` holds it, so
//! the Python `Rule.lparse` that starts a parse calls [`PyAtomic::lparse`]
//! in place of the definition's; and [`set_atomic_hook`] installs the
//! same automaton on the rule's engine-side `NamedRule`, which is what
//! every nested reference to the rule goes through.  Without the
//! second, an atomic rule would be matched natively only when parsed
//! directly, and every reference from another rule would call back
//! into Python.

use std::sync::Arc;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyString;

use abnf_core::{Automaton, ParseError};

use crate::iter::{lparse_iter, LparseIter};
use crate::source::CodePoints;

#[pyclass(name = "Atomic", module = "abnf_rust._ext", frozen)]
pub struct PyAtomic {
    inner: Arc<Automaton>,
    /// `Atomic('<rule name>')`: what `str()` gives and what a
    /// `ParseError` names, as the pure-Python parser does.
    label: Arc<str>,
}

#[pymethods]
impl PyAtomic {
    /// :param name: the rule's name, for error messages.
    /// :param bounds: lower bound of each atom, ascending from 0.
    /// :param trans: per state, the next state for each atom; negative
    ///     for none.
    /// :param accept: per state, whether it accepts.
    #[new]
    fn new(
        name: &str,
        bounds: Vec<u32>,
        trans: Vec<Vec<i64>>,
        accept: Vec<bool>,
    ) -> PyResult<Self> {
        let automaton = Automaton::new(&bounds, &trans, &accept).map_err(PyValueError::new_err)?;
        Ok(Self {
            inner: Arc::new(automaton),
            label: format!("Atomic('{name}')").into(),
        })
    }

    fn lparse(
        &self,
        py: Python<'_>,
        source: &Bound<'_, PyString>,
        start: usize,
    ) -> PyResult<Py<LparseIter>> {
        let cps = CodePoints::new(source)?;
        let result = self
            .inner
            .lparse(cps.as_slice(), start)
            .ok_or_else(|| ParseError::new(self.label.clone(), start));
        lparse_iter(py, result, source)
    }

    /// Whether the whole of `source` matches.  `Validator.is_valid`.
    fn accepts(&self, source: &Bound<'_, PyString>) -> PyResult<bool> {
        let cps = CodePoints::new(source)?;
        Ok(self.inner.accepts(cps.as_slice()))
    }

    /// Number of states, for diagnostics and tests.
    #[getter]
    fn states(&self) -> usize {
        self.inner.states()
    }

    fn __str__(&self) -> String {
        self.label.to_string()
    }
}

/// Make `rule` atomic in the engine, or with `None` ordinary again.
/// Wired onto `Rule._set_atomic_hook` by the dispatch shim.
#[pyfunction]
#[pyo3(signature = (rule, atomic=None))]
pub fn set_atomic_hook(
    rule: &Bound<'_, PyAny>,
    atomic: Option<&Bound<'_, PyAtomic>>,
) -> PyResult<()> {
    let handle = crate::bridge::get_or_create(rule)?;
    handle.set_atomic(atomic.map(|a| a.get().inner.clone()));
    Ok(())
}
