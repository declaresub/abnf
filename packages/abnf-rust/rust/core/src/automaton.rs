//! `Automaton` — a deterministic finite automaton that stands in for a
//! rule's definition.
//!
//! This is what makes a rule *atomic* (issue #307).  The automaton is
//! not built here: `abnf.validator` derives it from the rule's built
//! combinators, on either backend, and hands the finished tables over.
//! This module only runs them.
//!
//! Running one answers the question a combinator's `lparse` answers --
//! where can a match beginning at `start` end? -- for every possible
//! end, in a single pass over the input.  A rule such as
//! `token = 1*tchar` is otherwise quadratic, because `Repetition`
//! builds a match, and a node list, for each prefix.
//!
//! What is lost is the structure inside the match: each one is a single
//! literal node spanning the matched text.  The matches themselves, and
//! their order (longest first), are those the definition would produce,
//! so an enclosing rule cannot tell the difference.

use smallvec::{smallvec, SmallVec};

use crate::matcher::Match;
use crate::node::{LiteralNode, NodeKind};
use crate::parser::{MatchList, Src};

/// Entry in the transition table meaning "no transition".
const DEAD: u32 = u32::MAX;

/// Code points below this are classified by table lookup; the rest by
/// binary search.  ABNF grammars are overwhelmingly ASCII, with
/// `obs-text` (%x80-FF) the usual exception, so this covers nearly
/// every character met in practice.
const DIRECT: usize = 256;

/// A deterministic automaton over *atoms*: the maximal code-point
/// intervals on which no transition changes.  Atom `i` covers
/// `bounds[i]` up to but not including `bounds[i + 1]`.  State 0 is the
/// start state.
#[derive(Debug)]
pub struct Automaton {
    /// Lower bound of each atom, ascending, beginning at 0.
    bounds: Box<[u32]>,
    /// Atom of each code point below `DIRECT`.
    direct: Box<[u32]>,
    /// `trans[state * natoms + atom]` is the next state, or `DEAD`.
    trans: Box<[u32]>,
    natoms: usize,
    accept: Box<[bool]>,
}

impl Automaton {
    /// Build an automaton from its tables.
    ///
    /// `bounds` lists the atoms' lower bounds; a final entry at or
    /// above 0x110000 marking the end of the code-point range is
    /// accepted and ignored.  `trans` has one row per state and one
    /// entry per atom: the next state, or a negative number for none.
    ///
    /// The tables come from another language, so they are checked:
    /// running a malformed automaton must not be able to index out of
    /// bounds.
    pub fn new(bounds: &[u32], trans: &[Vec<i64>], accept: &[bool]) -> Result<Self, String> {
        let bounds: Vec<u32> = bounds.iter().copied().filter(|b| *b < 0x11_0000).collect();
        if bounds.first() != Some(&0) {
            return Err("bounds must begin at 0".into());
        }
        if bounds.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err("bounds must be strictly ascending".into());
        }
        let natoms = bounds.len();
        let nstates = trans.len();
        if nstates == 0 {
            return Err("an automaton needs at least one state".into());
        }
        if accept.len() != nstates {
            return Err("accept must have one entry per state".into());
        }
        if nstates >= DEAD as usize {
            return Err("too many states".into());
        }
        let mut flat = Vec::with_capacity(nstates * natoms);
        for row in trans {
            if row.len() != natoms {
                return Err("each state needs one transition per atom".into());
            }
            for &target in row {
                flat.push(match usize::try_from(target) {
                    Err(_) => DEAD,
                    Ok(state) if state < nstates => state as u32,
                    Ok(_) => return Err("transition to a state that does not exist".into()),
                });
            }
        }
        let direct = (0..DIRECT as u32)
            .map(|cp| (bounds.partition_point(|b| *b <= cp) - 1) as u32)
            .collect();
        Ok(Self {
            bounds: bounds.into(),
            direct,
            trans: flat.into(),
            natoms,
            accept: accept.into(),
        })
    }

    pub fn states(&self) -> usize {
        self.accept.len()
    }

    #[inline]
    fn atom(&self, cp: u32) -> usize {
        match self.direct.get(cp as usize) {
            Some(atom) => *atom as usize,
            // `bounds[0]` is 0, so the partition point is at least 1.
            None => self.bounds.partition_point(|b| *b <= cp) - 1,
        }
    }

    /// Every offset at which a match beginning at `start` can end, in
    /// ascending order.
    pub fn ends(&self, source: Src<'_>, start: usize) -> SmallVec<[usize; 8]> {
        let mut found = SmallVec::new();
        let mut state = 0usize;
        if self.accept[0] {
            found.push(start);
        }
        let rest = source.get(start..).unwrap_or(&[]);
        for (index, cp) in rest.iter().enumerate() {
            let next = self.trans[state * self.natoms + self.atom(*cp)];
            if next == DEAD {
                break;
            }
            state = next as usize;
            if self.accept[state] {
                found.push(start + index + 1);
            }
        }
        found
    }

    /// Whether the whole of `source` matches.
    pub fn accepts(&self, source: Src<'_>) -> bool {
        let mut state = 0usize;
        for cp in source {
            let next = self.trans[state * self.natoms + self.atom(*cp)];
            if next == DEAD {
                return false;
            }
            state = next as usize;
        }
        self.accept[state]
    }

    /// The matches beginning at `start`, longest first, each a single
    /// literal node.  `None` when there are none.
    pub fn lparse(&self, source: Src<'_>, start: usize) -> Option<MatchList> {
        let ends = self.ends(source, start);
        if ends.is_empty() {
            return None;
        }
        Some(
            ends.iter()
                .rev()
                .map(|&end| {
                    let node = LiteralNode::new(start, end - start);
                    Match::new(smallvec![NodeKind::Literal(node)], end)
                })
                .collect(),
        )
    }
}
