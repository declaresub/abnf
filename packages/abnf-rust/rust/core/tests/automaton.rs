//! `Automaton` and atomic `NamedRule`s (issue #307).
//!
//! An atomic rule must be indistinguishable from the same rule parsed
//! through its definition, apart from what is inside its node: the
//! same ends, in the same order, with the exclusion still applied.

use std::sync::Arc;

use abnf_core::{
    ArcParser, Automaton, Concatenation, Literal, NamedRule, NodeKind, ParseScope, Repeat,
    Repetition,
};

fn cps(s: &str) -> Vec<u32> {
    s.chars().map(u32::from).collect()
}

/// `1*%x61-7A`: state 0 is the start, state 1 accepts.
fn letters() -> Arc<Automaton> {
    let bounds = [0, 0x61, 0x7B, 0x11_0000];
    let trans = vec![vec![-1, 1, -1], vec![-1, 1, -1]];
    Arc::new(Automaton::new(&bounds, &trans, &[false, true]).unwrap())
}

/// `ident = 1*%x61-7A`
fn ident_rule() -> Arc<NamedRule> {
    let rule = Arc::new(NamedRule::new("ident"));
    let letter: ArcParser = Literal::range(0x61, 0x7A).into();
    rule.set_definition(Repetition::new(Repeat::new(1, None), letter).into());
    rule
}

fn ends(rule: &NamedRule, source: &str, start: usize) -> Option<Vec<usize>> {
    let _scope = ParseScope::enter();
    rule.lparse(&cps(source), start)
        .ok()
        .map(|matches| matches.iter().map(|m| m.start).collect())
}

#[test]
fn ends_are_every_accepting_offset_in_order() {
    let automaton = letters();
    assert_eq!(automaton.ends(&cps("abc1"), 0).as_slice(), &[1, 2, 3]);
    assert_eq!(automaton.ends(&cps("1abc"), 1).as_slice(), &[2, 3, 4]);
    assert!(automaton.ends(&cps("1abc"), 0).is_empty());
    assert!(automaton.ends(&cps("abc"), 3).is_empty());
    // A start past the end is not a reason to panic.
    assert!(automaton.ends(&cps("abc"), 9).is_empty());
}

#[test]
fn accepts_is_about_the_whole_input() {
    let automaton = letters();
    assert!(automaton.accepts(&cps("abc")));
    assert!(!automaton.accepts(&cps("")));
    assert!(!automaton.accepts(&cps("abc1")));
}

#[test]
fn empty_match_is_reported_at_the_start() {
    // `*%x61`: one state, accepting.
    let automaton = Automaton::new(&[0, 0x61, 0x62], &[vec![-1, 0, -1]], &[true]).unwrap();
    assert_eq!(automaton.ends(&cps("aab"), 0).as_slice(), &[0, 1, 2]);
    assert_eq!(automaton.ends(&cps("b"), 0).as_slice(), &[0]);
}

#[test]
fn code_points_above_the_direct_table_are_classified() {
    // Accepts one code point in U+4E00..=U+9FFF or a lone surrogate.
    let bounds = [0, 0x4E00, 0xA000, 0xD800, 0xE000];
    let trans = vec![vec![-1, 1, -1, 1, -1], vec![-1; 5]];
    let automaton = Automaton::new(&bounds, &trans, &[false, true]).unwrap();
    assert!(automaton.accepts(&[0x4E2D]));
    assert!(automaton.accepts(&[0x9FFF]));
    assert!(automaton.accepts(&[0xD800]));
    assert!(!automaton.accepts(&[0xA000]));
    assert!(!automaton.accepts(&[0xE000]));
    assert!(!automaton.accepts(&[0x10_FFFF]));
    assert!(!automaton.accepts(&[0x41]));
}

#[test]
fn malformed_tables_are_refused() {
    let ok = vec![vec![0]];
    assert!(Automaton::new(&[0], &ok, &[true]).is_ok());
    assert!(Automaton::new(&[1], &ok, &[true]).is_err());
    assert!(Automaton::new(&[], &ok, &[true]).is_err());
    assert!(Automaton::new(&[0, 5, 5], &[vec![0, 0, 0]], &[true]).is_err());
    assert!(Automaton::new(&[0], &[], &[]).is_err());
    assert!(Automaton::new(&[0], &ok, &[]).is_err());
    assert!(Automaton::new(&[0], &[vec![0, 0]], &[true]).is_err());
    assert!(Automaton::new(&[0], &[vec![1]], &[true]).is_err());
}

#[test]
fn atomic_rule_yields_the_same_ends_longest_first() {
    let plain = ident_rule();
    let atomic = ident_rule();
    atomic.set_atomic(Some(letters()));
    for (source, start) in [("abc", 0), ("abc1", 0), ("1abc", 1), ("1", 0), ("", 0)] {
        assert_eq!(ends(&atomic, source, start), ends(&plain, source, start));
    }
    assert_eq!(ends(&atomic, "abc", 0), Some(vec![3, 2, 1]));
}

#[test]
fn atomic_rule_node_holds_one_literal() {
    let rule = ident_rule();
    rule.set_atomic(Some(letters()));
    let _scope = ParseScope::enter();
    let matches = rule.lparse(&cps("1abc"), 1).unwrap();
    let NodeKind::Internal(node) = &matches[0].nodes[0] else {
        panic!("expected the rule's node");
    };
    assert_eq!(&*node.name, "ident");
    assert_eq!(node.children.len(), 1);
    let NodeKind::Literal(literal) = &node.children[0] else {
        panic!("expected a literal");
    };
    assert_eq!((literal.offset, literal.length), (1, 3));
}

#[test]
fn atomic_rule_needs_no_definition_and_can_be_cleared() {
    let rule = Arc::new(NamedRule::new("ident"));
    rule.set_atomic(Some(letters()));
    assert!(rule.atomic().is_some());
    assert_eq!(ends(&rule, "ab", 0), Some(vec![2, 1]));

    let rule = ident_rule();
    rule.set_atomic(Some(letters()));
    rule.set_atomic(None);
    assert!(rule.atomic().is_none());
    let _scope = ParseScope::enter();
    let matches = rule.lparse(&cps("ab"), 0).unwrap();
    let NodeKind::Internal(node) = &matches[0].nodes[0] else {
        panic!("expected the rule's node");
    };
    assert_eq!(node.children.len(), 2, "the definition is back in use");
}

#[test]
fn exclusion_still_applies_to_an_atomic_rule() {
    let keyword = Arc::new(NamedRule::new("kw"));
    keyword.set_definition(Literal::string("foo", false).into());
    let rule = ident_rule();
    rule.set_atomic(Some(letters()));
    rule.set_exclude(Some(keyword));
    assert_eq!(ends(&rule, "foo", 0), Some(vec![2, 1]));
    assert_eq!(ends(&rule, "food", 0), Some(vec![4, 2, 1]));
}

#[test]
fn enclosing_rule_backtracks_into_an_atomic_rule() {
    // `outer = ident "z"`: the longest `ident` swallows the "z", so the
    // match depends on the shorter ends being offered as well.
    let ident = ident_rule();
    ident.set_atomic(Some(letters()));
    let outer = Arc::new(NamedRule::new("outer"));
    let reference: ArcParser = Arc::new(ident.into());
    outer.set_definition(
        Concatenation::new(vec![reference, Literal::string("z", true).into()]).into(),
    );
    assert_eq!(ends(&outer, "abz", 0), Some(vec![3]));
    assert_eq!(ends(&outer, "abzz", 0), Some(vec![4, 3]));
    assert_eq!(ends(&outer, "ab", 0), None);
}
