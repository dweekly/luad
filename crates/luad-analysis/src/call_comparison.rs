//! Which calls of one file another file doesn't make, as when a decompiler lost some.
//!
//! A decompiler may write one call in both branches of an `if` where the original chose a value
//! first. So calls are compared by each value that a branch can choose, not one to one.

use std::collections::{HashMap, HashSet};

use luad_core::model::Chunk;
use luad_core::StableId;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::calls::{comparable_calls, ComparableCall};
use crate::calls::{CHOICE_END, CHOICE_NEXT, CHOICE_START, UNKNOWN};

/// Most forms of one call, by the values that branches choose. Past this, a choice counts as
/// something unknown.
const MAX_FORMS: usize = 64;
/// Bytes that all forms of the calls in one file may take.
const MAX_FORM_BYTES: usize = 128_000_000;
/// Bytes that may be looked at to match forms with unknown parts.
const MAX_MATCHED_BYTES: usize = 4_000_000_000;
/// Bytes that take about as long to compare as it takes to get to the next form.
const BYTES_PER_FORM: usize = 64;

/// A call that has no equal in the other file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnmatchedCall {
    pub call_id: StableId,
    /// Position of the call instruction in the file.
    pub byte_offset: usize,
    /// A bounded description of the call. It resembles Lua but is not recovered source.
    pub expression: String,
    /// The forms of the call that the other file lacks, when it has others. A call has several
    /// if a branch chooses the function or an argument.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_forms: Vec<String>,
}

/// A call that both files make, in fewer places in the new one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RepeatedCall {
    /// The first place in the old file.
    pub call_id: StableId,
    pub byte_offset: usize,
    pub expression: String,
    pub old_places: usize,
    pub new_places: usize,
}

/// The calls of two files, compared with their arguments but not by place or order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CallComparison {
    /// Calls that can run, in each file.
    pub old_calls: usize,
    pub new_calls: usize,
    /// Calls that only the old file makes.
    pub only_old: Vec<UnmatchedCall>,
    /// Calls that only the new file makes.
    pub only_new: Vec<UnmatchedCall>,
    /// Calls that the new file makes in fewer places than the old one. It still makes each.
    pub fewer_places: Vec<RepeatedCall>,
    /// Calls of either file whose only match has a part that luad can't tell, or that have such
    /// a part themselves and match nothing in the same words.
    pub unsure_old: Vec<UnmatchedCall>,
    pub unsure_new: Vec<UnmatchedCall>,
    /// Calls of the old file that read the same in the new one but have a part that luad can't tell.
    pub partly_known: usize,
    /// Whether a limit stopped the comparison before every call was looked at.
    pub is_limited: bool,
}

enum Part<'a> {
    Text(&'a str),
    Unknown,
    /// One of these.
    Choice(Vec<Vec<Part<'a>>>),
}

/// The parts of a marked description up to the end of the choice it is in.
fn parts<'a>(text: &mut &'a str) -> Vec<Part<'a>> {
    let mut found = Vec::new();
    loop {
        let marks = [CHOICE_START, CHOICE_NEXT, CHOICE_END, UNKNOWN];
        let end = text.find(marks).unwrap_or(text.len());
        if end > 0 {
            found.push(Part::Text(&text[..end]));
        }
        let rest = &text[end..];
        let Some(mark) = rest.chars().next() else {
            *text = rest;
            return found;
        };
        match mark {
            CHOICE_START => {
                let mut options = Vec::new();
                *text = rest;
                while !text.is_empty() && !text.starts_with(CHOICE_END) {
                    // Past the mark before this option.
                    *text = &text[1..];
                    options.push(parts(text));
                }
                *text = text.get(1..).unwrap_or("");
                found.push(Part::Choice(options));
            }
            UNKNOWN => {
                found.push(Part::Unknown);
                *text = &rest[1..];
            }
            _ => {
                *text = rest;
                return found;
            }
        }
    }
}

/// Every text that some choice gives, each once.
fn forms_of(parts: &[Part<'_>]) -> Vec<String> {
    let mut forms = vec![String::new()];
    for part in parts {
        let unknown = [UNKNOWN.to_string()];
        let options: Vec<String>;
        let options: &[String] = match part {
            Part::Text(text) => {
                forms.iter_mut().for_each(|form| form.push_str(text));
                continue;
            }
            Part::Unknown => &unknown,
            Part::Choice(choices) => {
                let mut seen = HashSet::new();
                let all = choices.iter().flat_map(|parts| forms_of(parts));
                options = all.filter(|form| seen.insert(form.clone())).collect();
                if options.len() * forms.len() > MAX_FORMS {
                    &unknown
                } else {
                    &options
                }
            }
        };
        forms = forms
            .iter()
            .flat_map(|form| options.iter().map(move |option| format!("{form}{option}")))
            .collect();
    }
    forms
}

fn forms(marked: &str) -> Vec<String> {
    // A cut description can end inside a choice. What is chosen there is not known.
    let mut open = Vec::new();
    for (at, mark) in marked.char_indices() {
        match mark {
            CHOICE_START => open.push(at),
            CHOICE_END => {
                open.pop();
            }
            _ => {}
        }
    }
    let cut;
    let mut text = match open.first() {
        Some(&at) => {
            cut = format!("{}{UNKNOWN}", &marked[..at]);
            &cut[..]
        }
        None => marked,
    };
    forms_of(&parts(&mut text))
}

/// The start of a call that is known and has to be the same for two calls to match.
fn start_of(form: &str) -> Option<&str> {
    let start = &form[..form.find('(')?];
    (!start.contains(UNKNOWN)).then_some(start)
}

/// Whether `text` is what `pattern` says, with anything where it has an unknown part.
fn fits(pattern: &str, text: &str) -> bool {
    let mut known = pattern.split(UNKNOWN);
    let Some(mut rest) = known.next().and_then(|start| text.strip_prefix(start)) else {
        return false;
    };
    let mut known: Vec<&str> = known.collect();
    let Some(end) = known.pop() else {
        return rest.is_empty();
    };
    for part in known {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(end)
}

/// The forms of the calls in one file.
struct File {
    calls: Vec<(ComparableCall, Vec<String>)>,
    is_limited: bool,
}

/// The same, to look calls of the other file up in.
#[derive(Default)]
struct Index<'a> {
    /// All forms, with the number of calls that have each.
    all: HashMap<&'a str, usize>,
    /// By `start_of`, all forms and those with an unknown part.
    by_start: HashMap<Option<&'a str>, (Vec<&'a str>, Vec<&'a str>)>,
}

impl File {
    fn read(chunk: &Chunk) -> Self {
        let mut left = MAX_FORM_BYTES;
        let mut is_limited = false;
        let mut calls = Vec::new();
        for call in comparable_calls(chunk) {
            let forms = forms(&call.marked);
            let bytes: usize = forms.iter().map(String::len).sum();
            let Some(rest) = left.checked_sub(bytes) else {
                is_limited = true;
                break;
            };
            left = rest;
            calls.push((call, forms));
        }
        Self { calls, is_limited }
    }

    fn index(&self) -> Index<'_> {
        let mut index = Index::default();
        for form in self.calls.iter().flat_map(|(_, forms)| forms) {
            let places = index.all.entry(form).or_default();
            *places += 1;
            if *places == 1 {
                let (all, unknown) = index.by_start.entry(start_of(form)).or_default();
                all.push(form);
                if form.contains(UNKNOWN) {
                    unknown.push(form);
                }
            }
        }
        index
    }
}

enum Match {
    Same,
    /// The same words with an unknown part.
    PartlyKnown,
    /// Only what is unknown allows for it.
    Unsure,
    None,
}

impl Index<'_> {
    /// `left` is how many more bytes may be looked at. At 0 the answer means nothing.
    fn find(&self, form: &str, left: &mut usize) -> Match {
        let has_unknown = form.contains(UNKNOWN);
        if self.all.contains_key(form) {
            return if has_unknown {
                Match::PartlyKnown
            } else {
                Match::Same
            };
        }
        let start = start_of(form);
        let mut fits = |pattern: &str, text: &str| {
            *left = left.saturating_sub(pattern.len() + text.len() + BYTES_PER_FORM);
            // Ends the search at the limit.
            *left == 0 || fits(pattern, text)
        };
        let same_start = self.by_start.get(&start);
        // Without a known start, a call can be any other.
        let mut patterns = [same_start, self.by_start.get(&None)]
            .into_iter()
            .flatten()
            .flat_map(|(_, unknown)| unknown);
        let mut found = patterns.any(|pattern| fits(pattern, form));
        if has_unknown && !found {
            let mut texts: Box<dyn Iterator<Item = &&str>> = match start {
                Some(_) => Box::new(same_start.into_iter().flat_map(|(all, _)| all)),
                None => Box::new(self.all.keys()),
            };
            found = texts.any(|text| fits(form, text));
        }
        if found {
            Match::Unsure
        } else {
            Match::None
        }
    }
}

/// Compare the calls of two validated Lua 5.1 or 5.4 chunks.
///
/// This says nothing about the order of calls, how often one runs, or any other code.
#[must_use]
pub fn compare_calls(old: &Chunk, new: &Chunk) -> CallComparison {
    let (old, new) = (File::read(old), File::read(new));
    let mut comparison = CallComparison {
        old_calls: old.calls.len(),
        new_calls: new.calls.len(),
        is_limited: old.is_limited || new.is_limited,
        ..CallComparison::default()
    };
    if comparison.is_limited {
        return comparison;
    }
    let mut left = MAX_MATCHED_BYTES;
    let (old_index, new_index) = (old.index(), new.index());
    let mut compare = |file: &File, other: &Index<'_>| {
        let (mut only, mut unsure, mut partly_known) = (Vec::new(), Vec::new(), 0);
        for (call, forms) in &file.calls {
            let mut missing = Vec::new();
            let mut is_unsure = false;
            let mut is_partly_known = false;
            for form in forms {
                if left == 0 {
                    break;
                }
                match other.find(form, &mut left) {
                    Match::Same => {}
                    Match::PartlyKnown => is_partly_known = true,
                    Match::Unsure => is_unsure = true,
                    Match::None => missing.push(form.replace(UNKNOWN, "<unknown>")),
                }
            }
            let is_missing = !missing.is_empty();
            if missing.len() == forms.len() {
                missing.clear();
            }
            let unmatched = || UnmatchedCall {
                call_id: call.call_id.clone(),
                byte_offset: call.byte_offset,
                expression: call.expression.clone(),
                missing_forms: missing,
            };
            if is_missing {
                only.push(unmatched());
            } else if is_unsure {
                unsure.push(unmatched());
            } else {
                partly_known += usize::from(is_partly_known);
            }
        }
        (only, unsure, partly_known)
    };
    (
        comparison.only_old,
        comparison.unsure_old,
        comparison.partly_known,
    ) = compare(&old, &new_index);
    (comparison.only_new, comparison.unsure_new, _) = compare(&new, &old_index);
    let mut seen = HashSet::new();
    for (call, forms) in &old.calls {
        let form = forms.iter().find_map(|form| {
            let (old, new) = (old_index.all[&form[..]], *new_index.all.get(&form[..])?);
            (new < old).then_some((form, old, new))
        });
        let Some((form, old_places, new_places)) = form else {
            continue;
        };
        if seen.insert(form) {
            comparison.fewer_places.push(RepeatedCall {
                call_id: call.call_id.clone(),
                byte_offset: call.byte_offset,
                expression: call.expression.clone(),
                old_places,
                new_places,
            });
        }
    }
    comparison.is_limited = left == 0;
    comparison
}

#[cfg(test)]
mod tests {
    use super::{fits, forms, UNKNOWN};

    #[test]
    fn every_choice_gives_a_form() {
        let text = "f(\u{1}a\u{2}g(\u{1}b\u{2}c\u{3})\u{3}, d)";
        assert_eq!(forms(text), ["f(a, d)", "f(g(b), d)", "f(g(c), d)"]);
        // Cut inside a choice.
        assert_eq!(forms("f(\u{1}a\u{2}b"), [format!("f({UNKNOWN}")]);
        // Too many.
        let choice = "\u{1}a\u{2}b\u{3}".repeat(7);
        assert_eq!(forms(&choice).len(), 64);
        assert!(forms(&choice).iter().all(|form| form.ends_with(UNKNOWN)));
    }

    #[test]
    fn an_unknown_part_fits_anything() {
        let pattern = format!("f({UNKNOWN}, {UNKNOWN}x)");
        assert!(fits(&pattern, "f(1, 2, x)"));
        assert!(!fits(&pattern, "f(1, 2)"));
        assert!(!fits(&pattern, "g(1, x)"));
        assert!(fits("f(x)", "f(x)") && !fits("f(x)", "f(x) "));
    }
}
