//! Which calls of one file another file doesn't make, as when a decompiler lost some.
//!
//! A decompiler may write one call in both branches of an `if` where the original chose a value
//! first. So calls are compared by each value that a branch can choose, not one to one.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};

use luad_core::model::{Chunk, ConstantValue, Prototype};
use luad_core::scalar::render_constant_full;
use luad_core::{ProtoPath, StableId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::calls::{visit_comparable_calls, ComparableCall};
use crate::calls::{CHOICE_END, CHOICE_NEXT, CHOICE_START, HIDDEN, UNKNOWN};
use crate::value_view::globals_are_an_upvalue;

/// Most forms of one call, by the values that branches choose. Past this, a choice counts as
/// something unknown.
const MAX_FORMS: usize = 64;
/// Bytes that the calls in one file may take, with their forms.
const MAX_FORM_BYTES: usize = 128_000_000;
/// Bytes that may be looked at to match forms with unknown parts.
const MAX_MATCHED_BYTES: usize = 1_000_000_000;
/// Forms listed for one call.
const MAX_LISTED_FORMS: usize = 8;
/// Bytes that take about as long to compare as it takes to get to the next form.
const BYTES_PER_FORM: usize = 64;
/// Bytes that a call takes besides its text.
const BYTES_PER_CALL: usize = 200;
/// Lists inside each other that are compared item by item.
const MAX_DEPTH: usize = 8;

/// A call that has no equal in the other file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnmatchedCall {
    pub call_id: StableId,
    /// Position of the call instruction in the file.
    pub byte_offset: usize,
    /// A bounded description of the call. It resembles Lua but is not recovered source.
    pub expression: String,
    /// The forms of the call that the other file lacks, when it has others, up to eight. A call
    /// has several if a branch chooses the function or an argument.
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
    /// Calls that the new file surely makes in fewer places than the old one. It still makes each.
    pub fewer_places: Vec<RepeatedCall>,
    /// Calls of either file whose only match has a part that luad can't tell, or that have such
    /// a part themselves and match nothing in the same words. Also calls with several choices of
    /// which the other file has each value, but not every combination, and calls that may be in
    /// fewer places in the new file.
    pub unsure_old: Vec<UnmatchedCall>,
    pub unsure_new: Vec<UnmatchedCall>,
    /// Calls of the old file that read the same in the new one but have a part that luad can't
    /// tell. That part can differ.
    pub partly_known: Vec<UnmatchedCall>,
    /// Whether a limit stopped the comparison before every call was looked at.
    pub is_limited: bool,
}

enum Part<'a> {
    Text(&'a str),
    Unknown,
    /// One of these. Each option has a number of its own in the call.
    Choice(Vec<(usize, Vec<Part<'a>>)>),
}

/// The parts of a marked description up to the end of the choice it is in. `count` is how many
/// options were found so far.
fn parts<'a>(text: &mut &'a str, count: &mut usize) -> Vec<Part<'a>> {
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
                    *count += 1;
                    options.push((*count, parts(text, count)));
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

/// One way that a call can be made.
#[derive(Debug, Clone, Default)]
struct Form {
    text: String,
    /// The options chosen in it.
    options: Vec<usize>,
}

/// Adds a form, or its options to those of a form that reads the same.
fn add_form(forms: &mut Vec<Form>, places: &mut HashMap<String, usize>, form: Form) {
    if let Some(&at) = places.get(&form.text) {
        forms[at].options.extend(form.options);
    } else {
        places.insert(form.text.clone(), forms.len());
        forms.push(form);
    }
}

/// Every text that some choice gives, each once.
fn forms_of(parts: &[Part<'_>]) -> Vec<Form> {
    let mut forms = vec![Form::default()];
    for part in parts {
        let choices = match part {
            Part::Text(text) => {
                forms.iter_mut().for_each(|form| form.text.push_str(text));
                continue;
            }
            Part::Unknown => {
                forms.iter_mut().for_each(|form| form.text.push(UNKNOWN));
                continue;
            }
            Part::Choice(choices) => choices,
        };
        let (mut options, mut places) = (Vec::new(), HashMap::new());
        for (number, parts) in choices {
            for mut form in forms_of(parts) {
                form.options.push(*number);
                add_form(&mut options, &mut places, form);
            }
        }
        if options.len() * forms.len() > MAX_FORMS {
            forms.iter_mut().for_each(|form| form.text.push(UNKNOWN));
            continue;
        }
        let (mut longer, mut places) = (Vec::new(), HashMap::new());
        for form in &forms {
            for option in &options {
                let form = Form {
                    text: format!("{}{}", form.text, option.text),
                    options: [&form.options[..], &option.options].concat(),
                };
                add_form(&mut longer, &mut places, form);
            }
        }
        forms = longer;
    }
    forms
}

/// Whether one of the values can be `true` or `false`. A condition such as `a == b` gives that, and
/// what it compares is not known.
fn has_condition(parts: &[Part<'_>]) -> bool {
    parts.iter().any(|part| {
        let Part::Choice(options) = part else {
            return false;
        };
        let has = |value| {
            let is_value =
                |parts: &[Part<'_>]| matches!(parts, [Part::Text(text)] if *text == value);
            options.iter().any(|(_, parts)| is_value(parts))
        };
        has("true") && has("false") || options.iter().any(|(_, parts)| has_condition(parts))
    })
}

/// The forms of a call, and whether it has a condition.
fn forms(marked: &str) -> (Vec<Form>, bool) {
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
    let parts = parts(&mut text, &mut 0);
    (forms_of(&parts), has_condition(&parts))
}

/// How a form is shown.
fn shown(form: &str) -> String {
    let parts = form.split(HIDDEN).step_by(2);
    let text = parts.collect::<String>();
    // A function that only one file has.
    let text = text.replace(&format!("function{UNKNOWN}"), "function");
    text.replace(UNKNOWN, "<unknown>")
}

/// What stays the same in a function when a decompiler renames and renumbers everything in it.
#[derive(PartialEq, Eq, Hash)]
struct FunctionKey<'a> {
    parameters: u8,
    is_vararg: bool,
    constants: BTreeSet<Cow<'a, [u8]>>,
}

impl<'a> FunctionKey<'a> {
    fn new(function: &'a Prototype, has_integers: bool) -> Self {
        let constant = |value: &'a ConstantValue| {
            let text = match value {
                ConstantValue::ShortString(text) | ConstantValue::LongString(text) => {
                    return Cow::Borrowed(&text.raw_bytes[..]);
                }
                // Compilers for some devices store whole numbers of Lua 5.1 as integers.
                #[allow(clippy::cast_precision_loss)]
                ConstantValue::Integer { val, .. } if !has_integers => (*val as f64).to_string(),
                ConstantValue::Float { val, .. } if !has_integers => val.to_string(),
                other => render_constant_full(other),
            };
            // No text of a file starts like this by accident.
            Cow::Owned(format!("\0constant {text}").into_bytes())
        };
        Self {
            parameters: function.numparams,
            is_vararg: function.is_vararg != 0,
            constants: function
                .constants
                .iter()
                .map(|c| constant(&c.value))
                .collect(),
        }
    }
}

/// A number for each function that both files have. Functions with the same key share one. They
/// have none if the files have another count of them, because one can then be a copy or have lost
/// some of its code.
fn function_numbers(old: &Chunk, new: &Chunk) -> [HashMap<ProtoPath, usize>; 2] {
    let keys = [old, new].map(|chunk| {
        let has_integers = globals_are_an_upvalue(&chunk.dialect);
        let (mut keys, mut left) = (Vec::new(), vec![&chunk.main_proto]);
        while let Some(function) = left.pop() {
            keys.push((
                function.path.clone(),
                FunctionKey::new(function, has_integers),
            ));
            left.extend(function.protos.iter().rev());
        }
        keys
    });
    let mut counts: HashMap<_, [usize; 2]> = HashMap::new();
    for (file, keys) in keys.iter().enumerate() {
        for (_, key) in keys {
            counts.entry(key).or_default()[file] += 1;
        }
    }
    let mut numbers = HashMap::new();
    for (_, key) in keys[0]
        .iter()
        .filter(|(_, key)| counts[key][0] == counts[key][1])
    {
        let next = numbers.len();
        numbers.entry(key).or_insert(next);
    }
    [&keys[0], &keys[1]].map(|keys| {
        keys.iter()
            .filter_map(|(path, key)| Some((path.clone(), *numbers.get(key)?)))
            .collect()
    })
}

/// The start of a call that is known and has to be the same for two calls to match.
fn start_of(form: &str) -> Option<&str> {
    let start = &form[..form.find('(')?];
    (!start.contains(UNKNOWN)).then_some(start)
}

/// Whether two descriptions can be of the same thing, with anything where one has an unknown part.
///
/// Parts inside each other are compared up to `depth`. Below that, more can be the same. `left` is
/// how many more bytes may be looked at. At 0 the answer is yes, and means nothing.
fn can_be_same(a: &str, b: &str, depth: usize, left: &mut usize) -> bool {
    *left = left.saturating_sub(a.len() + b.len() + BYTES_PER_FORM);
    if *left == 0 {
        return true;
    }
    let is_possible = match (a.contains(UNKNOWN), b.contains(UNKNOWN)) {
        (false, false) => return a == b,
        (true, false) => fits(a, b),
        (false, true) => fits(b, a),
        // An unknown part of each can be all that the other has between its first and its last, so
        // only the ends have to agree.
        (true, true) => {
            let start = |form: &str| form.find(UNKNOWN).unwrap_or(form.len());
            let end = |form: &str| form.rfind(UNKNOWN).map_or(0, |at| at + UNKNOWN.len_utf8());
            let (a_start, b_start) = (&a[..start(a)], &b[..start(b)]);
            let (a_end, b_end) = (&a[end(a)..], &b[end(b)..]);
            (a_start.starts_with(b_start) || b_start.starts_with(a_start))
                && (a_end.ends_with(b_end) || b_end.ends_with(a_end))
        }
    };
    if !is_possible || depth == 0 {
        return is_possible;
    }
    // What is unknown is a value or some values, so it has both brackets of a pair or neither.
    // The last brackets of both are then the same pair.
    match (last_list(a), last_list(b)) {
        (Some((a_head, a_items)), Some((b_head, b_items))) => {
            can_be_same(a_head, b_head, depth - 1, left)
                && lists_can_be_same(&a_items, &b_items, depth - 1, left)
        }
        _ => true,
    }
}

/// Whether two lists can be the same. An item that is unknown can also be several, so only what is
/// before the first and after the last of them is compared.
fn lists_can_be_same(a: &[&str], b: &[&str], depth: usize, left: &mut usize) -> bool {
    let is_unknown = |item: &&str| item.chars().eq([UNKNOWN]);
    // Known items before and after the unknown ones, and the fewest there can be. Only at the end
    // can an unknown item be none.
    let counts = |items: &[&str]| {
        let before = items.iter().take_while(|item| !is_unknown(item)).count();
        let after = items.iter().rev().take_while(|item| !is_unknown(item));
        let least = items.len() - usize::from(items.last().is_some_and(is_unknown));
        (before, after.count(), least)
    };
    let ((a_before, a_after, a_least), (b_before, b_after, b_least)) = (counts(a), counts(b));
    let (a_all, b_all) = (a_before == a.len(), b_before == b.len());
    if a_all && b_least > a.len() || b_all && a_least > b.len() {
        return false;
    }
    let before = a_before.min(b_before);
    // Without an unknown item, the first pass looks at all.
    let after = if a_all && b_all {
        0
    } else {
        a_after.min(b_after)
    };
    a.iter()
        .zip(b)
        .take(before)
        .chain(a.iter().rev().zip(b.iter().rev()).take(after))
        .all(|(a, b)| can_be_same(a, b, depth, left))
}

/// For a description that ends in a list in brackets, all before the list, and its items.
fn last_list(form: &str) -> Option<(&str, Vec<&str>)> {
    if !form.ends_with([')', '}', ']']) {
        return None;
    }
    // Start of the last list outside any other, and of each of its items.
    let (mut list, mut items) = (0, Vec::new());
    let (mut depth, mut is_text, mut is_escaped) = (0_usize, false, false);
    for (at, byte) in form.bytes().enumerate() {
        match byte {
            _ if is_escaped => is_escaped = false,
            b'\\' if is_text => is_escaped = true,
            b'"' => is_text = !is_text,
            _ if is_text => {}
            b'(' | b'{' | b'[' => {
                if depth == 0 {
                    (list, items) = (at, vec![at + 1]);
                }
                depth += 1;
            }
            b')' | b'}' | b']' => depth = depth.checked_sub(1)?,
            b',' if depth == 1 => items.push(at + 1),
            _ => {}
        }
    }
    if depth != 0 || is_text {
        return None;
    }
    let end = form.len() - 1;
    if form[list + 1..end].is_empty() {
        items.clear();
    }
    let ends = items.iter().skip(1).map(|next| next - 1).chain([end]);
    let items = items
        .iter()
        .zip(ends)
        .map(|(&start, end)| form[start..end].trim_start());
    Some((&form[..list], items.collect()))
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
#[derive(Default)]
struct File {
    /// The forms of each, and whether one of its values is the result of a condition.
    calls: Vec<(ComparableCall, Vec<Form>, bool)>,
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
    fn read(chunk: &Chunk, numbers: &HashMap<ProtoPath, usize>) -> Self {
        let mut left = MAX_FORM_BYTES;
        let mut calls = Vec::new();
        let visited: Result<(), ()> = visit_comparable_calls(chunk, numbers, |mut call| {
            let (forms, has_condition) = forms(&std::mem::take(&mut call.marked));
            let bytes: usize = forms.iter().map(|form| form.text.len()).sum();
            left = left
                .checked_sub(bytes + call.expression.len() + BYTES_PER_CALL)
                .ok_or(())?;
            calls.push((call, forms, has_condition));
            Ok(())
        });
        Self {
            calls,
            is_limited: visited.is_err(),
        }
    }

    fn index(&self) -> Index<'_> {
        let mut index = Index::default();
        for form in self.calls.iter().flat_map(|(_, forms, _)| forms) {
            let form = &form.text[..];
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
        let mut can_be_same = |other: &str| can_be_same(form, other, MAX_DEPTH, left);
        let found = if has_unknown && start.is_none() {
            self.all.keys().any(|other| can_be_same(other))
        } else {
            // Without a known start, a call can be any other.
            [self.by_start.get(&start), self.by_start.get(&None)]
                .into_iter()
                .flatten()
                .flat_map(|(all, unknown)| if has_unknown { all } else { unknown })
                .any(|other| can_be_same(other))
        };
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
    let [old_numbers, new_numbers] = function_numbers(old, new);
    let old = File::read(old, &old_numbers);
    let new = if old.is_limited {
        File::default()
    } else {
        File::read(new, &new_numbers)
    };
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
        let (mut only, mut unsure, mut partly_known) = (Vec::new(), Vec::new(), Vec::new());
        for (call, forms, has_condition) in &file.calls {
            let (mut missing, mut found) = (Vec::new(), HashSet::<usize>::new());
            let (mut is_unsure, mut is_partly_known) = (false, *has_condition);
            for form in forms {
                if left == 0 {
                    break;
                }
                match other.find(&form.text, &mut left) {
                    Match::Same => {}
                    Match::PartlyKnown => is_partly_known = true,
                    Match::Unsure => is_unsure = true,
                    Match::None => {
                        missing.push(form);
                        continue;
                    }
                }
                found.extend(&form.options);
            }
            let has_none = missing.len() == forms.len();
            // Two choices can depend on one condition. Then not every combination can happen, and
            // only a value that is nowhere in the other file is surely missing.
            let is_lost = |form: &&Form| form.options.iter().any(|option| !found.contains(option));
            let is_missing = has_none || missing.iter().any(is_lost);
            is_unsure |= !missing.is_empty();
            if is_missing && !has_none {
                missing.retain(is_lost);
            }
            let listed = |missing: &[&Form]| UnmatchedCall {
                call_id: call.call_id.clone(),
                byte_offset: call.byte_offset,
                expression: call.expression.clone(),
                missing_forms: missing
                    .iter()
                    .take(MAX_LISTED_FORMS)
                    .map(|form| shown(&form.text))
                    .collect(),
            };
            if is_missing {
                only.push(listed(if has_none { &[] } else { &missing }));
            } else if is_unsure {
                unsure.push(listed(&missing));
            } else if is_partly_known {
                partly_known.push(listed(&[]));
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
    // Forms of which two calls in the old file may not be two of the same. They can differ in a
    // part that is not known, or be a combination of choices that never happens.
    let uncertain: HashSet<&str> = old
        .calls
        .iter()
        .flat_map(|(_, forms, has_condition)| forms.iter().map(move |form| (form, *has_condition)))
        .filter(|(form, has_condition)| {
            *has_condition || form.options.len() > 1 || form.text.contains(UNKNOWN)
        })
        .map(|(form, _)| &form.text[..])
        .collect();
    let listed = comparison.only_old.iter().chain(&comparison.unsure_old);
    let listed: HashSet<StableId> = listed.map(|call| call.call_id.clone()).collect();
    let (mut seen, mut perhaps_fewer) = (HashSet::new(), HashSet::new());
    for (call, forms, _) in &old.calls {
        for form in forms {
            let old_places = old_index.all[&form.text[..]];
            let new_places = new_index.all.get(&form.text[..]).copied().unwrap_or(0);
            if new_places == 0 || new_places >= old_places || seen.contains(&form.text) {
                continue;
            }
            if uncertain.contains(&form.text[..]) {
                // Another call with this form can say so if this one is listed already.
                if listed.contains(&call.call_id) {
                    continue;
                }
                seen.insert(&form.text);
                if perhaps_fewer.insert(call.call_id.clone()) {
                    comparison.unsure_old.push(UnmatchedCall {
                        call_id: call.call_id.clone(),
                        byte_offset: call.byte_offset,
                        expression: call.expression.clone(),
                        missing_forms: Vec::new(),
                    });
                }
                continue;
            }
            seen.insert(&form.text);
            comparison.fewer_places.push(RepeatedCall {
                call_id: call.call_id.clone(),
                byte_offset: call.byte_offset,
                expression: match forms.len() {
                    1 => call.expression.clone(),
                    _ => shown(&form.text),
                },
                old_places,
                new_places,
            });
        }
    }
    comparison
        .partly_known
        .retain(|call| !perhaps_fewer.contains(&call.call_id));
    comparison.unsure_old.sort_by_key(|call| call.byte_offset);
    comparison.is_limited = left == 0;
    comparison
}

#[cfg(test)]
mod tests {
    use super::{can_be_same, fits, forms, last_list, MAX_DEPTH, UNKNOWN};

    #[test]
    fn every_choice_gives_a_form() {
        let texts =
            |marked| -> Vec<String> { forms(marked).0.into_iter().map(|form| form.text).collect() };
        let text = "f(\u{1}a\u{2}g(\u{1}b\u{2}c\u{3})\u{3}, d)";
        assert_eq!(texts(text), ["f(a, d)", "f(g(b), d)", "f(g(c), d)"]);
        // Cut inside a choice.
        assert_eq!(texts("f(\u{1}a\u{2}b"), [format!("f({UNKNOWN}")]);
        // Too many.
        let choice = "\u{1}a\u{2}b\u{3}".repeat(7);
        let forms = forms(&choice).0;
        assert_eq!(forms.len(), 64);
        assert!(forms.iter().all(|form| form.text.ends_with(UNKNOWN)));
    }

    #[test]
    fn an_unknown_part_fits_anything() {
        let pattern = format!("f({UNKNOWN}, {UNKNOWN}x)");
        assert!(fits(&pattern, "f(1, 2, x)"));
        assert!(!fits(&pattern, "f(1, 2)"));
        assert!(!fits(&pattern, "g(1, x)"));
        assert!(fits("f(x)", "f(x)") && !fits("f(x)", "f(x) "));
    }

    #[test]
    fn unknown_parts_in_different_places_can_be_the_same_call() {
        let same = |a: &str, b: &str| {
            let [a, b] = [a, b].map(|form| form.replace('?', &UNKNOWN.to_string()));
            let is_same = can_be_same(&a, &b, MAX_DEPTH, &mut 100_000);
            assert_eq!(is_same, can_be_same(&b, &a, MAX_DEPTH, &mut 100_000));
            is_same
        };
        assert!(same("f(?, 1)", "f(2, ?)"));
        assert!(same("f(g(?), x, h(?))", "f(?, h(y))"));
        assert!(!same("f(1, ?)", "f(2, ?)"));
        assert!(!same("f(?, 1)", "f(?, 2)"));
        assert!(!same("f(?).x(1)", "f(?).y(1)"));
        assert!(same("f(?)", "f(1, 2)") && !same("f(?)", "g(1)"));
        assert!(same("f(1)", "f(1)") && !same("f(1)", "f(2)"));
        // One value or several, but not a part of the text around it.
        assert!(!same("?.require(\"os\").tmpname()", "?.assert(?)"));
        assert!(!same("f(1, ?.a(2))", "f(?, 3, g(?, 2))"));
        assert!(!same("f(?.x, 1)", "f(?.y, 1)"));
        assert!(!same("f(?.x)", "f(?.x, ?.x)") && same("f(?.x)", "f(?.x, ?)"));
        assert!(!same("f(?, 1)", "f(1)") && !same("f(?, 1, 2)", "f(2)"));
        assert!(same("f({a = ?, b = 1})", "f({a = g(?), b = ?})"));
        assert!(same("f(\"(\", ?)", "f(?, \")\")"));
        assert!(same("?(1)", "f(?.x)(?)"));
        // Cut in the middle.
        assert!(same("f(g(1, ?", "f(g(1, 2), ?)"));
    }

    #[test]
    fn nested_lists_are_looked_at_once_for_each_level() {
        let nested = |inner: &str| {
            let call = (0..MAX_DEPTH).fold(inner.to_string(), |call, _| {
                format!("g({UNKNOWN}[1], {call}, {UNKNOWN}[3])")
            });
            format!("f({call})")
        };
        let (a, b) = (nested("1"), nested("2"));
        let mut left = usize::MAX;
        can_be_same(&a, &b, MAX_DEPTH, &mut left);
        let looked_at = usize::MAX - left;
        assert!(looked_at < 60 * a.len(), "{looked_at} for {}", a.len());
    }

    #[test]
    fn the_last_list_is_the_one_outside_all_others() {
        let list = |form| last_list(form).map(|(head, items)| (head, items.join("|")));
        assert_eq!(list("f(a)(b, {c, d})"), Some(("f(a)", "b|{c, d}".into())));
        assert_eq!(list(r#"f("\"),(", x)"#), Some(("f", r#""\"),("|x"#.into())));
        assert_eq!(list("f()"), Some(("f", String::new())));
        assert_eq!(list("f(a).b"), None);
        assert_eq!(list("f(a))"), None);
        assert_eq!(list("f((a)"), None);
    }
}
