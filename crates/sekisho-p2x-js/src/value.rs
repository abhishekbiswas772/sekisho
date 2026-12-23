//! What is known about a value.

use crate::catalog as cat;
use crate::ir::Name;
use sekisho_p2x::flow::{Family, Taints};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

const MAX_FIELDS: usize = 200;
const MAX_LEVELS: u8 = 5;
const MAX_FUNCS: usize = 24;
const MAX_TEXT: usize = 400;
/// Field that stands for every element whose key is not known.
pub const ANY: &str = "*";

/// The taints are those of the unknown parts; known fields have their own.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Value {
    pub taints: Taints,
    pub fields: Option<Rc<BTreeMap<Name, Value>>>,
    pub levels: u8,
    pub constant: bool,
    /// The text, or if `whole` is false its shape with `x` for each unknown piece.
    pub text: Option<Name>,
    pub whole: bool,
    /// A fixed piece holds an HTML tag.
    pub html: bool,
    /// Flags of a regular expression, whose pattern is in `text`.
    pub regex: Option<Name>,
    /// Name of something that comes from a package or the runtime.
    pub path: Option<Name>,
    pub funcs: Option<Rc<BTreeSet<u32>>>,
    pub class: Option<u32>,
    pub instance: Option<u32>,
    /// A variable that a check on this value also vouches for, and in which families.
    pub link: Option<(u32, u8)>,
}

impl Value {
    pub fn of(taints: Taints) -> Self {
        Self { taints, ..Self::default() }
    }

    pub fn constant() -> Self {
        Self { constant: true, ..Self::default() }
    }

    pub fn text(text: &str) -> Self {
        Self { constant: true, whole: true, html: cat::HTML_TAG.is_match(text), text: Some(text.into()), ..Self::default() }
    }

    pub fn named(path: String) -> Self {
        Self { path: (path.len() < 300).then(|| path.into()), ..Self::default() }
    }

    pub fn func(id: u32) -> Self {
        Self { funcs: Some(Rc::new(BTreeSet::from([id]))), ..Self::constant() }
    }

    /// A list or map of values like this one.
    pub fn many(self) -> Self {
        let mut out = Self::default();
        out.put(&self);
        out
    }

    pub fn fields(&self) -> impl Iterator<Item = (&Name, &Value)> {
        self.fields.iter().flat_map(|f| f.iter())
    }

    pub fn field(&self, name: &str) -> Option<&Value> {
        self.fields.as_ref()?.get(name)
    }

    /// The value on either of two control-flow paths.
    pub fn join(&mut self, other: &Self) {
        self.taints.join(&other.taints);
        if let Some(theirs) = &other.fields {
            match &mut self.fields {
                None => self.fields = Some(theirs.clone()),
                Some(ours) if Rc::ptr_eq(ours, theirs) => {}
                Some(ours) => {
                    let ours = Rc::make_mut(ours);
                    for (k, v) in theirs.iter() {
                        ours.entry(k.clone()).and_modify(|o| o.join(v)).or_insert_with(|| v.clone());
                    }
                }
            }
            self.levels = self.levels.max(other.levels);
        }
        self.constant &= other.constant;
        if self.text != other.text || self.regex != other.regex {
            (self.text, self.whole, self.regex) = (None, false, None);
        }
        self.whole &= other.whole;
        self.html |= other.html;
        if let Some(theirs) = &other.funcs {
            match &mut self.funcs {
                None => self.funcs = Some(theirs.clone()),
                Some(ours) => {
                    let new: Vec<_> = theirs.difference(ours).take(MAX_FUNCS.saturating_sub(ours.len())).copied().collect();
                    if !new.is_empty() {
                        Rc::make_mut(ours).extend(new);
                    }
                }
            }
        }
        // Either may be right. The choice only must not depend on the order.
        self.path = match (self.path.take(), &other.path) {
            (Some(a), Some(b)) => Some(if a <= *b { a } else { b.clone() }),
            (a, b) => a.or_else(|| b.clone()),
        };
        self.class = self.class.max(other.class);
        self.instance = self.instance.max(other.instance);
        if self.link != other.link {
            self.link = None;
        }
    }

    pub fn joined(mut self, other: &Self) -> Self {
        self.join(other);
        self
    }

    pub fn set(&mut self, key: Name, value: Value) {
        let value = if value.levels + 1 >= MAX_LEVELS {
            Value { constant: value.is_constant(), funcs: value.funcs.clone(), path: value.path.clone(), ..Value::of(value.all()) }
        } else {
            value
        };
        self.levels = self.levels.max(value.levels + 1);
        let fields = Rc::make_mut(self.fields.get_or_insert_default());
        if fields.len() >= MAX_FIELDS && !fields.contains_key(&key) {
            fields.entry(ANY.into()).and_modify(|v| v.join(&value)).or_insert(value);
        } else {
            fields.insert(key, value);
        }
    }

    /// Adds something under a key that is not known.
    pub fn put(&mut self, value: &Value) {
        let all = self.field(ANY).cloned().map_or_else(|| value.clone(), |v| v.joined(value));
        self.set(ANY.into(), all);
    }

    /// Taints of the value and of everything in it.
    pub fn all(&self) -> Taints {
        let mut out = self.taints.clone();
        self.fields().for_each(|(_, v)| out.join(&v.all()));
        out
    }

    pub fn is_tainted(&self) -> bool {
        !self.taints.is_empty() || self.fields().any(|(_, v)| v.is_tainted())
    }

    pub fn is_constant(&self) -> bool {
        let fixed = self.constant || self.path.is_some() || self.funcs.is_some() || self.class.is_some();
        fixed && self.taints.is_empty() && self.fields().all(|(_, v)| v.is_constant())
    }

    pub fn element(&self) -> Value {
        let mut parts = self.fields().map(|(_, v)| v);
        let Some(first) = parts.next() else { return Value::of(self.taints.clone()) };
        let mut out = parts.fold(first.clone(), |a, b| a.joined(b));
        out.taints.join(&self.taints);
        out
    }

    /// Elements 0, 1, ... as far as they are known.
    pub fn items(&self) -> Vec<Value> {
        (0..).map_while(|i: usize| self.field(&i.to_string()).cloned()).collect()
    }

    pub fn marked(&self, settled: u8, partial: u8) -> Value {
        let mut out = self.clone();
        out.taints = out.taints.marked(settled, partial).live();
        if let Some(fields) = &mut out.fields {
            Rc::make_mut(fields).values_mut().for_each(|v| *v = v.marked(settled, partial));
        }
        out
    }

    /// The whole text, if it is known.
    pub fn whole_text(&self) -> Option<&str> {
        self.text.as_deref().filter(|_| self.whole && self.regex.is_none())
    }

    pub fn is_callable(&self) -> bool {
        self.funcs.is_some() || self.path.as_ref().is_some_and(|p| !p.ends_with(')'))
    }
}

/// A template or a sum of strings.
pub fn concat(parts: &[Value]) -> Value {
    let mut out = Value { whole: true, constant: true, ..Value::default() };
    let mut shape = String::new();
    for part in parts {
        let mut taints = part.all();
        if cat::FIXED_HOST.is_match(&shape) {
            taints = taints.marked(Family::Url.bit(), 0);
        }
        match &part.text {
            Some(text) if shape.len() < MAX_TEXT => shape.extend(text.chars().take(MAX_TEXT)),
            // Our own setting at the start is taken for an address of ours.
            _ => shape += if shape.is_empty() && taints.is_empty() { "https://h" } else { "x" },
        }
        out.whole &= part.whole;
        out.constant &= part.is_constant();
        out.html |= part.html;
        out.taints.join(&taints);
    }
    out.whole &= shape.len() < MAX_TEXT;
    out.html |= cat::HTML_TAG.is_match(&shape);
    out.text = Some(shape.into());
    out
}

/// A value that passed a schema: numbers and members of an enum cannot carry anything.
pub fn fitted(schema: &Value, value: &Value) -> Value {
    if schema.path.as_ref().is_some_and(|p| cat::SAFE_SCHEMA.is_match(p)) {
        return Value::default();
    }
    if schema.fields.is_none() {
        return value.clone();
    }
    let mut out = value.clone();
    for (key, field) in schema.fields() {
        let part = value.field(key).cloned().unwrap_or_else(|| Value::of(value.taints.clone()));
        out.set(key.clone(), fitted(field, &part));
    }
    out
}
