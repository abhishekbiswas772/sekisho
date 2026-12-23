//! Taint values and environments: a small lattice whose join keeps the least safe path.

use ruff_python_ast::Expr;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::ops::Range;
use std::rc::Rc;

pub const FAMILIES: usize = 7;
pub const ALL: u8 = (1 << FAMILIES) - 1;
pub const MAX_TAINTS: usize = 32;
const MAX_STEPS: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    Cmd,
    Code,
    Sql,
    File,
    Url,
    Web,
    Mail,
}

impl Family {
    pub fn bit(self) -> u8 {
        1 << self as u8
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Origin {
    Source(u32),
    Param { func: u32, index: u32 },
}

/// One hop of a trace. `returned` marks a value coming back out of `func`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Step {
    pub module: u32,
    pub line: u32,
    pub func: u32,
    pub returned: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Taint {
    pub origin: Origin,
    /// Families a sanitizer has made safe.
    pub settled: u8,
    /// Families for which a check helps but does not settle the matter.
    pub partial: u8,
    /// The path was canonicalised, so a containment check means something.
    pub resolved: bool,
    pub via: Vec<Step>,
}

impl Taint {
    pub fn new(origin: Origin) -> Self {
        Self { origin, settled: 0, partial: 0, resolved: false, via: Vec::new() }
    }

    /// Two routes to the same place: assume the attacker takes the worse one.
    pub fn join(&mut self, other: &Self) {
        self.partial = (self.partial | self.settled) & (other.partial | other.settled);
        self.settled &= other.settled;
        self.partial &= !self.settled;
        self.resolved &= other.resolved;
        if (other.via.len(), &other.via) < (self.via.len(), &self.via) {
            self.via.clone_from(&other.via);
        }
    }

    /// `self` is an actual argument, `formal` what the callee did with the parameter it lands in.
    pub fn through(&self, formal: &Self, step: Step) -> Self {
        let mut via = self.via.clone();
        for step in std::iter::once(step).chain(formal.via.iter().copied()) {
            if via.len() < MAX_STEPS && !via.contains(&step) {
                via.push(step);
            }
        }
        let settled = self.settled | formal.settled;
        Self { origin: self.origin, settled, partial: (self.partial | formal.partial) & !settled, resolved: self.resolved || formal.resolved, via }
    }
}

thread_local!(static OVERFLOW: Cell<bool> = const { Cell::new(false) });

/// True if any value lost an origin to the cap since the last call.
pub fn take_overflow() -> bool {
    OVERFLOW.with(|o| o.replace(false))
}

/// Sorted by origin, one entry per origin.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Taints(Option<Rc<Vec<Taint>>>);

impl Taints {
    pub fn one(taint: Taint) -> Self {
        Self(Some(Rc::new(vec![taint])))
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Taint> {
        self.0.as_deref().map_or(&[][..], Vec::as_slice).iter()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    pub fn add(&mut self, taint: Taint) {
        self.join(&Self::one(taint));
    }

    pub fn join(&mut self, other: &Self) {
        let Some(theirs) = &other.0 else { return };
        let Some(ours) = &mut self.0 else {
            self.0 = Some(theirs.clone());
            return;
        };
        if Rc::ptr_eq(ours, theirs) {
            return;
        }
        let ours = Rc::make_mut(ours);
        for t in theirs.iter() {
            match ours.binary_search_by_key(&t.origin, |o| o.origin) {
                Ok(at) => ours[at].join(t),
                Err(_) if ours.len() >= MAX_TAINTS => {
                    OVERFLOW.with(|o| o.set(true));
                    // Which source it was is lost, that something unsafe arrives is not.
                    if let Some(last) = ours.iter_mut().rfind(|o| matches!((o.origin, t.origin), (Origin::Source(_), Origin::Source(_)))) {
                        last.join(t);
                    }
                }
                Err(at) => ours.insert(at, t.clone()),
            }
        }
    }

    pub fn map(&self, change: impl Fn(&mut Taint)) -> Self {
        let mut out = self.clone();
        if let Some(taints) = &mut out.0 {
            Rc::make_mut(taints).iter_mut().for_each(change);
        }
        out
    }

    pub fn filter(&self, keep: impl Fn(&Taint) -> bool) -> Self {
        if self.iter().all(&keep) {
            return self.clone();
        }
        let kept: Vec<_> = self.iter().filter(|t| keep(t)).cloned().collect();
        Self((!kept.is_empty()).then(|| Rc::new(kept)))
    }

    pub fn marked(&self, settled: u8, partial: u8) -> Self {
        self.map(|t| {
            t.settled |= settled;
            t.partial = (t.partial | partial) & !t.settled;
        })
    }

    /// Values that were proven to be one of our own constants carry no taint any more.
    pub fn live(&self) -> Self {
        self.filter(|t| t.settled != ALL)
    }
}

/// What a value is known to be, beyond its taint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    #[default]
    Unknown,
    Func(u32),
    ClassObject(u32),
    Instance(u32),
    Module(u32),
    Model,
    Path,
    Db,
    Http,
    Mail,
    Message,
    /// A Jinja environment or template without autoescaping.
    RawTemplate,
}

/// The variable a value was computed from. A check on one side can then vouch for the other.
#[derive(Clone, Debug)]
pub struct Link {
    pub place: Rc<str>,
    pub stamp: u32,
    /// Families for which a check on this value also proves something about `place`.
    pub back: u8,
}

#[derive(Clone, Debug, Default)]
pub struct Value<'a> {
    pub taints: Taints,
    pub constant: bool,
    /// Defining expression and the module it stands in.
    pub bind: Option<(u32, &'a Expr)>,
    pub kind: Kind,
    /// Changes on every assignment, so a check cannot vouch for a later value.
    pub stamp: u32,
    pub link: Option<Link>,
}

/// Stamps and links are bookkeeping of one walk and must not keep a fixpoint from settling.
impl PartialEq for Value<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.constant == other.constant && self.kind == other.kind && same_bind(self.bind, other.bind) && self.taints == other.taints
    }
}

fn same_bind(a: Option<(u32, &Expr)>, b: Option<(u32, &Expr)>) -> bool {
    match (a, b) {
        (Some((_, a)), Some((_, b))) => std::ptr::eq(a, b),
        (None, None) => true,
        _ => false,
    }
}

impl<'a> Value<'a> {
    pub fn of(taints: Taints) -> Self {
        Self { taints, ..Self::default() }
    }

    pub fn literal() -> Self {
        Self { constant: true, ..Self::default() }
    }

    pub fn kind(kind: Kind) -> Self {
        Self { kind, ..Self::default() }
    }

    /// The value on either of two control-flow paths.
    pub fn join(&mut self, other: &Self) {
        self.taints.join(&other.taints);
        self.constant &= other.constant;
        if !same_bind(self.bind, other.bind) {
            self.bind = None;
        }
        if self.kind == Kind::Unknown {
            self.kind = other.kind;
        }
        if self.stamp != other.stamp {
            self.stamp = self.stamp.max(other.stamp);
            self.link = None;
        }
    }
}

/// Keys are places: `name`, `name.attr`, `name.[key]`.
pub type Env<'a> = Rc<BTreeMap<Rc<str>, Value<'a>>>;

/// Keys strictly below `place`. `.` sorts directly before `/`.
pub fn below(place: &str) -> Range<Rc<str>> {
    format!("{place}.").into()..format!("{place}/").into()
}
