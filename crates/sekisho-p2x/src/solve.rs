//! Worklist over functions and module bodies. A unit is walked again when a summary or shared value it read has changed.

use crate::flow::{Env, Family, Kind, Origin, Taint, Value, take_overflow};
use crate::project::Project;
use crate::walk::Walker;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::rc::Rc;
use std::time::{Duration, Instant};

const MAX_VISITS: u32 = 24;
const MAX_EFFECTS: usize = 256;
const MAX_TIME: Duration = Duration::from_secs(30);

/// A place in the scanned code where a value is used dangerously. `weak`: 0 plain, 1 depends on context, 2 mostly harmless.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    pub family: Family,
    pub module: u32,
    pub line: u32,
    pub name: Rc<str>,
    pub weak: u8,
}

/// Variables that outlive one function.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    Global(u32, Rc<str>),
    Attr(u32, Rc<str>),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    Sink(Hit),
    Store(Key),
}

pub type Effects = BTreeMap<(Origin, Target), Taint>;

/// What a check inside a function proves about an argument: families settled, families partly covered.
pub type Proof = (u8, u8);

#[derive(Clone, Default, PartialEq)]
pub struct Summary<'a> {
    pub returns: Value<'a>,
    /// Where parameters end up.
    pub effects: Rc<Effects>,
    /// Per parameter: what holds once the call returns, and once it returned something true.
    pub on_return: Vec<Proof>,
    pub on_true: Vec<Proof>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Dep {
    Summary(u32),
    Closure(u32),
    Store(Key),
}

#[derive(Default)]
struct Store<'a> {
    parts: BTreeMap<u32, Value<'a>>,
    merged: Value<'a>,
}

pub struct Source {
    pub module: u32,
    pub line: u32,
    pub name: String,
    /// The prompt contains something that is not a constant.
    pub controllable: bool,
    /// Taken for model output by naming convention only.
    pub guess: bool,
}

pub struct State<'a> {
    pub sources: Vec<Source>,
    source_ids: HashMap<(u32, u32, String), u32>,
    summaries: Vec<Summary<'a>>,
    closures: Vec<Option<Env<'a>>>,
    stores: HashMap<Key, Store<'a>>,
    written: Vec<BTreeSet<Key>>,
    readers: HashMap<Dep, BTreeSet<u32>>,
    queue: VecDeque<u32>,
    queued: Vec<bool>,
    pub hits: Vec<BTreeMap<(u32, Hit), Taint>>,
    pub deadline: Instant,
    /// (module, reason) for everything given up on.
    pub gaps: BTreeSet<(u32, &'static str)>,
}

impl<'a> State<'a> {
    fn read(&mut self, dep: Dep, unit: u32) {
        self.readers.entry(dep).or_default().insert(unit);
    }

    fn changed(&mut self, dep: &Dep) {
        for &unit in self.readers.get(dep).into_iter().flatten() {
            if !std::mem::replace(&mut self.queued[unit as usize], true) {
                self.queue.push_back(unit);
            }
        }
    }

    pub fn summary(&mut self, func: u32, unit: u32) -> Summary<'a> {
        self.read(Dep::Summary(func), unit);
        self.summaries[func as usize].clone()
    }

    pub fn store(&mut self, key: &Key, unit: u32) -> Option<Value<'a>> {
        self.read(Dep::Store(key.clone()), unit);
        self.stores.get(key).map(|s| s.merged.clone())
    }

    pub fn closure(&mut self, func: u32, unit: u32) -> Option<Env<'a>> {
        self.read(Dep::Closure(func), unit);
        self.closures[func as usize].clone()
    }

    fn set_closure(&mut self, func: u32, env: Env<'a>) {
        if self.closures[func as usize].as_ref() != Some(&env) {
            self.closures[func as usize] = Some(env);
            self.changed(&Dep::Closure(func));
        }
    }

    pub fn source(&mut self, at: u32, source: Source) -> Origin {
        let next = self.sources.len() as u32;
        let id = *self.source_ids.entry((source.module, at, source.name.clone())).or_insert(next);
        if id == next {
            self.sources.push(source);
        } else {
            self.sources[id as usize] = source;
        }
        Origin::Source(id)
    }

    /// Replaces what `unit` wrote on its previous walk.
    fn write(&mut self, unit: u32, values: BTreeMap<Key, Value<'a>>) {
        let before = std::mem::replace(&mut self.written[unit as usize], values.keys().cloned().collect());
        let gone: Vec<_> = before.into_iter().filter(|k| !values.contains_key(k)).collect();
        for (key, value) in values.into_iter().map(|(k, v)| (k, Some(v))).chain(gone.into_iter().map(|k| (k, None))) {
            let store = self.stores.entry(key.clone()).or_default();
            let same = match &value {
                Some(v) => store.parts.get(&unit) == Some(v),
                None => false,
            };
            if same {
                continue;
            }
            match value {
                Some(v) => store.parts.insert(unit, v),
                None => store.parts.remove(&unit),
            };
            let merged = store.parts.values().cloned().reduce(|mut a, b| {
                a.join(&b);
                a
            });
            let merged = merged.unwrap_or_default();
            if merged != store.merged {
                store.merged = merged;
                self.changed(&Dep::Store(key));
            }
        }
    }
}

pub fn solve<'a>(project: &Project<'a>) -> State<'a> {
    let funcs = project.funcs.len();
    let units = funcs + project.modules.len();
    let mut state = State {
        sources: Vec::new(),
        source_ids: HashMap::new(),
        summaries: vec![Summary::default(); funcs],
        closures: vec![None; funcs],
        stores: HashMap::new(),
        written: vec![BTreeSet::new(); units],
        readers: HashMap::new(),
        // Module bodies first: they define the constants that functions check against.
        queue: (funcs as u32..units as u32).chain(0..funcs as u32).collect(),
        queued: vec![true; units],
        hits: vec![BTreeMap::new(); units],
        deadline: Instant::now() + MAX_TIME,
        gaps: BTreeSet::new(),
    };
    let mut visits = vec![0u32; units];
    while let Some(unit) = state.queue.pop_front() {
        state.queued[unit as usize] = false;
        let func = ((unit as usize) < funcs).then_some(unit);
        let module = func.map_or_else(|| unit - funcs as u32, |f| project.funcs[f as usize].module);
        if Instant::now() > state.deadline {
            state.gaps.insert((module, "analysis time limit reached"));
            continue;
        }
        visits[unit as usize] += 1;
        if visits[unit as usize] > MAX_VISITS {
            state.gaps.insert((module, "call graph too tangled, not followed to the end"));
            continue;
        }
        let mut out = Walker::new(project, &mut state, module, func, unit).run();
        if take_overflow() {
            state.gaps.insert((module, "a value has too many sources, some are not told apart"));
        }
        if out.cut {
            state.gaps.insert((module, "code too complex, analysis cut short"));
        }
        if out.summary.effects.len() > MAX_EFFECTS {
            state.gaps.insert((module, "a function reaches too many sinks, some were dropped"));
            let effects = Rc::make_mut(&mut out.summary.effects);
            let mut keys: Vec<_> = effects.keys().cloned().collect();
            // Sinks matter more than variables that may lead to one.
            keys.sort_by_key(|(_, target)| matches!(target, Target::Store(_)));
            keys.iter().skip(MAX_EFFECTS).for_each(|k| {
                effects.remove(k);
            });
        }
        state.hits[unit as usize] = out.hits;
        state.write(unit, out.writes);
        out.closures.into_iter().for_each(|(f, env)| state.set_closure(f, env));
        if let Some(f) = func
            && state.summaries[f as usize] != out.summary
        {
            state.summaries[f as usize] = out.summary;
            state.changed(&Dep::Summary(f));
        }
    }
    state
}

pub struct Walked<'a> {
    pub summary: Summary<'a>,
    pub hits: BTreeMap<(u32, Hit), Taint>,
    pub writes: BTreeMap<Key, Value<'a>>,
    pub closures: BTreeMap<u32, Env<'a>>,
    pub cut: bool,
}

impl Kind {
    pub fn is_known(self) -> bool {
        self != Self::Unknown
    }
}
