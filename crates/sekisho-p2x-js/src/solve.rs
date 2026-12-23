//! The scanned project, and a worklist over its functions and module bodies.
//!
//! A unit is walked again when a summary or shared value it read has changed.

use crate::ir::{self, Name};
use crate::value::Value;
use crate::walk::Walker;
use sekisho_core::finding::Finding;
use sekisho_p2x::flow::{Origin, Taint, take_overflow};
use sekisho_p2x::incomplete;
use sekisho_p2x::report::{Hit, Quotes, Route, Source};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::rc::Rc;
use std::time::{Duration, Instant};

const MAX_VISITS: u32 = 200;
const MAX_EFFECTS: usize = 1024;
const MAX_TIME: Duration = Duration::from_secs(30);
const EXTENSIONS: [&str; 8] = ["ts", "tsx", "js", "jsx", "mjs", "cjs", "mts", "cts"];

pub struct File {
    pub path: String,
    text: String,
    lines: Vec<u32>,
    pub ir: ir::Module,
    /// Where this file's variables, functions and classes begin in the numbering of the whole project.
    pub vars: u32,
    pub funcs: u32,
    pub classes: u32,
    pub imports: HashMap<Name, u32>,
}

#[derive(Default)]
pub struct Project {
    pub files: Vec<File>,
    /// File of each function and class.
    pub func_file: Vec<u32>,
    pub class_file: Vec<u32>,
    vars: u32,
}

/// Byte offset at which each line starts.
pub fn line_starts(text: &str) -> Vec<u32> {
    std::iter::once(0).chain(text.bytes().enumerate().filter(|(_, b)| *b == b'\n').map(|(i, _)| i as u32 + 1)).collect()
}

/// Paths that a relative import may mean, best first.
pub fn candidates(from: &str, name: &str) -> Vec<String> {
    let mut parts: Vec<&str> = from.split('/').filter(|p| !p.is_empty() && *p != ".").collect();
    parts.pop();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|p| *p != "..") => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let start = ["/", "./"].into_iter().find(|p| from.starts_with(p)).unwrap_or("");
    let base = format!("{start}{}", parts.join("/"));
    let mut out = vec![base.clone()];
    // TypeScript imports `./a.js` and means `a.ts`.
    if let Some((stem, "js" | "jsx" | "mjs" | "cjs")) = base.rsplit_once('.') {
        out.extend(EXTENSIONS.map(|e| format!("{stem}.{e}")));
    }
    out.extend(EXTENSIONS.map(|e| format!("{base}.{e}")));
    out.extend(EXTENSIONS.map(|e| format!("{base}/index.{e}")));
    out
}

impl Project {
    pub fn add(&mut self, path: String, text: String, ir: ir::Module) {
        let text = text.strip_prefix('\u{feff}').map(str::to_string).unwrap_or(text);
        let index = self.files.len() as u32;
        let (funcs, classes) = (self.func_file.len() as u32, self.class_file.len() as u32);
        self.func_file.extend(ir.funcs.iter().map(|_| index));
        self.class_file.extend(ir.classes.iter().map(|_| index));
        let vars = self.vars;
        self.vars += ir.vars.len() as u32;
        self.files.push(File { path, lines: line_starts(&text), text, ir, vars, funcs, classes, imports: HashMap::new() });
    }

    /// Finds the files behind relative imports.
    pub fn link(&mut self) {
        let by_path: HashMap<String, u32> = self.files.iter().enumerate().map(|(i, f)| (f.path.clone(), i as u32)).collect();
        for file in &mut self.files {
            let relative = file.ir.imports.iter().filter(|name| name.starts_with('.'));
            let found = relative.filter_map(|name| Some((name.clone(), *candidates(&file.path, name).iter().find_map(|c| by_path.get(c))?)));
            file.imports = found.collect();
        }
    }

    pub fn func(&self, id: u32) -> &ir::Func {
        let file = &self.files[self.func_file[id as usize] as usize];
        &file.ir.funcs[(id - file.funcs) as usize]
    }

    pub fn class(&self, id: u32) -> &ir::Class {
        let file = &self.files[self.class_file[id as usize] as usize];
        &file.ir.classes[(id - file.classes) as usize]
    }
}

impl Quotes for Project {
    fn path(&self, module: u32) -> &str {
        &self.files[module as usize].path
    }

    fn line_text(&self, module: u32, line: u32) -> &str {
        let file = &self.files[module as usize];
        let start = file.lines.get((line as usize).saturating_sub(1)).copied().unwrap_or(0) as usize;
        let end = file.lines.get(line as usize).map_or(file.text.len(), |&e| e as usize);
        file.text.get(start..end).unwrap_or("").trim()
    }

    fn func(&self, func: u32) -> &str {
        &Project::func(self, func).name
    }
}

/// Values that outlive one walk of one function.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Place {
    Var(u32),
    /// What a variable held when the function that uses it was made.
    Captured(u32, u32),
    /// Field of a class.
    Field(u32, Name),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    Sink(Hit),
    Store(Place),
}

/// Function, parameter slot and where it ends up.
pub type Effects = BTreeMap<(u32, u32, Target), Taint>;
/// Families settled and families partly covered, per parameter position.
pub type Proofs = BTreeMap<u32, (u8, u8)>;

#[derive(Clone, Default, PartialEq)]
pub struct Summary {
    pub returns: Value,
    /// What holds once the call returns, and once it returned something true.
    pub on_return: Proofs,
    pub on_true: Proofs,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Dep {
    Func(u32),
    Store(Place),
}

#[derive(Default)]
struct Store {
    parts: BTreeMap<u32, Value>,
    merged: Option<Value>,
}

pub struct State {
    pub sources: Vec<Source>,
    source_ids: HashMap<(u32, u32, String), u32>,
    /// Parameter position, or one field of the object at that position.
    pub slots: Vec<(u32, Option<Name>)>,
    slot_ids: HashMap<(u32, Option<Name>), u32>,
    summaries: Vec<Summary>,
    /// Per function, by the unit that found them.
    effects: Vec<BTreeMap<u32, Rc<Effects>>>,
    /// Functions to whose effects a unit added on its last walk.
    affected: Vec<BTreeSet<u32>>,
    stores: HashMap<Place, Store>,
    written: Vec<BTreeSet<Place>>,
    readers: HashMap<Dep, BTreeSet<u32>>,
    queue: VecDeque<u32>,
    queued: Vec<bool>,
    hits: Vec<BTreeMap<(u32, Hit), Taint>>,
    pub deadline: Instant,
    /// (file, reason) for everything given up on.
    given_up: BTreeSet<(u32, &'static str)>,
}

impl State {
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

    pub fn summary(&mut self, func: u32, unit: u32) -> (Summary, Vec<Rc<Effects>>) {
        self.read(Dep::Func(func), unit);
        (self.summaries[func as usize].clone(), self.effects[func as usize].values().cloned().collect())
    }

    pub fn load(&mut self, place: &Place, unit: u32) -> Option<Value> {
        self.read(Dep::Store(place.clone()), unit);
        self.stores.get(place)?.merged.clone()
    }

    pub fn slot(&mut self, position: u32, field: Option<Name>) -> u32 {
        let next = self.slots.len() as u32;
        let id = *self.slot_ids.entry((position, field.clone())).or_insert(next);
        if id == next {
            self.slots.push((position, field));
        }
        id
    }

    pub fn source(&mut self, source: Source) -> Origin {
        let next = self.sources.len() as u32;
        let id = *self.source_ids.entry((source.module, source.line, source.name.clone())).or_insert(next);
        if id == next {
            self.sources.push(source);
        } else {
            self.sources[id as usize] = source;
        }
        Origin::Source(id)
    }

    /// Replaces what `unit` wrote on its previous walk.
    fn write(&mut self, unit: u32, values: BTreeMap<Place, Value>) {
        let before = std::mem::replace(&mut self.written[unit as usize], values.keys().cloned().collect());
        let gone: Vec<_> = before.into_iter().filter(|k| !values.contains_key(k)).collect();
        for (place, value) in values.into_iter().map(|(k, v)| (k, Some(v))).chain(gone.into_iter().map(|k| (k, None))) {
            let store = self.stores.entry(place.clone()).or_default();
            if value.is_some() && store.parts.get(&unit) == value.as_ref() {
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
            if merged != store.merged {
                store.merged = merged;
                self.changed(&Dep::Store(place));
            }
        }
    }

    fn write_effects(&mut self, unit: u32, effects: Effects) {
        let mut by_func: BTreeMap<u32, Effects> = BTreeMap::new();
        for (key, taint) in effects {
            by_func.entry(key.0).or_default().insert(key, taint);
        }
        let before = std::mem::replace(&mut self.affected[unit as usize], by_func.keys().copied().collect());
        for func in before.into_iter().filter(|f| !by_func.contains_key(f)) {
            self.effects[func as usize].remove(&unit);
            self.changed(&Dep::Func(func));
        }
        for (func, effects) in by_func {
            if self.effects[func as usize].get(&unit).is_none_or(|e| **e != effects) {
                self.effects[func as usize].insert(unit, Rc::new(effects));
                self.changed(&Dep::Func(func));
            }
        }
    }

    pub fn routes(&self) -> impl Iterator<Item = Route<'_>> {
        self.hits.iter().flatten().map(|((source, hit), taint)| (*source, hit, taint))
    }

    pub fn gaps(&self, project: &Project) -> Vec<Finding> {
        let mut by_reason: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
        self.given_up.iter().for_each(|&(file, why)| by_reason.entry(why).or_default().push(file));
        let finding = |(why, files): (&str, Vec<u32>)| {
            let more = if files.len() > 1 { format!(" (and in {} more files)", files.len() - 1) } else { String::new() };
            incomplete(&project.files[files[0] as usize].path, 0, format!("{why}{more}"))
        };
        by_reason.into_iter().map(finding).collect()
    }
}

pub fn solve(project: &Project) -> State {
    let funcs = project.func_file.len();
    let units = funcs + project.files.len();
    let mut state = State {
        sources: Vec::new(),
        source_ids: HashMap::new(),
        slots: Vec::new(),
        slot_ids: HashMap::new(),
        summaries: vec![Summary::default(); funcs],
        effects: vec![BTreeMap::new(); funcs],
        affected: vec![BTreeSet::new(); units],
        stores: HashMap::new(),
        written: vec![BTreeSet::new(); units],
        readers: HashMap::new(),
        // Module bodies first: they define the constants that functions check against.
        queue: (funcs as u32..units as u32).chain(0..funcs as u32).collect(),
        queued: vec![true; units],
        hits: vec![BTreeMap::new(); units],
        deadline: Instant::now() + MAX_TIME,
        given_up: BTreeSet::new(),
    };
    let mut visits = vec![0u32; units];
    while let Some(unit) = state.queue.pop_front() {
        state.queued[unit as usize] = false;
        let func = ((unit as usize) < funcs).then_some(unit);
        let file = func.map_or_else(|| unit - funcs as u32, |f| project.func_file[f as usize]);
        if Instant::now() > state.deadline {
            state.given_up.insert((file, "analysis time limit reached"));
            continue;
        }
        visits[unit as usize] += 1;
        if visits[unit as usize] > MAX_VISITS {
            state.given_up.insert((file, "call graph too tangled, not followed to the end"));
            continue;
        }
        let mut out = Walker::new(project, &mut state, file, func, unit).run();
        if take_overflow() {
            state.given_up.insert((file, "a value has too many sources, some are not told apart"));
        }
        if out.cut {
            state.given_up.insert((file, "code too complex, analysis cut short"));
        }
        if out.effects.len() > MAX_EFFECTS {
            state.given_up.insert((file, "a function reaches too many sinks, some were dropped"));
            // Sinks matter more than variables that may lead to one.
            let mut keys: Vec<_> = out.effects.keys().cloned().collect();
            keys.sort_by_key(|(_, _, target)| matches!(target, Target::Store(_)));
            keys.iter().skip(MAX_EFFECTS).for_each(|k| {
                out.effects.remove(k);
            });
        }
        state.hits[unit as usize] = out.hits;
        state.write(unit, out.writes);
        state.write_effects(unit, out.effects);
        if let Some(f) = func
            && state.summaries[f as usize] != out.summary
        {
            state.summaries[f as usize] = out.summary;
            state.changed(&Dep::Func(f));
        }
    }
    state
}
