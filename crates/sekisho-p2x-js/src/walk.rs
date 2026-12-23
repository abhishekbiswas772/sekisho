//! Follows values through one function or module body.

use crate::catalog as cat;
use crate::ir::{Arg, EXPORTS, Expr, Key, Node, Pat, Stmt};
use crate::solve::{Effects, File, Place, Project, Proofs, State, Summary, Target};
use crate::value::{ANY, Value, concat};
use sekisho_p2x::flow::{ALL, Family, Origin, Step, Taint, Taints};
use sekisho_p2x::report::Hit;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use std::time::Instant;

const MAX_STEPS: u32 = 300_000;

type Env = Rc<BTreeMap<u32, Value>>;

#[derive(Default)]
pub struct Walked {
    pub summary: Summary,
    pub hits: BTreeMap<(u32, Hit), Taint>,
    pub writes: BTreeMap<Place, Value>,
    pub effects: Effects,
    pub cut: bool,
}

/// Variables in the tree are numbered within their file. Functions, classes and stored places are numbered within the project.
pub struct Walker<'p, 's> {
    pub project: &'p Project,
    pub state: &'s mut State,
    pub module: u32,
    pub file: &'p File,
    pub func: Option<u32>,
    pub unit: u32,
    pub env: Env,
    /// This point is never reached.
    pub dead: bool,
    jumps: Vec<Vec<Env>>,
    throws: Vec<Vec<Env>>,
    /// Constants that hold the result of a check.
    pub checks: HashMap<u32, &'p Node>,
    steps: u32,
    exits: Option<Proofs>,
    truths: Option<Proofs>,
    pub out: Walked,
}

fn merge(a: &Env, b: &Env) -> Env {
    if Rc::ptr_eq(a, b) {
        return a.clone();
    }
    let mut out = a.clone();
    let map = Rc::make_mut(&mut out);
    for (k, v) in b.iter() {
        map.entry(*k).and_modify(|o| o.join(v)).or_insert_with(|| v.clone());
    }
    out
}

pub fn weaker(a: Proofs, b: &Proofs) -> Proofs {
    let both = |(k, (s, p)): (u32, (u8, u8))| {
        let (s2, p2) = b.get(&k).copied().unwrap_or_default();
        (k, (s & s2, (s | p) & (s2 | p2) & !(s & s2)))
    };
    a.into_iter().map(both).collect()
}

impl<'p, 's> Walker<'p, 's> {
    pub fn new(project: &'p Project, state: &'s mut State, module: u32, func: Option<u32>, unit: u32) -> Self {
        Self {
            project,
            state,
            module,
            file: &project.files[module as usize],
            func,
            unit,
            env: Env::default(),
            dead: false,
            jumps: Vec::new(),
            throws: Vec::new(),
            checks: HashMap::new(),
            steps: 0,
            exits: None,
            truths: None,
            out: Walked::default(),
        }
    }

    pub fn run(mut self) -> Walked {
        let (project, file) = (self.project, self.file);
        match self.func {
            None => self.block(&file.ir.body),
            Some(f) => {
                let func = project.func(f);
                for (i, param) in func.params.iter().enumerate() {
                    let index = self.state.slot(i as u32, None);
                    let mut value = Value::of(Taints::one(Taint::new(Origin::Param { func: f, index })));
                    if let Some(typed) = &param.typed {
                        self.type_of(typed, &mut value);
                    }
                    self.bind(&param.pat, value);
                }
                self.block(&func.body);
                if !self.dead {
                    self.leave(None);
                }
            }
        }
        self.out.summary.on_return = self.exits.unwrap_or_default();
        self.out.summary.on_true = self.truths.unwrap_or_default();
        self.out
    }

    /// Counts the work, and says whether to stop.
    pub fn stop(&mut self) -> bool {
        self.steps += 1;
        if self.steps > MAX_STEPS || self.steps.is_multiple_of(4096) && Instant::now() > self.state.deadline {
            self.out.cut = true;
        }
        self.out.cut
    }

    // --- statements ---

    fn block(&mut self, body: &'p [Stmt]) {
        for stmt in body {
            if self.dead || self.stop() {
                return;
            }
            self.stmt(stmt);
        }
    }

    /// Control may also arrive here with `env`.
    fn meet(&mut self, env: Env, dead: bool) {
        if self.dead {
            (self.env, self.dead) = (env, dead);
        } else if !dead {
            self.env = merge(&self.env, &env);
        }
    }

    fn stmt(&mut self, stmt: &'p Stmt) {
        match stmt {
            Stmt::Expr(e) => {
                self.eval(e);
            }
            Stmt::Let(pat, value, typed) => {
                let mut v = value.as_ref().map(|e| self.eval(e)).unwrap_or_default();
                if let Some(typed) = typed {
                    self.type_of(typed, &mut v);
                }
                if let (Pat::Var(id), Some(value)) = (pat, value)
                    && !self.file.ir.vars[*id as usize].changes
                    && matches!(value.kind, Expr::Compare(..) | Expr::Not(_) | Expr::Call(..) | Expr::And(..) | Expr::Or(..))
                {
                    self.checks.insert(*id, value);
                }
                self.bind(pat, v);
            }
            Stmt::If(test, then, other) => {
                self.eval(test);
                let before = self.env.clone();
                self.assume(test, true);
                self.block(then);
                let (env, dead) = (std::mem::replace(&mut self.env, before), std::mem::take(&mut self.dead));
                self.assume(test, false);
                self.block(other);
                self.meet(env, dead);
            }
            Stmt::Loop { test, update, body, runs } => {
                self.repeat(*runs, |w| {
                    if let Some(test) = test {
                        w.eval(test);
                        if !*runs {
                            w.assume(test, true);
                        }
                    }
                    w.block(body);
                    if let Some(update) = update {
                        w.dead = false;
                        w.eval(update);
                    }
                });
            }
            Stmt::Each { target, over, keys, body } => {
                let over = self.eval(over);
                let item = if *keys { Value::of(over.taints.clone()) } else { over.element() };
                self.repeat(false, |w| {
                    w.bind(target, item.clone());
                    w.block(body);
                });
            }
            Stmt::Return(value) => self.leave(value.as_ref()),
            Stmt::Throw(e) => {
                self.eval(e);
                if let Some(open) = self.throws.last_mut() {
                    open.push(self.env.clone());
                }
                self.dead = true;
            }
            Stmt::Jump(outer) => {
                let env = self.env.clone();
                let from = if *outer { 0 } else { self.jumps.len().saturating_sub(1) };
                self.jumps[from..].iter_mut().for_each(|j| j.push(env.clone()));
                self.dead = true;
            }
            Stmt::Try(body, handler, last) => {
                let before = self.env.clone();
                self.throws.push(Vec::new());
                self.block(body);
                let thrown = self.throws.pop().unwrap_or_default();
                if let Some((pat, handler)) = handler {
                    let (env, dead) = (self.env.clone(), std::mem::take(&mut self.dead));
                    // An error may come from any statement: before the first change or after the last.
                    self.env = thrown.iter().fold(merge(&before, &env), |a, b| merge(&a, b));
                    self.bind(pat, Value::default());
                    self.block(handler);
                    self.meet(env, dead);
                }
                let dead = std::mem::take(&mut self.dead);
                self.block(last);
                self.dead |= dead;
            }
            Stmt::Switch(on, cases) => {
                self.eval(on);
                let before = self.env.clone();
                self.jumps.push(Vec::new());
                self.dead = true;
                for (test, body) in cases {
                    let (through, dead) = (std::mem::replace(&mut self.env, before.clone()), std::mem::take(&mut self.dead));
                    if let Some(test) = test
                        && self.eval(test).is_constant()
                    {
                        let facts = self.about(on, ALL, 0);
                        self.apply(facts);
                    }
                    self.meet(through, dead);
                    self.block(body);
                }
                if !cases.iter().any(|(test, _)| test.is_none()) {
                    self.meet(before, false);
                }
                for env in self.jumps.pop().unwrap_or_default() {
                    self.meet(env, false);
                }
            }
            Stmt::Block(body) => self.block(body),
        }
    }

    /// Walks a loop until nothing new arrives at its top, three times at most.
    fn repeat(&mut self, runs: bool, mut once: impl FnMut(&mut Self)) {
        let mut top = self.env.clone();
        for _ in 0..3 {
            self.env = top.clone();
            self.jumps.push(Vec::new());
            once(self);
            for env in self.jumps.pop().unwrap_or_default() {
                self.meet(env, false);
            }
            if self.dead {
                // Every way through the body leaves the function.
                if !runs {
                    (self.env, self.dead) = (top, false);
                }
                return;
            }
            let next = merge(&top, &self.env);
            if next == top || self.out.cut {
                break;
            }
            top = next;
        }
        if !runs {
            self.env = merge(&top, &self.env);
        }
    }

    /// What checks have shown about the parameters at this point.
    fn proofs(&self) -> Proofs {
        let Some(f) = self.func else { return Proofs::new() };
        let mut out = Proofs::new();
        for (i, param) in self.project.func(f).params.iter().enumerate() {
            let Pat::Var(id) = &param.pat else { continue };
            let taints = self.env.get(id).map(|v| v.taints.clone()).unwrap_or_default();
            let own = |t: &&Taint| matches!(t.origin, Origin::Param { func, index } if func == f && self.state.slots[index as usize] == (i as u32, None));
            // A value that lost its taint without being replaced was proven to be one of our own.
            let gone = if self.file.ir.vars[*id as usize].changes { (0, 0) } else { (ALL, 0) };
            out.insert(i as u32, taints.iter().find(own).map_or(gone, |t| (t.settled, t.partial)));
        }
        out
    }

    fn leave(&mut self, value: Option<&'p Node>) {
        let result = value.map(|e| self.eval(e)).unwrap_or_else(Value::constant);
        let here = self.proofs();
        self.exits = Some(self.exits.take().map_or(here.clone(), |e| weaker(e, &here)));
        if let Some(value) = value.filter(|v| !matches!(v.kind, Expr::Bool(false) | Expr::Const)) {
            let env = self.env.clone();
            self.assume(value, true);
            let here = self.proofs();
            self.truths = Some(self.truths.take().map_or(here.clone(), |t| weaker(t, &here)));
            self.env = env;
        }
        self.give(&result);
        self.dead = true;
    }

    fn give(&mut self, result: &Value) {
        let returns = &mut self.out.summary.returns;
        if *returns == Value::default() { *returns = result.clone() } else { returns.join(result) }
    }

    // --- places ---

    pub fn read(&mut self, id: u32) -> Value {
        let var = &self.file.ir.vars[id as usize];
        let own = var.owner.map(|f| f + self.file.funcs) == self.func;
        let place = Place::Var(self.file.vars + id);
        if let Some(value) = self.env.get(&id).cloned() {
            // A function further in may have changed it in the meantime.
            return match self.state.load(&place, self.unit).filter(|_| own && var.shared) {
                Some(stored) => value.joined(&stored),
                None => value,
            };
        }
        if own && !var.captured {
            return Value::default();
        }
        if let Some(f) = self.func.filter(|_| !own && !var.changes)
            && let Some(value) = self.state.load(&Place::Captured(f, self.file.vars + id), self.unit)
        {
            return value;
        }
        self.state.load(&place, self.unit).unwrap_or_default()
    }

    fn store(&mut self, place: Place, value: &Value) {
        self.out.writes.entry(place).and_modify(|v| v.join(value)).or_insert_with(|| value.clone());
    }

    fn write(&mut self, id: u32, value: Value) {
        if self.file.ir.vars[id as usize].captured {
            self.store(Place::Var(self.file.vars + id), &value);
        }
        Rc::make_mut(&mut self.env).insert(id, value);
    }

    fn bind(&mut self, pat: &'p Pat, value: Value) {
        match pat {
            Pat::None => {}
            Pat::Var(id) => self.write(*id, value),
            Pat::Default(pat, default) => {
                let default = self.eval(default);
                self.bind(pat, if value == Value::default() { default } else { value.joined(&default) });
            }
            Pat::Object(all, rest) => {
                for (key, pat) in all {
                    let part = key.as_ref().map_or_else(|| value.element(), |key| self.member(&value, key));
                    self.bind(pat, part);
                }
                if let Some(rest) = rest {
                    self.bind(rest, value);
                }
            }
            Pat::Array(all, rest) => {
                for (i, pat) in all.iter().enumerate() {
                    let part = value.field(&i.to_string()).cloned().unwrap_or_else(|| value.element());
                    self.bind(pat, part);
                }
                if let Some(rest) = rest {
                    self.bind(rest, value.element().many());
                }
            }
            Pat::Place(node) => self.assign(node, value),
        }
    }

    fn assign(&mut self, node: &'p Node, value: Value) {
        match &node.kind {
            Expr::Global(name) if &**name == "location" => self.sink(Family::Url, "location", node.line, 1, &value),
            Expr::Member(base, name) => {
                if cat::HTML_PROPERTY.is_match(name) {
                    self.sink(Family::Web, name, node.line, 0, &value);
                }
                if &**name == "href" && self.eval(base).path.as_deref() == Some("location") {
                    self.sink(Family::Url, "location.href", node.line, 1, &value);
                }
                self.put_back(node, value);
            }
            Expr::Index(base, key) => {
                let mut owner = self.eval(base);
                match self.eval(key).whole_text() {
                    Some(key) => owner.set(key.into(), value),
                    None => owner.put(&value),
                }
                self.put_back(base, owner);
            }
            _ => self.put_back(node, value),
        }
    }

    /// Stores a value in a variable, a field, or a field of one of those.
    pub fn put_back(&mut self, node: &'p Node, value: Value) {
        match &node.kind {
            Expr::Var(id) => self.write(*id, value),
            Expr::Member(base, name) => {
                let mut owner = self.eval(base);
                if let Some(class) = owner.instance {
                    self.store(Place::Field(class, name.clone()), &value);
                } else {
                    owner.set(name.clone(), value);
                    self.put_back(base, owner);
                }
            }
            _ => {}
        }
    }

    /// The class and its base classes, nearest first.
    pub fn lineage(&mut self, class: u32) -> Vec<u32> {
        let mut out = vec![class];
        while let Some(&last) = out.last().filter(|_| out.len() < 16) {
            let file = &self.project.files[self.project.class_file[last as usize] as usize];
            let Some(Node { kind: Expr::Var(id), .. }) = &self.project.class(last).base else { break };
            match self.state.load(&Place::Var(file.vars + id), self.unit).and_then(|v| v.class) {
                Some(next) if !out.contains(&next) => out.push(next),
                _ => break,
            }
        }
        out
    }

    pub fn method(&self, class: u32, name: &str) -> Option<u32> {
        let file = &self.project.files[self.project.class_file[class as usize] as usize];
        self.project.class(class).methods.get(name).map(|f| f + file.funcs)
    }

    pub fn member(&mut self, value: &Value, name: &str) -> Value {
        if let Some(class) = value.instance.or(value.class) {
            let mut found: Option<Value> = None;
            for class in self.lineage(class) {
                if let Some(id) = self.method(class, name) {
                    return if self.project.func(id).getter { self.apply_func(id, &[], 0) } else { Value::func(id) };
                }
                if let Some(v) = self.state.load(&Place::Field(class, name.into()), self.unit) {
                    found = Some(found.map_or(v.clone(), |f| f.joined(&v)));
                }
            }
            if let Some(found) = found {
                return found;
            }
        }
        if let Some(v) = value.field(name) {
            return v.clone();
        }
        if cat::CLEAN_ATTR.is_match(name) && value.is_tainted() {
            return Value::default();
        }
        let mut out = value.field(ANY).cloned().unwrap_or_default();
        for t in value.taints.iter() {
            let mut t = t.clone();
            if let Origin::Param { func, index } = t.origin
                && let (position, None) = self.state.slots[index as usize]
                && name.parse::<u32>().is_err()
            {
                t.origin = Origin::Param { func, index: self.state.slot(position, Some(name.into())) };
            }
            out.taints.add(t);
        }
        if let (None, Some(path)) = (&out.path, &value.path) {
            out.path = if name == "default" { Some(path.clone()) } else { Value::named(format!("{path}.{name}")).path };
        }
        out
    }

    /// Adds what a type annotation says about a value: `OpenAI` stands for an instance of it.
    fn type_of(&mut self, typed: &'p Node, value: &mut Value) {
        let known = self.eval(typed);
        if let (Some(path), None) = (known.path, &value.path) {
            value.path = Value::named(format!("{path}()")).path;
        }
        value.instance = value.instance.or(known.class);
    }

    /// An expression as it is written, for things nobody knows the origin of.
    pub fn spelled(&self, node: &Node) -> String {
        match &node.kind {
            Expr::Var(id) => self.file.ir.vars[*id as usize].name.to_string(),
            Expr::Global(name) => name.to_string(),
            Expr::This => "this".into(),
            Expr::Member(base, name) => format!("{}.{name}", self.spelled(base)),
            Expr::Index(base, _) => self.spelled(base) + "[]",
            Expr::Call(callee, _) | Expr::New(callee, _) => self.spelled(callee) + "()",
            _ => "?".into(),
        }
    }

    // --- expressions ---

    pub fn eval(&mut self, node: &'p Node) -> Value {
        if self.stop() {
            return Value::default();
        }
        match &node.kind {
            Expr::Const => Value::constant(),
            Expr::Bool(b) => Value::text(if *b { "true" } else { "false" }),
            Expr::Str(s) => Value::text(s),
            Expr::Regex(pattern, flags) => Value { regex: Some(flags.clone()), html: false, ..Value::text(pattern) },
            Expr::Var(id) => self.read(*id),
            Expr::Global(name) => Value::named(name.to_string()),
            Expr::This => {
                let class = self.func.and_then(|f| self.project.func(f).class);
                Value { instance: class.map(|c| c + self.file.classes), ..Value::default() }
            }
            Expr::Import(name) => match self.file.imports.get(name) {
                Some(file) => {
                    let place = Place::Var(self.project.files[*file as usize].vars + EXPORTS);
                    self.state.load(&place, self.unit).unwrap_or_default()
                }
                None => Value::named(name.strip_prefix("node:").unwrap_or(name).to_string()),
            },
            Expr::Member(base, name) => {
                let owner = self.eval(base);
                // `import x from './cjs'` means the whole module when it has no default.
                if &**name == "default" && matches!(base.kind, Expr::Import(_)) && owner.path.is_none() && owner.field(name).is_none() {
                    return owner;
                }
                self.member(&owner, name)
            }
            Expr::Index(base, key) => {
                let (owner, key) = (self.eval(base), self.eval(key));
                // Which of our own entries is taken may be up to the model. What is in it is not.
                key.whole_text().map_or_else(|| owner.element(), |key| self.member(&owner, key))
            }
            Expr::Call(callee, args) | Expr::New(callee, args) => self.call(callee, args, node.line),
            Expr::Concat(parts) => {
                let values: Vec<_> = parts.iter().map(|p| self.eval(p)).collect();
                concat(&values)
            }
            Expr::Tagged(tag, parts) => {
                let known = self.eval(tag);
                let values: Vec<_> = parts.iter().map(|p| self.eval(p)).collect();
                let name = known.path.as_deref().map_or_else(|| self.spelled(tag), str::to_string);
                // Most tags take the values apart from the text: sql, html and shell tags all escape them.
                if cat::TEXT_TAG.is_match(&name) || known.funcs.is_some() { concat(&values) } else { Value::named(name + "``") }
            }
            Expr::Func(f) => {
                let id = f + self.file.funcs;
                let file = self.file;
                for &var in &file.ir.funcs[*f as usize].captures {
                    let info = &file.ir.vars[var as usize];
                    let here = self.env.contains_key(&var) || info.owner.map(|o| o + file.funcs) != self.func;
                    if !info.changes && here {
                        let value = self.read(var);
                        self.store(Place::Captured(id, file.vars + var), &value);
                    }
                }
                Value::func(id)
            }
            Expr::Class(c) => {
                let base = self.file.ir.classes[*c as usize].base.as_ref().map(|b| self.eval(b)).unwrap_or_default();
                // A class made from an outside one keeps its name: `class Db extends PrismaClient`.
                Value { class: Some(c + self.file.classes), path: base.path, ..Value::constant() }
            }
            Expr::Array(items) => {
                let mut out = Value::constant();
                let mut index = Some(0);
                for item in items {
                    let value = self.eval(&item.node);
                    match index {
                        Some(i) if !item.spread => {
                            out.set(i.to_string().into(), value);
                            index = Some(i + 1);
                        }
                        _ => {
                            out.put(&if item.spread { value.element() } else { value });
                            index = None;
                        }
                    }
                }
                out
            }
            Expr::Object(items) => self.object(items),
            Expr::And(a, b) => {
                let left = self.eval(a);
                let before = self.env.clone();
                self.assume(a, true);
                let right = self.eval(b);
                self.env = merge(&before, &self.env);
                if left.is_tainted() { right.joined(&left) } else { right }
            }
            Expr::Or(a, b) => {
                let left = self.eval(a);
                let before = self.env.clone();
                self.assume(a, false);
                let right = self.eval(b);
                self.env = merge(&before, &self.env);
                if left == Value::default() { right } else { left.joined(&right) }
            }
            Expr::Cond(parts) => {
                let (test, then, other) = &**parts;
                self.eval(test);
                let before = self.env.clone();
                self.assume(test, true);
                let left = self.eval(then);
                let after = std::mem::replace(&mut self.env, before);
                self.assume(test, false);
                let right = self.eval(other);
                self.env = merge(&after, &self.env);
                left.joined(&right)
            }
            Expr::Assign(pat, value) => {
                let value = self.eval(value);
                self.bind(pat, value.clone());
                value
            }
            Expr::Update(pat, value) => {
                let new = self.eval(value);
                let old = match &**pat {
                    Pat::Var(id) => self.read(*id),
                    Pat::Place(place) => self.eval(place),
                    _ => Value::default(),
                };
                let value = concat(&[old, new]);
                self.bind(pat, value.clone());
                value
            }
            Expr::Compare(_, a, b) => {
                self.eval(a);
                self.eval(b);
                Value::default()
            }
            Expr::Not(a) => {
                self.eval(a);
                Value::default()
            }
            Expr::Harmless(all) => {
                all.iter().for_each(|e| drop(self.eval(e)));
                Value::default()
            }
            Expr::Seq(all) => all.iter().fold(Value::default(), |_, e| self.eval(e)),
            Expr::Yield(value) => {
                let value = self.eval(value).many();
                self.give(&value);
                Value::default()
            }
            Expr::Jsx(component, props, children) => {
                let mut value = self.object(props);
                let mut inner = Value::constant();
                children.iter().for_each(|c| {
                    let child = self.eval(c);
                    inner.put(&child);
                });
                for (key, prop) in props {
                    let Key::Named(name) = key else { continue };
                    let part = value.field(name).cloned().unwrap_or_default();
                    if &**name == "dangerouslySetInnerHTML" {
                        let html = self.member(&part, "__html");
                        self.sink(Family::Web, name, prop.line, 0, &html);
                    } else if name.eq_ignore_ascii_case("srcdoc") {
                        self.sink(Family::Web, name, prop.line, 0, &part);
                    }
                }
                if let Some(component) = component {
                    value.set("children".into(), inner);
                    let component = self.eval(component);
                    if component.funcs.is_some() {
                        self.invoke(&component, &[value], node.line);
                    }
                }
                Value::default()
            }
        }
    }

    fn object(&mut self, items: &'p [(Key, Node)]) -> Value {
        let mut out = Value::constant();
        for (key, node) in items {
            let value = self.eval(node);
            match key {
                Key::Named(name) => out.set(name.clone(), value),
                Key::Computed(key) => match self.eval(key).whole_text() {
                    Some(key) => out.set(key.into(), value),
                    None => out.put(&value),
                },
                Key::Spread => {
                    out.taints.join(&value.taints);
                    out.constant &= value.constant;
                    value.fields().for_each(|(k, v)| out.set(k.clone(), v.clone()));
                }
            }
        }
        out
    }

    // --- functions of the project ---

    pub fn args(&mut self, args: &'p [Arg]) -> Vec<Value> {
        let mut out = Vec::new();
        for arg in args {
            let value = self.eval(&arg.node);
            if arg.spread { out.extend(spread(&value)) } else { out.push(value) }
        }
        out
    }

    /// Calls a value that was passed around: a callback, or an entry of a table of functions.
    pub fn invoke(&mut self, func: &Value, args: &[Value], line: u32) -> Value {
        if let Some(funcs) = &func.funcs {
            let mut out: Option<Value> = None;
            for &f in funcs.iter() {
                let value = self.apply_func(f, args, line);
                out = Some(out.map_or(value.clone(), |o| o.joined(&value)));
            }
            return out.unwrap_or_default();
        }
        func.path.as_ref().map(|path| self.outside(path, None, args, line)).unwrap_or_default()
    }

    /// Brings what a function does with its parameters to the arguments of this call.
    pub fn apply_func(&mut self, f: u32, args: &[Value], line: u32) -> Value {
        let func = self.project.func(f);
        let mut args = args.to_vec();
        if func.rest && args.len() >= func.params.len() {
            let mut many = Value::default();
            args.drain(func.params.len() - 1..).for_each(|v| many.put(&v));
            args.push(many);
        }
        let (summary, effects) = self.state.summary(f, self.unit);
        let step = Step { module: self.module, line, func: f, returned: false };
        for ((_, slot, target), formal) in effects.iter().flat_map(|e| e.iter()) {
            for actual in self.slot(&args, *slot).iter() {
                let taint = actual.through(formal, step);
                match target {
                    Target::Sink(hit) => self.hit(hit.clone(), taint),
                    Target::Store(place) => self.store_from(place, taint),
                }
            }
        }
        self.filled(&summary.returns, f, &args, line)
    }

    /// A callee stored one of its parameters. A parameter of ours is passed on to our own callers.
    fn store_from(&mut self, place: &Place, taint: Taint) {
        self.store(place.clone(), &Value::of(Taints::one(taint.clone())));
        if let Origin::Param { func, index } = taint.origin {
            self.out.effects.entry((func, index, Target::Store(place.clone()))).and_modify(|t| t.join(&taint)).or_insert(taint);
        }
    }

    fn slot(&mut self, args: &[Value], slot: u32) -> Taints {
        let (position, field) = self.state.slots[slot as usize].clone();
        let Some(arg) = args.get(position as usize) else { return Taints::default() };
        field.map_or_else(|| arg.all(), |field| self.member(arg, &field).all())
    }

    /// What a function returns, with the arguments in place of its parameters.
    fn filled(&mut self, value: &Value, f: u32, args: &[Value], line: u32) -> Value {
        let mut out = value.clone();
        out.taints = Taints::default();
        out.link = None;
        for formal in value.taints.iter() {
            match formal.origin {
                Origin::Param { func, index } if func == f => {
                    let step = Step { module: self.module, line, func: f, returned: true };
                    self.slot(args, index).iter().for_each(|actual| out.taints.add(actual.through(formal, step)));
                }
                _ => out.taints.add(formal.clone()),
            }
        }
        if let Some(fields) = &value.fields {
            out.fields = Some(Rc::new(fields.iter().map(|(k, v)| (k.clone(), self.filled(v, f, args, line))).collect()));
        }
        out
    }

    fn hit(&mut self, hit: Hit, taint: Taint) {
        if taint.settled & hit.family.bit() != 0 {
            return;
        }
        match taint.origin {
            Origin::Source(source) => {
                self.out.hits.entry((source, hit)).and_modify(|t| t.join(&taint)).or_insert(taint);
            }
            Origin::Param { func, index } => {
                self.out.effects.entry((func, index, Target::Sink(hit))).and_modify(|t| t.join(&taint)).or_insert(taint);
            }
        }
    }

    pub fn sink(&mut self, family: Family, name: &str, line: u32, weak: u8, value: &Value) {
        for taint in value.all().iter() {
            let hit = Hit { family, module: self.module, line, name: name.trim_start_matches('?').into(), weak };
            self.hit(hit, taint.clone());
        }
    }
}

/// The arguments that `...list` stands for.
pub fn spread(list: &Value) -> Vec<Value> {
    let known = list.items();
    // shortcut: an unknown list fills four parameters, more would need argument lists without an end.
    if known.is_empty() { vec![list.element(); 4] } else { known }
}
