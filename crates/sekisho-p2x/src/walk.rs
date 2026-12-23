//! Abstract interpretation of one function or module body: statements, conditions, expressions.

use crate::catalog;
use crate::flow::{ALL, Env, Family, Kind, Link, Origin, Taint, Taints, Value, below};
use crate::project::{Body, Module, Project, address, spelled};
use crate::solve::{Effects, Hit, Key, Proof, State, Summary, Target, Walked};
use ruff_python_ast::visitor::{Visitor, walk_expr};
use ruff_python_ast::{
    BoolOp, CmpOp, Comprehension, ExceptHandler, Expr, ExprCall, InterpolatedStringElement, Number, Operator, Pattern, Stmt, StmtIf, StmtTry, UnaryOp,
};
use ruff_text_size::{Ranged, TextRange};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use std::time::Instant;

const MAX_STEPS: u32 = 500_000;

#[derive(Default)]
struct Loop<'a> {
    breaks: Option<Env<'a>>,
    continues: Option<Env<'a>>,
}

pub struct Walker<'p, 's, 'a> {
    pub p: &'p Project<'a>,
    pub s: &'s mut State<'a>,
    pub module: u32,
    pub func: Option<u32>,
    pub unit: u32,
    pub env: Env<'a>,
    returned: Value<'a>,
    on_return: Option<Vec<Proof>>,
    on_true: Option<Vec<Proof>>,
    effects: Effects,
    hits: BTreeMap<(u32, Hit), Taint>,
    writes: BTreeMap<Key, Value<'a>>,
    /// Names declared `global` here.
    globals: BTreeSet<&'a str>,
    /// Outer variables this function mutated without assigning them.
    outside: BTreeSet<Rc<str>>,
    /// Surroundings of the functions defined in here.
    closures: BTreeMap<u32, Env<'a>>,
    loops: Vec<Loop<'a>>,
    /// Latest result of each call expression, so that asking for the type of `a().b().c` does not walk the chain again.
    results: HashMap<usize, Value<'a>>,
    stamp: u32,
    steps: u32,
    cut: bool,
}

/// `name`, `name.attr`, `name["key"]`, `name.get("key")` as an environment key.
pub fn place(e: &Expr) -> Option<Rc<str>> {
    fn build(e: &Expr, out: &mut String) -> Option<()> {
        match e {
            Expr::Name(n) => out.push_str(&n.id),
            Expr::Attribute(a) => {
                build(&a.value, out)?;
                out.push('.');
                out.push_str(&a.attr);
            }
            Expr::Subscript(s) => {
                build(&s.value, out)?;
                out.push_str(&format!(".[{}]", key(&s.slice)?));
            }
            Expr::Call(c) if c.arguments.keywords.is_empty() && !c.arguments.args.is_empty() => {
                let f = c.func.as_attribute_expr().filter(|f| f.attr.as_str() == "get" || f.attr.as_str() == "pop")?;
                build(&f.value, out)?;
                out.push_str(&format!(".[{}]", key(&c.arguments.args[0])?));
            }
            _ => return None,
        }
        Some(())
    }
    let mut out = String::new();
    build(e, &mut out)?;
    Some(out.into())
}

pub fn key(e: &Expr) -> Option<String> {
    match e {
        Expr::StringLiteral(s) => Some(s.value.to_str()).filter(|s| s.len() < 80 && !s.contains(['.', '/', ']'])).map(String::from),
        Expr::NumberLiteral(n) => match &n.value {
            Number::Int(i) => Some(format!("#{i}")),
            _ => None,
        },
        _ => None,
    }
}

pub fn text(e: &Expr) -> Option<&str> {
    e.as_string_literal_expr().map(|s| s.value.to_str())
}

/// The variable an expression is just another form of, with the families for which checking the form checks the variable.
fn peel(e: &Expr, families: u8) -> Option<(&Expr, u8)> {
    if place(e).is_some() && !matches!(e, Expr::Attribute(a) if is_host(&a.attr)) {
        return Some((e, families));
    }
    match e {
        Expr::Attribute(a) if is_host(&a.attr) => peel(&a.value, families & Family::Url.bit()),
        Expr::Await(a) => peel(&a.value, families),
        Expr::BoolOp(b) if b.op == BoolOp::Or && b.values.len() == 2 && b.values[1].is_literal_expr() => peel(&b.values[0], families),
        Expr::Subscript(s) => match &*s.value {
            // netloc.split(":")[0]
            Expr::Call(c)
                if c.func.as_attribute_expr().is_some_and(|f| f.attr.as_str() == "split" && matches!(&*f.value, Expr::Attribute(a) if is_host(&a.attr))) =>
            {
                peel(&c.func.as_attribute_expr()?.value, families)
            }
            _ => None,
        },
        Expr::Call(c) => {
            let name = spelled(&c.func);
            let last = name.rsplit('.').next().unwrap_or("");
            let first = c.arguments.args.first();
            match last {
                "strip" | "lower" | "upper" | "casefold" | "rstrip" | "lstrip" => peel(&c.func.as_attribute_expr()?.value, families),
                "resolve" | "expanduser" | "absolute" => peel(&c.func.as_attribute_expr()?.value, families & Family::File.bit()),
                "str" | "fspath" => peel(first?, families),
                "Path" | "PurePath" | "realpath" | "abspath" | "normpath" => {
                    peel(first.filter(|_| c.arguments.args.len() == 1)?, families & Family::File.bit())
                }
                "urlparse" | "urlsplit" | "URL" => peel(first?, families & Family::Url.bit()),
                "set" | "list" | "tuple" | "sorted" | "frozenset" => peel(first?, families),
                _ => None,
            }
        }
        _ => None,
    }
}

fn is_host(attr: &str) -> bool {
    matches!(attr, "hostname" | "netloc" | "host")
}

/// Collects the outermost places in an expression whose value is tainted.
struct TaintedPlaces<'w, 'a> {
    env: &'w Env<'a>,
    found: BTreeSet<Rc<str>>,
}

impl<'e> Visitor<'e> for TaintedPlaces<'_, '_> {
    fn visit_expr(&mut self, e: &'e Expr) {
        if let Some(p) = place(e)
            && let Some(near) = nearest(self.env, &p)
        {
            if !near.1.taints.is_empty() || self.env.range::<Rc<str>, _>(below(&p)).any(|(_, v)| !v.taints.is_empty()) {
                self.found.insert(p);
            }
        } else {
            walk_expr(self, e);
        }
    }
}

/// The entry for a place or its closest known container.
fn nearest<'e, 'a>(env: &'e Env<'a>, place: &str) -> Option<(usize, &'e Value<'a>)> {
    let mut end = place.len();
    loop {
        if let Some(v) = env.get(&place[..end]) {
            return Some((end, v));
        }
        end = place[..end].rfind('.')?;
    }
}

impl<'p, 's, 'a> Walker<'p, 's, 'a> {
    pub fn new(p: &'p Project<'a>, s: &'s mut State<'a>, module: u32, func: Option<u32>, unit: u32) -> Self {
        Self {
            p,
            s,
            module,
            func,
            unit,
            env: Env::default(),
            returned: Value::default(),
            on_return: None,
            on_true: None,
            effects: Effects::new(),
            hits: BTreeMap::new(),
            writes: BTreeMap::new(),
            globals: BTreeSet::new(),
            outside: BTreeSet::new(),
            closures: BTreeMap::new(),
            loops: Vec::new(),
            results: HashMap::new(),
            stamp: 1,
            steps: 0,
            cut: false,
        }
    }

    pub fn run(mut self) -> Walked<'a> {
        match self.func {
            Some(f) => self.function(f),
            None => {
                self.block(self.p.modules[self.module as usize].body);
                self.publish();
            }
        }
        let summary = Summary {
            returns: self.returned,
            effects: Rc::new(self.effects),
            on_return: self.on_return.unwrap_or_default(),
            on_true: self.on_true.unwrap_or_default(),
        };
        Walked { summary, hits: self.hits, writes: self.writes, closures: self.closures, cut: self.cut }
    }

    fn function(&mut self, index: u32) {
        let f = &self.p.funcs[index as usize];
        if let Some(env) = self.s.closure(index, self.unit) {
            self.stamp = env.values().map(|v| v.stamp).max().unwrap_or(0) + 1;
            self.env = env;
        }
        let tool = f.decorators.iter().any(|d| catalog::TOOL_DECORATOR.is_match(d));
        for (i, param) in f.params.iter().enumerate() {
            let default = param.default.map(|d| self.expr(d));
            let mut value = Value { stamp: 0, ..Value::default() };
            if i == 0 && f.bound {
                value.kind = f.class.map_or(Kind::Unknown, Kind::Instance);
            } else {
                value.taints = Taints::one(Taint::new(Origin::Param { func: index, index: i as u32 }));
                value.kind = default.map_or(Kind::Unknown, |d| d.kind);
                if let Some(annotation) = param.annotation {
                    value.kind = self.annotated(annotation);
                }
                let context = matches!(param.name, "ctx" | "context" | "self" | "config" | "state");
                if tool && !context && !param.annotation.is_some_and(|a| self.constrained(a, f.module) == ALL) {
                    let line = param.annotation.map_or(self.body_start(f.body), |a| a.range());
                    let taints = self.source(line, format!("argument {} of tool {}()", param.name, f.name), true, true);
                    value.taints.join(&taints);
                }
            }
            self.forget(param.name);
            Rc::make_mut(&mut self.env).insert(param.name.into(), value);
        }
        match f.body {
            Body::Block(body) => {
                if !self.block(body) {
                    self.leave(None);
                }
            }
            Body::Expr(e) => {
                let value = self.expr(e);
                self.returned = value;
                self.leave(Some(e));
            }
        }
        for &inner in &f.nested {
            if self.closures.contains_key(&inner) {
                self.capture(inner);
            }
            // A callback handed out of here still carries our parameters to its sinks.
            let effects = self.s.summary(inner, self.unit).effects;
            for ((origin, target), taint) in effects.iter() {
                if matches!(origin, Origin::Param { func, .. } if self.p.encloses(*func, self.func)) {
                    self.effect(target.clone(), taint.clone());
                }
            }
        }
    }

    fn body_start(&self, body: Body<'a>) -> TextRange {
        match body {
            Body::Block(b) => b.first().map_or(TextRange::default(), Ranged::range),
            Body::Expr(e) => e.range(),
        }
    }

    /// Records what is proven about the parameters at an exit that returns `value`.
    fn leave(&mut self, value: Option<&'a Expr>) {
        let now = self.proofs();
        meet(&mut self.on_return, now);
        let truth = match value {
            None | Some(Expr::NoneLiteral(_)) => Some(false),
            Some(Expr::BooleanLiteral(b)) => Some(b.value),
            _ => None,
        };
        if truth == Some(false) {
            return;
        }
        if let (None, Some(value)) = (truth, value) {
            let saved = self.env.clone();
            self.refine(value, true);
            let now = self.proofs();
            meet(&mut self.on_true, now);
            self.env = saved;
        } else {
            let now = self.proofs();
            meet(&mut self.on_true, now);
        }
    }

    fn proofs(&self) -> Vec<Proof> {
        let Some(func) = self.func else { return Vec::new() };
        let of = |(index, p): (usize, &crate::project::Param)| {
            let origin = Origin::Param { func, index: index as u32 };
            let value = self.env.get(p.name).filter(|v| v.stamp == 0)?;
            value.taints.iter().find(|t| t.origin == origin).map(|t| (t.settled, t.partial))
        };
        self.p.funcs[func as usize].params.iter().enumerate().map(|p| of(p).unwrap_or_default()).collect()
    }

    /// Makes a module's top-level names visible to other units.
    fn publish(&mut self) {
        let names: Vec<_> = self.env.keys().filter(|k| !k.contains('.')).cloned().collect();
        for name in names {
            let mut value = self.env[&name].clone();
            for (_, child) in self.env.range::<Rc<str>, _>(below(&name)) {
                value.taints.join(&child.taints);
            }
            self.contribute(Key::Global(self.module, name), value);
        }
    }

    pub fn contribute(&mut self, key: Key, value: Value<'a>) {
        for taint in value.taints.iter().filter(|t| matches!(t.origin, Origin::Param { .. })) {
            self.effect(Target::Store(key.clone()), taint.clone());
        }
        let mut value = value;
        value.taints = value.taints.filter(|t| matches!(t.origin, Origin::Source(_)));
        (value.stamp, value.link) = (0, None);
        match self.writes.entry(key) {
            std::collections::btree_map::Entry::Occupied(mut e) => e.get_mut().join(&value),
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(value);
            }
        }
    }

    /// A tainted value arrives somewhere: at a sink, or in a variable that outlives this function.
    pub fn effect(&mut self, target: Target, taint: Taint) {
        match (&target, taint.origin) {
            (Target::Sink(hit), _) if taint.settled & hit.family.bit() != 0 => {}
            (Target::Sink(hit), Origin::Source(id)) => {
                self.hits.entry((id, hit.clone())).and_modify(|t| t.join(&taint)).or_insert(taint);
            }
            (Target::Store(key), Origin::Source(_)) => self.contribute(key.clone(), Value::of(Taints::one(taint))),
            (_, Origin::Param { func, .. }) if self.p.encloses(func, self.func) => {
                self.effects.entry((taint.origin, target)).and_modify(|t| t.join(&taint)).or_insert(taint);
            }
            _ => {}
        }
    }

    pub fn source(&mut self, at: TextRange, name: String, controllable: bool, guess: bool) -> Taints {
        let line = self.here().line(at.start());
        let source = crate::solve::Source { module: self.module, line, name, controllable, guess };
        Taints::one(Taint::new(self.s.source(at.start().to_u32(), source)))
    }

    pub fn here(&self) -> &'p Module<'a> {
        &self.p.modules[self.module as usize]
    }

    fn tick(&mut self) -> bool {
        self.steps += 1;
        if self.steps > MAX_STEPS || (self.steps.is_multiple_of(1024) && Instant::now() > self.s.deadline) {
            self.cut = true;
        }
        self.cut
    }

    // --- statements ---

    /// True if control cannot continue past the statements.
    fn block(&mut self, body: &'a [Stmt]) -> bool {
        body.iter().any(|s| self.statement(s))
    }

    fn statement(&mut self, stmt: &'a Stmt) -> bool {
        if self.tick() {
            return true;
        }
        match stmt {
            Stmt::FunctionDef(f) => {
                for d in &f.decorator_list {
                    self.expr(&d.expression);
                }
                if let Some(&index) = self.p.by_node.get(&address(f)) {
                    self.bind_name(&f.name, Value::kind(Kind::Func(index)));
                    self.capture(index);
                }
            }
            Stmt::ClassDef(c) => {
                if let Some(&index) = self.p.class_by_node.get(&address(c)) {
                    self.class_body(index, &c.body);
                    self.bind_name(&c.name, Value::kind(Kind::ClassObject(index)));
                }
            }
            Stmt::Return(r) => {
                if let Some(value) = r.value.as_deref() {
                    let v = self.expr(value);
                    self.respond(value, &v);
                    self.give(&v);
                }
                self.leave(r.value.as_deref());
                return true;
            }
            Stmt::Delete(d) => {
                for target in &d.targets {
                    if let Some(p) = place(target) {
                        self.forget(&p);
                        Rc::make_mut(&mut self.env).remove(&p);
                    }
                }
            }
            Stmt::Assign(a) => {
                let value = self.expr(&a.value);
                for target in &a.targets {
                    self.assign(target, value.clone(), Some(&a.value));
                }
            }
            Stmt::AnnAssign(a) => {
                if let Some(e) = a.value.as_deref() {
                    let mut value = self.expr(e);
                    if !value.kind.is_known() {
                        value.kind = self.annotated(&a.annotation);
                    }
                    self.assign(&a.target, value, Some(e));
                }
            }
            Stmt::AugAssign(a) => {
                let mut value = self.expr(&a.target);
                let more = self.expr(&a.value);
                value.taints.join(&more.taints);
                value.constant &= more.constant;
                (value.bind, value.link) = (None, None);
                self.assign(&a.target, value, None);
            }
            Stmt::For(f) => {
                let iter = self.expr(&f.iter);
                let element = Value { constant: iter.constant, ..Value::of(iter.taints) };
                self.repeat(&f.body, &f.orelse, None, Some((&f.target, element)));
            }
            Stmt::While(w) => self.repeat(&w.body, &w.orelse, Some(&w.test), None),
            Stmt::If(i) => return self.branch(i),
            Stmt::With(w) => {
                for item in &w.items {
                    let value = self.expr(&item.context_expr);
                    if let Some(target) = &item.optional_vars {
                        self.assign(target, value, None);
                    }
                }
                return self.block(&w.body);
            }
            Stmt::Match(m) => return self.choose(m),
            Stmt::Raise(r) => {
                for e in [&r.exc, &r.cause].into_iter().flatten() {
                    self.expr(e);
                }
                return true;
            }
            Stmt::Try(t) => return self.attempt(t),
            Stmt::Assert(a) => {
                self.expr(&a.test);
                self.refine(&a.test, true);
            }
            Stmt::Global(g) => self.globals.extend(g.names.iter().map(|n| n.as_str())),
            Stmt::Expr(e) => {
                self.expr(&e.value);
            }
            Stmt::Break(_) | Stmt::Continue(_) => {
                let env = self.env.clone();
                if let Some(mut frame) = self.loops.pop() {
                    let slot = if stmt.is_break_stmt() { &mut frame.breaks } else { &mut frame.continues };
                    *slot = Some(match slot.take() {
                        Some(old) => self.merge(&old, &env),
                        None => env,
                    });
                    self.loops.push(frame);
                }
                return true;
            }
            Stmt::Import(_) | Stmt::ImportFrom(_) | Stmt::Nonlocal(_) | Stmt::TypeAlias(_) | Stmt::Pass(_) | Stmt::IpyEscapeCommand(_) => {}
        }
        false
    }

    fn give(&mut self, value: &Value<'a>) {
        if self.returned == Value::default() {
            self.returned = Value { stamp: 0, link: None, ..value.clone() };
        } else {
            self.returned.join(value);
        }
        // A comparison is about the callee's own variables and means nothing to the caller.
        self.returned.bind = self.returned.bind.filter(|(_, e)| !matches!(e, Expr::Compare(_) | Expr::BoolOp(_) | Expr::UnaryOp(_) | Expr::Call(_)));
        if let Some(func) = self.func {
            self.returned.taints = self.returned.taints.live().filter(|t| match t.origin {
                Origin::Source(_) => true,
                Origin::Param { func: f, .. } => self.p.encloses(f, Some(func)),
            });
        }
    }

    /// A route handler that returns a string sends it as HTML.
    fn respond(&mut self, e: &'a Expr, value: &Value<'a>) {
        if !self.func.is_some_and(|f| self.p.funcs[f as usize].html_route) {
            return;
        }
        let body = match e {
            Expr::Tuple(t) if !t.elts.is_empty() => &t.elts[0],
            e => e,
        };
        let shape = value.bind.map_or(body, |(_, b)| b);
        if matches!(shape, Expr::Dict(_) | Expr::DictComp(_) | Expr::List(_) | Expr::ListComp(_)) || matches!(body, Expr::Dict(_)) {
            return;
        }
        let taints = self.expr(body).taints;
        let tagged = self.pieces(shape).iter().any(|p| catalog::HTML_TAG.is_match(p));
        self.sink(Family::Web, &taints, !tagged as u8, e.range(), "HTTP response");
    }

    /// Constant text inside a string-building expression.
    pub fn pieces(&self, e: &'a Expr) -> Vec<&'a str> {
        match e {
            Expr::StringLiteral(s) => vec![s.value.to_str()],
            Expr::FString(f) => f
                .value
                .iter()
                .flat_map(|part| match part {
                    ruff_python_ast::FStringPartRef::Literal(l) => vec![&*l.value],
                    ruff_python_ast::FStringPartRef::FString(f) => f.elements.iter().filter_map(|e| e.as_literal()).map(|l| &*l.value).collect(),
                })
                .collect(),
            Expr::BinOp(b) => [self.pieces(&b.left), self.pieces(&b.right)].concat(),
            Expr::Call(c) => c.func.as_attribute_expr().map_or(Vec::new(), |f| self.pieces(&f.value)),
            _ => Vec::new(),
        }
    }

    fn class_body(&mut self, index: u32, body: &'a [Stmt]) {
        let outer = self.env.clone();
        self.block(body);
        let fields: Vec<_> = self.p.classes[index as usize].fields.iter().filter_map(|(n, _, _)| Some((*n, self.env.get(*n)?.clone()))).collect();
        self.env = outer;
        for (name, value) in fields {
            self.contribute(Key::Attr(index, name.into()), value);
        }
    }

    fn repeat(&mut self, body: &'a [Stmt], orelse: &'a [Stmt], test: Option<&'a Expr>, each: Option<(&'a Expr, Value<'a>)>) {
        let forever = matches!(test, Some(Expr::BooleanLiteral(b)) if b.value) || matches!(test, Some(Expr::NumberLiteral(_)));
        let mut head = self.env.clone();
        self.loops.push(Loop::default());
        for _ in 0..3 {
            self.env = head.clone();
            if let Some(test) = test {
                self.expr(test);
                self.refine(test, true);
            }
            if let Some((target, element)) = &each {
                self.assign(target, element.clone(), None);
            }
            let stopped = self.block(body);
            let mut next = if stopped { head.clone() } else { self.merge(&head, &self.env.clone()) };
            if let Some(env) = self.loops.last_mut().and_then(|l| l.continues.take()) {
                next = self.merge(&next, &env);
            }
            if next == head || self.cut {
                break;
            }
            head = next;
        }
        let breaks = self.loops.pop().and_then(|l| l.breaks);
        self.env = head;
        if let Some(test) = test {
            self.refine(test, false);
        }
        self.block(orelse);
        if let Some(env) = breaks {
            self.env = if forever { env } else { self.merge(&self.env.clone(), &env) };
        }
    }

    fn branch(&mut self, node: &'a StmtIf) -> bool {
        let mut after = Vec::new();
        self.expr(&node.test);
        let mut before = self.env.clone();
        self.refine(&node.test, true);
        if !self.block(&node.body) {
            after.push(self.env.clone());
        }
        let mut test = Some(&node.test as &Expr);
        for clause in &node.elif_else_clauses {
            self.env = before;
            if let Some(t) = test {
                self.refine(t, false);
            }
            test = clause.test.as_ref();
            if let Some(t) = test {
                self.expr(t);
            }
            before = self.env.clone();
            if let Some(t) = test {
                self.refine(t, true);
            }
            if !self.block(&clause.body) {
                after.push(self.env.clone());
            }
        }
        if let Some(t) = test {
            self.env = before;
            self.refine(t, false);
            after.push(self.env.clone());
        }
        self.settle_on(after)
    }

    /// Continues with the join of the paths that got here; true if there is none.
    fn settle_on(&mut self, paths: Vec<Env<'a>>) -> bool {
        match paths.into_iter().reduce(|a, b| self.merge(&a, &b)) {
            Some(env) => {
                self.env = env;
                false
            }
            None => true,
        }
    }

    fn attempt(&mut self, t: &'a StmtTry) -> bool {
        let mut thrown = self.env.clone();
        let mut stopped = false;
        for s in &t.body {
            stopped = self.statement(s);
            thrown = self.merge(&thrown, &self.env.clone());
            if stopped {
                break;
            }
        }
        let mut after = Vec::new();
        if !stopped && !self.block(&t.orelse) {
            after.push(self.env.clone());
        }
        for ExceptHandler::ExceptHandler(h) in &t.handlers {
            self.env = thrown.clone();
            if let Some(name) = &h.name {
                self.bind_name(name, Value::default());
            }
            if !self.block(&h.body) {
                after.push(self.env.clone());
            }
        }
        let dead = after.is_empty();
        if dead {
            self.env = thrown;
        } else {
            self.settle_on(after);
        }
        self.block(&t.finalbody) || dead
    }

    fn choose(&mut self, m: &'a ruff_python_ast::StmtMatch) -> bool {
        let subject = self.expr(&m.subject);
        let before = self.env.clone();
        let mut after = Vec::new();
        let mut complete = false;
        for case in &m.cases {
            self.env = before.clone();
            self.capture_pattern(&case.pattern, &subject);
            if literal(&case.pattern) {
                // `case "a" | "b":` proves the subject equals one of our constants.
                self.settle(&m.subject, (ALL, 0));
            } else if let (Expr::Tuple(t), Pattern::MatchSequence(s)) = (&*m.subject, &case.pattern) {
                for (e, _) in t.elts.iter().zip(&s.patterns).filter(|(_, p)| literal(p)) {
                    self.settle(e, (ALL, 0));
                }
            }
            if let Some(guard) = &case.guard {
                self.expr(guard);
                self.refine(guard, true);
            }
            complete |= case.guard.is_none() && case.pattern.is_irrefutable();
            if !self.block(&case.body) {
                after.push(self.env.clone());
            }
        }
        if !complete {
            after.push(before);
        }
        self.settle_on(after)
    }

    fn capture_pattern(&mut self, pattern: &'a Pattern, value: &Value<'a>) {
        if let Some(name) = pattern.capture_name() {
            self.bind_name(name, Value::of(value.taints.clone()));
        }
        match pattern {
            Pattern::MatchSequence(s) => s.patterns.iter().for_each(|p| self.capture_pattern(p, value)),
            Pattern::MatchMapping(m) => m.key_pattern_pairs().for_each(|(_, p)| self.capture_pattern(p, value)),
            Pattern::MatchClass(c) => c.arguments.items.iter().for_each(|p| self.capture_pattern(p.pattern(), value)),
            Pattern::MatchAs(a) => {
                if let Some(inner) = a.pattern.as_deref() {
                    self.capture_pattern(inner, value);
                    if let (Some(name), true) = (&a.name, literal(inner)) {
                        self.bind_name(name, Value::literal());
                    }
                }
            }
            Pattern::MatchOr(o) => o.patterns.iter().for_each(|p| self.capture_pattern(p, value)),
            Pattern::MatchValue(_) | Pattern::MatchSingleton(_) | Pattern::MatchStar(_) => {}
        }
    }

    // --- environments ---

    fn merge(&mut self, a: &Env<'a>, b: &Env<'a>) -> Env<'a> {
        if Rc::ptr_eq(a, b) {
            return a.clone();
        }
        let mut out = a.clone();
        let map = Rc::make_mut(&mut out);
        for (name, theirs) in b.iter() {
            match map.get_mut(name) {
                Some(ours) => ours.join(theirs),
                None => {
                    let mut value = theirs.clone();
                    if let Some(other) = self.inherited(a, name) {
                        value.join(&other);
                    }
                    map.insert(name.clone(), value);
                }
            }
        }
        for name in a.keys().filter(|n| !b.contains_key(*n)) {
            if let Some(other) = self.inherited(b, name)
                && let Some(ours) = map.get_mut(name)
            {
                ours.join(&other);
            }
        }
        out
    }

    /// What `x.y` is in an environment that only knows `x`.
    fn inherited(&mut self, env: &Env<'a>, name: &str) -> Option<Value<'a>> {
        let (end, value) = nearest(env, name)?;
        let mut value = value.clone();
        for part in name[end..].split('.').skip(1) {
            value = self.attribute(&value, part, false);
        }
        Some(value)
    }

    fn forget(&mut self, place: &str) {
        let range = below(place);
        if self.env.range::<Rc<str>, _>(range.clone()).next().is_some() {
            let keys: Vec<_> = self.env.range::<Rc<str>, _>(range).map(|(k, _)| k.clone()).collect();
            let env = Rc::make_mut(&mut self.env);
            keys.iter().for_each(|k| {
                env.remove(k);
            });
        }
    }

    fn bind_name(&mut self, name: &str, value: Value<'a>) {
        self.put(name.into(), value);
    }

    fn put(&mut self, place: Rc<str>, mut value: Value<'a>) {
        self.stamp += 1;
        value.stamp = self.stamp;
        self.forget(&place);
        self.outside.remove(&place);
        if self.globals.contains(&*place) {
            self.contribute(Key::Global(self.module, place.clone()), value.clone());
        }
        Rc::make_mut(&mut self.env).insert(place, value);
    }

    /// Lets a nested function see the variables around it.
    pub fn capture(&mut self, func: u32) {
        if self.func.is_none() {
            return;
        }
        let mut env = self.env.clone();
        if let Some(old) = self.closures.remove(&func) {
            env = self.merge(&old, &env);
        }
        self.closures.insert(func, env);
    }

    pub fn assign(&mut self, target: &'a Expr, value: Value<'a>, node: Option<&'a Expr>) {
        match target {
            Expr::Name(n) => {
                let link = node.filter(|_| !value.taints.is_empty()).and_then(|e| self.link(e, &value));
                let bind = value.bind.or(node.map(|e| (self.module, e)));
                self.put(n.id.as_str().into(), Value { link, bind, ..value });
                if let Some(e) = node {
                    self.spread(&n.id, e);
                }
            }
            Expr::Tuple(_) | Expr::List(_) => {
                let targets = if let Expr::Tuple(t) = target { &t.elts } else { &target.as_list_expr().expect("matched").elts };
                let items = match node {
                    Some(Expr::Tuple(t)) => Some(&t.elts),
                    Some(Expr::List(l)) => Some(&l.elts),
                    _ => None,
                };
                let items = items.filter(|i| i.len() == targets.len() && !i.iter().chain(targets).any(Expr::is_starred_expr));
                // Evaluate all before assigning any: `a, b = b, a`.
                let values: Vec<_> = items.map_or_else(Vec::new, |i| i.iter().map(|e| self.expr(e)).collect());
                for (i, t) in targets.iter().enumerate() {
                    let one = values.get(i).cloned().unwrap_or_else(|| Value { constant: value.constant, ..Value::of(value.taints.clone()) });
                    let swap = items
                        .is_some_and(|i| i.iter().any(|e| matches!(e, Expr::Name(n) if targets.iter().any(|t| matches!(t, Expr::Name(m) if m.id == n.id)))));
                    self.assign(t, one, items.filter(|_| !swap).map(|x| &x[i]));
                }
            }
            Expr::Starred(s) => self.assign(&s.value, value, None),
            Expr::Attribute(a) => {
                let owner = self.base(&a.value);
                self.store_attribute(&owner, &a.attr, &value);
                if let Some(p) = place(target) {
                    let bind = value.bind.or(node.map(|e| (self.module, e)));
                    let link = node.filter(|_| !value.taints.is_empty()).and_then(|e| self.link(e, &value));
                    self.put(p, Value { bind, link, ..value });
                }
            }
            Expr::Subscript(s) => {
                self.expr(&s.slice);
                let owner = self.base(&s.value);
                let mut value = value;
                if owner.kind == Kind::Message {
                    // Header injection is stopped by the email package; who receives the mail is not.
                    let to = text(&s.slice).is_none_or(|k| catalog::MAIL_TO.is_match(k));
                    value.taints = value.taints.marked(0, if to { 0 } else { Family::Mail.bit() });
                }
                self.anchor(&s.value);
                match place(target) {
                    Some(p) => {
                        let link = node.filter(|_| !value.taints.is_empty()).and_then(|e| self.link(e, &value));
                        self.put(p, Value { link, ..value.clone() });
                    }
                    None => self.taint_container(&s.value, &value),
                }
                // Another function may read the container under any key.
                self.escape(&s.value, &value);
            }
            _ => {}
        }
    }

    pub fn store_attribute(&mut self, owner: &Value<'a>, attr: &str, value: &Value<'a>) {
        match owner.kind {
            Kind::Instance(c) | Kind::ClassObject(c) => self.contribute(Key::Attr(c, attr.into()), value.clone()),
            Kind::Module(m) => self.contribute(Key::Global(m, attr.into()), value.clone()),
            _ => {}
        }
    }

    /// Something was put into the container `e` names.
    pub fn taint_container(&mut self, e: &'a Expr, value: &Value<'a>) {
        self.anchor(e);
        let Some(p) = place(e) else { return };
        let mut current = self.base(e);
        current.taints.join(&value.taints);
        current.constant &= value.constant;
        current.link = None;
        self.stamp += 1;
        current.stamp = self.stamp;
        Rc::make_mut(&mut self.env).insert(p, current);
    }

    pub fn escape(&mut self, container: &'a Expr, value: &Value<'a>) {
        let added = Value { constant: value.constant, ..Value::of(value.taints.clone()) };
        match container {
            Expr::Name(n) if self.func.is_some() && (self.outside.contains(n.id.as_str()) || !self.env.contains_key(n.id.as_str())) => {
                if let Some((m, name)) = self.p.locate(self.module, &n.id).filter(|(_, n)| !n.is_empty()) {
                    self.contribute(Key::Global(m, name.into()), added);
                }
            }
            Expr::Attribute(a) => {
                let owner = self.base(&a.value);
                self.store_attribute(&owner, &a.attr, &added);
            }
            Expr::Subscript(s) => self.escape(&s.value, value),
            _ => {}
        }
    }

    /// Makes sure the variable a part is written to is known here, so that reading the whole finds the part.
    fn anchor(&mut self, container: &'a Expr) {
        let Some(p) = place(container) else { return };
        let root = p.split('.').next().unwrap_or("");
        if !self.env.contains_key(root) {
            self.outside.insert(root.into());
            let value = self.global(root);
            Rc::make_mut(&mut self.env).insert(root.into(), value);
        }
        if !self.env.contains_key(&p) {
            let value = self.base(container);
            Rc::make_mut(&mut self.env).insert(p, value);
        }
    }

    /// `d = {"a": x}` and `r = Record(a=x)`: remember which part is tainted.
    fn spread(&mut self, name: &str, e: &'a Expr) {
        let parts: Vec<(String, &'a Expr)> = match e {
            Expr::Dict(d) if d.items.iter().all(|i| i.key.as_ref().is_some_and(|k| key(k).is_some())) => {
                d.items.iter().filter_map(|i| Some((format!("{name}.[{}]", key(i.key.as_ref()?)?), &i.value))).collect()
            }
            Expr::Call(c) if c.arguments.args.is_empty() && c.arguments.keywords.iter().all(|k| k.arg.is_some()) => {
                let Kind::Instance(class) = self.env.get(name).map(|v| v.kind).unwrap_or_default() else { return };
                if self.p.method(class, "__init__").is_some() {
                    return;
                }
                c.arguments.keywords.iter().filter_map(|k| Some((format!("{name}.{}", k.arg.as_ref()?), &k.value))).collect()
            }
            _ => return,
        };
        if parts.is_empty() || parts.len() > 200 {
            return;
        }
        let checked = self.env.get(name).is_some_and(|v| matches!(v.kind, Kind::Instance(c) if self.is_validated(c)));
        for (p, e) in parts {
            let mut value = self.expr(e);
            if checked {
                let owner = self.env[name].clone();
                let field = p.rsplit('.').next().unwrap_or("").to_string();
                value.taints = self.attribute(&owner, &field, false).taints;
            }
            let link = self.link(e, &value);
            let value = Value { link, ..value };
            self.stamp += 1;
            Rc::make_mut(&mut self.env).insert(p.into(), Value { stamp: self.stamp, ..value });
        }
        if let Some(v) = Rc::make_mut(&mut self.env).get_mut(name) {
            v.taints = Taints::default();
        }
    }

    fn link(&mut self, e: &'a Expr, value: &Value<'a>) -> Option<Link> {
        let mut seen = TaintedPlaces { env: &self.env, found: BTreeSet::new() };
        seen.visit_expr(e);
        let found = std::mem::take(&mut seen.found);
        let [only] = found.iter().collect::<Vec<_>>()[..] else { return None };
        let (_, origin) = nearest(&self.env, only)?;
        let mut all = origin.taints.clone();
        for (_, v) in self.env.range::<Rc<str>, _>(below(only)) {
            all.join(&v.taints);
        }
        if value.taints.iter().any(|t| !all.iter().any(|o| o.origin == t.origin)) {
            return None;
        }
        let back = peel(e, ALL).filter(|(p, _)| place(p).as_ref() == Some(only)).map_or(0, |(_, mask)| mask);
        Some(Link { place: only.clone(), stamp: origin.stamp, back })
    }

    /// Applies a proof to a variable, to what was computed from it, and to what it is a form of.
    pub fn settle(&mut self, e: &'a Expr, proof: Proof) {
        let Some((inner, mask)) = peel(e, ALL) else { return };
        let Some(p) = place(inner) else { return };
        let value = self.base(inner);
        if value.taints.is_empty() || proof == (0, 0) {
            return;
        }
        if !self.env.contains_key(&p) {
            Rc::make_mut(&mut self.env).insert(p.clone(), value);
        }
        let mut work = vec![(p, (proof.0 & mask, proof.1 & mask))];
        let mut done = BTreeSet::new();
        while let Some((p, (settled, partial))) = work.pop() {
            if settled | partial == 0 || !done.insert(p.clone()) {
                continue;
            }
            let env = Rc::make_mut(&mut self.env);
            let Some(value) = env.get_mut(&p) else { continue };
            value.taints = value.taints.marked(settled, partial);
            let (stamp, link) = (value.stamp, value.link.clone());
            if let Some(link) = link
                && nearest(&self.env, &link.place).is_some_and(|(_, v)| v.stamp == link.stamp)
            {
                if !self.env.contains_key(&link.place)
                    && let Some(v) = self.inherited(&self.env.clone(), &link.place)
                {
                    Rc::make_mut(&mut self.env).insert(link.place.clone(), v);
                }
                work.push((link.place, (settled & link.back, partial & link.back)));
            }
            work.extend(
                self.env
                    .iter()
                    .filter(|(_, v)| v.link.as_ref().is_some_and(|l| l.place == p && l.stamp == stamp))
                    .map(|(k, _)| (k.clone(), (settled, partial))),
            );
        }
    }

    // --- conditions that prove something about a value ---

    pub fn refine(&mut self, test: &'a Expr, truth: bool) {
        if self.tick() {
            return;
        }
        match test {
            Expr::UnaryOp(u) if u.op == UnaryOp::Not => self.refine(&u.operand, !truth),
            // All parts of a true `and`, or of a false `or`, are known.
            Expr::BoolOp(b) if (b.op == BoolOp::And) == truth => b.values.iter().for_each(|v| self.refine(v, truth)),
            Expr::Named(n) => self.refine(&n.value, truth),
            Expr::Compare(c) if c.ops.len() == 1 => self.compare(&c.operands[0], c.ops[0], &c.operands[1], truth),
            Expr::Name(n) => {
                // `ok = x in ALLOWED` ... `if ok:` counts while nothing it looked at was assigned again.
                let Some(v) = self.env.get(n.id.as_str()) else { return };
                let Some((module, e)) = v.bind.filter(|(_, e)| matches!(e, Expr::Compare(_) | Expr::Call(_) | Expr::BoolOp(_) | Expr::UnaryOp(_))) else {
                    return;
                };
                let stamp = v.stamp;
                let mut names = Names(BTreeSet::new());
                names.visit_expr(e);
                let fresh = |n: &&str| self.env.get(*n).is_none_or(|v| v.stamp < stamp);
                if module == self.module && !names.0.contains(n.id.as_str()) && names.0.iter().all(fresh) {
                    self.refine(e, truth);
                }
            }
            Expr::Call(c) if truth => self.checked_by(c),
            _ => {}
        }
    }

    fn compare(&mut self, left: &'a Expr, op: CmpOp, right: &'a Expr, truth: bool) {
        let holds = match (op, truth) {
            (CmpOp::In | CmpOp::Eq | CmpOp::LtE | CmpOp::IsNot, true) => op,
            (CmpOp::NotIn, false) => CmpOp::In,
            (CmpOp::NotEq, false) => CmpOp::Eq,
            (CmpOp::Is, false) => CmpOp::IsNot,
            _ => return,
        };
        // `re.fullmatch(...) is not None`
        if holds == CmpOp::IsNot {
            if right.is_none_literal_expr() {
                self.refine(left, true);
            }
            return;
        }
        if holds == CmpOp::Eq && right.is_call_expr() && spelled(right).ends_with("commonpath()") {
            return self.compare(right, op, left, truth);
        }
        if holds == CmpOp::Eq && left.is_call_expr() && spelled(left).ends_with("commonpath()") {
            // os.path.commonpath([ROOT, target]) == ROOT
            if let Expr::Call(c) = left
                && let Some(elts) = c.arguments.args.first().and_then(|a| a.as_list_expr().map(|l| &l.elts).or(a.as_tuple_expr().map(|t| &t.elts)))
                && self.expr(right).taints.is_empty()
            {
                elts.iter().for_each(|e| self.contained(e));
            }
            return;
        }
        if holds == CmpOp::In
            && let Expr::Attribute(a) = right
            && a.attr.as_str() == "parents"
        {
            if self.expr(left).taints.is_empty() {
                self.contained(&a.value);
            }
            return;
        }
        if holds == CmpOp::LtE && !matches!(left, Expr::Call(c) if spelled(&c.func) == "set") {
            return;
        }
        let table = self.expr(right);
        if table.taints.iter().any(|t| matches!(t.origin, Origin::Source(_))) {
            return;
        }
        let proven = if holds == CmpOp::Eq {
            table.constant || (table.taints.is_empty() && !right.is_call_expr())
        } else {
            // `x in "some text"` is a substring test and proves little.
            !self.is_text(right, &table) && (table.taints.is_empty() || catalog::ALLOW_NAME.is_match(&spelled(right)))
        };
        self.settle(left, if proven { (ALL, 0) } else { (0, ALL) });
    }

    fn is_text(&self, e: &'a Expr, value: &Value<'a>) -> bool {
        let shape = value.bind.map_or(e, |(_, b)| b);
        match shape {
            Expr::StringLiteral(_) | Expr::BytesLiteral(_) | Expr::FString(_) => true,
            Expr::BinOp(b) => matches!(b.op, Operator::Add | Operator::Mod) && !self.pieces(shape).is_empty(),
            Expr::Call(c) => matches!(c.func.as_attribute_expr().map(|a| a.attr.as_str()), Some("join" | "format" | "lower" | "upper" | "strip" | "read")),
            _ => false,
        }
    }

    /// The path was compared with a trusted root. Without canonicalisation `..` and symlinks still get out.
    fn contained(&mut self, e: &'a Expr) {
        let taints = self.expr(e).taints;
        let file = Family::File.bit();
        self.settle(e, if taints.iter().all(|t| t.resolved) { (file, 0) } else { (0, file) });
    }

    fn checked_by(&mut self, c: &'a ExprCall) {
        let name = self.name(&c.func);
        let method = name.rsplit('.').next().unwrap_or("");
        let args = &c.arguments.args;
        let receiver = c.func.as_attribute_expr().map(|a| &*a.value);
        match (method, receiver) {
            ("is_relative_to", Some(r)) => {
                if args.first().is_some_and(|a| self.expr(a).taints.is_empty()) {
                    self.contained(r);
                }
            }
            ("isalnum" | "isdigit" | "isidentifier" | "isdecimal" | "isnumeric" | "isalpha", Some(r)) => self.settle(r, (ALL, 0)),
            ("startswith", Some(r)) => self.prefixed(r, args.first()),
            ("endswith", Some(r)) => {
                let dotted = args.first().and_then(text).is_some_and(|t| t.starts_with('.') && t.len() > 2);
                let host = peel(r, ALL).is_some_and(|(_, mask)| mask == Family::Url.bit());
                self.settle(r, if dotted && host { (Family::Url.bit(), 0) } else { (0, ALL) });
            }
            ("issubset", Some(r)) if args.first().is_some_and(|a| self.expr(a).taints.is_empty()) => self.settle(r, (ALL, 0)),
            ("fullmatch" | "match" | "search", Some(r)) => {
                let compiled = self.expr(r).bind.and_then(|(_, e)| e.as_call_expr()).or(r.as_call_expr());
                let (pattern, subject) = if name.starts_with("re.") || name.starts_with("regex.") {
                    (args.first(), args.get(1))
                } else {
                    (compiled.filter(|c| spelled(&c.func).ends_with("compile")).and_then(|c| c.arguments.args.first()), args.first())
                };
                let Some(subject) = subject else { return };
                let flags = args.len() > 2 || !c.arguments.keywords.is_empty() || compiled.is_some_and(|c| c.arguments.len() > 1);
                let pattern = pattern.and_then(|p| text(p).or(self.expr(p).bind.and_then(|(_, e)| text(e))));
                let settled = pattern.filter(|_| !flags).map_or(0, |p| catalog::regex_settles(p, method));
                self.settle(subject, (settled, ALL & !settled));
            }
            ("isinstance", None) => {
                let types = args.get(1).map(spelled).unwrap_or_default();
                if let (Some(subject), "int" | "float" | "bool" | "UUID") = (args.first(), types.as_str()) {
                    self.settle(subject, (ALL, 0));
                }
            }
            ("all", None) => {
                let Some(Expr::Generator(g)) = args.first() else { return };
                let [Comprehension { target, iter, ifs, .. }] = &g.generators[..] else { return };
                if !ifs.is_empty() {
                    return;
                }
                let saved = self.env.clone();
                let each = self.expr(iter);
                self.assign(target, Value::of(each.taints), None);
                self.refine(&g.elt, true);
                let proof = self.expr_raw(target).taints.iter().map(|t| (t.settled, t.partial)).reduce(|a, b| (a.0 & b.0, a.1 & b.1));
                self.env = saved;
                self.settle(iter, proof.unwrap_or_default());
            }
            _ => {
                let targets = self.targets(c).0;
                let [(func, skip)] = targets[..] else {
                    if targets.is_empty() && catalog::CLAIMS_SAFE.is_match(method) {
                        args.iter().for_each(|a| self.settle(a, (0, ALL)));
                    }
                    return;
                };
                let proofs = self.s.summary(func, self.unit).on_true;
                self.prove(func, skip, c, &proofs);
            }
        }
    }

    /// `x.startswith(prefix)`: decisive only for a URL up to the end of its host, or a canonical path under a root with separator.
    fn prefixed(&mut self, subject: &'a Expr, prefix: Option<&'a Expr>) {
        let Some(prefix) = prefix else { return };
        let value = self.expr(prefix);
        let shape = value.bind.map_or(prefix, |(_, e)| e);
        let separated = matches!(shape, Expr::BinOp(b) if spelled(&b.right).ends_with("sep") || text(&b.right) == Some("/"));
        let prefixes: Vec<_> = match shape {
            Expr::Tuple(t) => t.elts.iter().map(text).collect(),
            e => vec![text(e)],
        };
        if value.taints.is_empty() && prefixes.iter().all(|p| p.is_some_and(|p| catalog::FIXED_HOST.is_match(p))) && !prefixes.is_empty() {
            self.settle(subject, (Family::Url.bit(), ALL & !Family::Url.bit()));
        } else if separated && value.taints.is_empty() && self.expr(subject).taints.iter().all(|t| t.resolved) {
            self.settle(subject, (Family::File.bit(), 0));
        } else {
            self.settle(subject, (0, ALL));
        }
    }

    // --- expressions ---

    pub fn name(&self, e: &Expr) -> String {
        let name = spelled(e);
        let head = name.split(['.', '(', '[']).next().unwrap_or("");
        if self.env.contains_key(head) { name } else { self.p.imported(self.module, &name) }
    }

    /// The value of an expression, proven constants removed.
    pub fn expr(&mut self, e: &'a Expr) -> Value<'a> {
        let mut value = self.expr_raw(e);
        value.taints = value.taints.live();
        value
    }

    /// A container as such, without what is known about its parts.
    pub fn base(&mut self, e: &'a Expr) -> Value<'a> {
        if let Some(p) = place(e)
            && let Some(v) = self.env.get(&p)
        {
            return v.clone();
        }
        match e {
            Expr::Name(n) => self.global(&n.id),
            Expr::Attribute(a) => {
                let owner = self.base(&a.value);
                let mut v = self.attribute(&owner, &a.attr, true);
                v.stamp = owner.stamp;
                v
            }
            Expr::Subscript(s) if key(&s.slice).is_some() => {
                let owner = self.base(&s.value);
                Value { constant: owner.constant, stamp: owner.stamp, ..Value::of(owner.taints) }
            }
            Expr::Call(c) if self.results.contains_key(&address(c)) => self.results[&address(c)].clone(),
            _ => self.expr_raw(e),
        }
    }

    fn global(&mut self, name: &str) -> Value<'a> {
        let Some((module, rest)) = self.p.locate(self.module, name) else { return Value::default() };
        self.symbol(module, &rest)
    }

    fn symbol(&mut self, module: u32, name: &str) -> Value<'a> {
        if name.is_empty() {
            return Value::kind(Kind::Module(module));
        }
        match self.p.resolve(module, name) {
            Some(Kind::Unknown) => self.s.store(&Key::Global(module, name.into()), self.unit).unwrap_or_default(),
            Some(kind) => Value::kind(kind),
            None => Value::default(),
        }
    }

    pub fn attribute(&mut self, owner: &Value<'a>, attr: &str, follow: bool) -> Value<'a> {
        let mut out = Value::of(owner.taints.clone());
        match owner.kind {
            Kind::Module(m) => {
                return match self.p.locate(m, attr) {
                    Some((m, rest)) => self.symbol(m, &rest),
                    None => Value::default(),
                };
            }
            Kind::Instance(c) | Kind::ClassObject(c) => {
                if let Some(f) = self.p.method(c, attr) {
                    let property = self.p.funcs[f as usize].decorators.iter().any(|d| d.ends_with("property"));
                    if property && follow {
                        let taints = self.s.summary(f, self.unit).returns.taints;
                        out.taints.join(&taints.filter(|t| matches!(t.origin, Origin::Source(_))));
                        return out;
                    }
                    return Value::kind(Kind::Func(f));
                }
                let lineage = self.p.lineage(c);
                let field = lineage.iter().find_map(|&c| {
                    let class = &self.p.classes[c as usize];
                    class.fields.iter().find(|(n, _, _)| *n == attr).map(|f| (class, *f))
                });
                if let Some((class, (_, annotation, default))) = field
                    && self.is_validated(c)
                {
                    let settled = annotation.map_or(0, |a| self.constrained(a, class.module)) | default.map_or(0, field_pattern);
                    out.taints = out.taints.marked(settled, 0);
                }
                let mut stored: Option<Value<'a>> = None;
                for &c in lineage.iter() {
                    if let Some(v) = self.s.store(&Key::Attr(c, attr.into()), self.unit) {
                        match &mut stored {
                            Some(s) => s.join(&v),
                            None => stored = Some(v),
                        }
                    }
                }
                if let Some(mut stored) = stored {
                    if field.is_some() || owner.taints.is_empty() {
                        stored.taints.join(&out.taints);
                    }
                    return stored;
                }
            }
            Kind::Model => out.kind = Kind::Model,
            Kind::Path if matches!(attr, "name" | "stem" | "suffix") => out.taints = out.taints.marked(Family::File.bit(), 0),
            Kind::Path if attr == "parent" => out.kind = Kind::Path,
            _ => {}
        }
        if catalog::CLEAN_ATTR.is_match(attr) {
            out.taints = Taints::default();
        }
        out
    }

    /// Model classes of pydantic check their annotations when they are built.
    pub fn is_validated(&self, class: u32) -> bool {
        self.p.derives(class, &["BaseModel", "SQLModel", "BaseSettings", "Schema"])
    }

    pub fn is_enum(&self, class: u32) -> bool {
        self.p.derives(class, &["Enum", "StrEnum", "IntEnum"])
    }

    /// Families for which a value validated against this annotation cannot do harm.
    pub fn constrained(&self, annotation: &Expr, module: u32) -> u8 {
        match annotation {
            Expr::Name(_) | Expr::Attribute(_) => {
                let name = spelled(annotation);
                if matches!(
                    name.rsplit('.').next(),
                    Some("int" | "float" | "bool" | "UUID" | "UUID4" | "Decimal" | "date" | "datetime" | "PositiveInt" | "NonNegativeInt" | "IPvAnyAddress")
                ) {
                    return ALL;
                }
                if matches!(self.p.resolve(module, &name), Some(Kind::ClassObject(c)) if self.is_enum(c)) { ALL } else { 0 }
            }
            Expr::Subscript(s) => match spelled(&s.value).rsplit('.').next() {
                Some("Literal") => ALL,
                Some("Optional" | "list" | "List" | "set" | "Set" | "Sequence" | "tuple") => self.constrained(&s.slice, module),
                Some("Annotated") => match &*s.slice {
                    Expr::Tuple(t) => t.elts.iter().skip(1).map(field_pattern).fold(t.elts.first().map_or(0, |e| self.constrained(e, module)), |a, b| a | b),
                    _ => 0,
                },
                _ => 0,
            },
            Expr::BinOp(b) if b.op == Operator::BitOr => self.constrained(&b.left, module) & self.constrained(&b.right, module),
            Expr::NoneLiteral(_) => ALL,
            _ => 0,
        }
    }

    pub fn annotated(&self, annotation: &Expr) -> Kind {
        let name = match annotation {
            Expr::BinOp(b) if b.right.is_none_literal_expr() => return self.annotated(&b.left),
            Expr::Subscript(s) if spelled(&s.value).ends_with("Optional") => return self.annotated(&s.slice),
            Expr::StringLiteral(s) => s.value.to_str().to_string(),
            _ => spelled(annotation),
        };
        match self.p.resolve(self.module, &name) {
            Some(Kind::ClassObject(c)) => Kind::Instance(c),
            Some(_) => Kind::Unknown,
            None => catalog::constructed(&self.p.imported(self.module, &name)),
        }
    }

    pub fn all_of(&mut self, parts: impl IntoIterator<Item = &'a Expr>) -> Value<'a> {
        let mut out = Value::literal();
        for part in parts {
            let v = self.expr(part);
            out.taints.join(&v.taints);
            out.constant &= v.constant;
        }
        out
    }

    fn expr_raw(&mut self, e: &'a Expr) -> Value<'a> {
        if self.tick() {
            return Value::default();
        }
        if let Some(p) = place(e) {
            if let Some(known) = self.env.get(&p) {
                let mut value = known.clone();
                for (_, part) in self.env.range::<Rc<str>, _>(below(&p)) {
                    value.taints.join(&part.taints.live());
                    value.constant &= part.constant;
                }
                return value;
            }
            // A dict display names all its keys, so an unknown key is not in it.
            if let Expr::Subscript(s) = e {
                return self.whole_or_part(&s.value);
            }
        }
        match e {
            Expr::Name(n) => self.global(&n.id),
            Expr::Attribute(a) => {
                let owner = if place(&a.value).is_some() { self.base(&a.value) } else { self.expr(&a.value) };
                self.attribute(&owner, &a.attr, true)
            }
            Expr::Call(c) => {
                let value = self.call(c);
                self.results.insert(address(c), value.clone());
                value
            }
            Expr::Subscript(s) => {
                // TABLE[tainted] picks from the table, so only the table matters.
                self.expr(&s.slice);
                let v = self.expr(&s.value);
                Value { constant: v.constant, ..Value::of(v.taints) }
            }
            Expr::Named(n) => {
                let value = self.expr(&n.value);
                self.assign(&n.target, value.clone(), Some(&n.value));
                value
            }
            Expr::Await(a) => self.expr(&a.value),
            Expr::Starred(s) => self.expr(&s.value),
            Expr::BoolOp(b) => {
                let mut kind = Kind::Unknown;
                let mut out = Value::literal();
                let saved = self.env.clone();
                for v in &b.values {
                    let value = self.expr(v);
                    out.taints.join(&value.taints);
                    out.constant &= value.constant;
                    kind = if kind.is_known() { kind } else { value.kind };
                    // Later operands run only if the earlier ones let them.
                    self.refine(v, b.op == BoolOp::And);
                }
                let walrus = b.values.iter().any(|v| matches!(v, Expr::Named(_)));
                if !walrus {
                    self.env = saved;
                }
                Value { kind, ..out }
            }
            Expr::BinOp(b) => self.binary(b),
            Expr::UnaryOp(u) => {
                let v = self.expr(&u.operand);
                if u.op == UnaryOp::Not { Value { constant: v.constant, ..Value::default() } } else { v }
            }
            Expr::Lambda(l) => {
                let Some(&index) = self.p.by_node.get(&address(l)) else { return Value::default() };
                self.capture(index);
                Value::kind(Kind::Func(index))
            }
            Expr::If(i) => {
                self.expr(&i.test);
                let before = self.env.clone();
                self.refine(&i.test, true);
                let mut out = self.expr(&i.body);
                self.env = before.clone();
                self.refine(&i.test, false);
                let other = self.expr(&i.orelse);
                self.env = before;
                out.join(&other);
                Value { stamp: 0, link: None, ..out }
            }
            Expr::Dict(d) => {
                let mut out = self.all_of(d.items.iter().flat_map(|i| i.key.iter().chain([&i.value])));
                out.bind = Some((self.module, e));
                out
            }
            Expr::Set(s) => self.all_of(&s.elts),
            Expr::List(l) => self.all_of(&l.elts),
            Expr::Tuple(t) => self.all_of(&t.elts),
            Expr::ListComp(c) => self.comprehension(&c.generators, &c.elt, None),
            Expr::SetComp(c) => self.comprehension(&c.generators, &c.elt, None),
            Expr::Generator(c) => self.comprehension(&c.generators, &c.elt, None),
            Expr::DictComp(c) => self.comprehension(&c.generators, &c.value, c.key.as_deref()),
            Expr::Yield(y) => {
                if let Some(value) = y.value.as_deref() {
                    let v = self.expr(value);
                    self.give(&v);
                }
                Value::default()
            }
            Expr::YieldFrom(y) => {
                let v = self.expr(&y.value);
                self.give(&v);
                Value::default()
            }
            Expr::Compare(c) => {
                let v = self.all_of(&*c.operands);
                Value { constant: v.constant, ..Value::default() }
            }
            Expr::FString(f) => {
                let v = self.interpolated(f.value.elements());
                self.building(e, v)
            }
            Expr::TString(t) => self.interpolated(t.value.elements()),
            Expr::StringLiteral(_) => Value { bind: Some((self.module, e)), ..Value::literal() },
            Expr::Slice(s) => {
                for part in [&s.lower, &s.upper, &s.step].into_iter().flatten() {
                    self.expr(part);
                }
                Value::default()
            }
            Expr::BytesLiteral(_) | Expr::NumberLiteral(_) | Expr::BooleanLiteral(_) | Expr::NoneLiteral(_) | Expr::EllipsisLiteral(_) => Value::literal(),
            Expr::IpyEscapeCommand(_) => Value::default(),
        }
    }

    pub fn whole_or_part(&mut self, container: &'a Expr) -> Value<'a> {
        let base = self.base(container);
        if !base.bind.is_some_and(|(_, e)| e.is_dict_expr()) {
            let v = self.expr(container);
            return Value { constant: v.constant, ..Value::of(v.taints) };
        }
        Value { constant: base.constant, ..Value::of(base.taints) }
    }

    fn interpolated(&mut self, parts: impl Iterator<Item = &'a InterpolatedStringElement>) -> Value<'a> {
        let mut out = Value::literal();
        for part in parts.filter_map(|p| p.as_interpolation()) {
            let mut v = self.expr(&part.expression);
            if let Some(spec) = &part.format_spec {
                let s = self.interpolated(spec.elements.iter());
                v.taints.join(&s.taints);
                v.constant &= s.constant;
            }
            // `!r` quotes for Python only.
            out.taints.join(&v.taints);
            out.constant &= v.constant;
        }
        out
    }

    /// Text put together from parts: it is no longer a canonical path, and a fixed prefix may pin the host of a URL.
    fn building(&mut self, e: &'a Expr, value: Value<'a>) -> Value<'a> {
        if value.taints.is_empty() {
            return value;
        }
        let host = if self.host_is_fixed(e) { Family::Url.bit() } else { 0 };
        let taints = value.taints.map(|t| {
            t.resolved = false;
            t.settled |= host;
        });
        Value { constant: false, bind: Some((self.module, e)), ..Value::of(taints) }
    }

    /// True if everything up to and including the first slash after the host comes from us.
    fn host_is_fixed(&mut self, e: &'a Expr) -> bool {
        let mut prefix = String::new();
        let mut unknown_base = false;
        let mut parts = Vec::new();
        flatten(e, &mut parts);
        for part in parts {
            let literal = match part {
                Part::Text(t) => Some(t.to_string()),
                Part::Expr(x) => {
                    let v = self.expr(x);
                    if !v.taints.is_empty() {
                        break;
                    }
                    let known = v.bind.and_then(|(_, b)| text(b)).map(String::from);
                    unknown_base |= known.is_none() && prefix.is_empty();
                    known
                }
            };
            match literal {
                Some(t) => prefix.push_str(&t),
                None => prefix.push('x'),
            }
            if catalog::FIXED_HOST.is_match(&prefix) || (unknown_base && prefix.starts_with("x/")) {
                return true;
            }
        }
        false
    }

    /// `"https://host/{}".format(x)` and `"https://host/%s" % x`.
    pub fn template_pins_host(&mut self, template: &'a Expr, hole: char) -> bool {
        let bound = self.expr(template).bind.map_or(template, |(_, e)| e);
        text(bound).and_then(|t| t.split(hole).next()).is_some_and(|t| catalog::FIXED_HOST.is_match(t))
    }

    fn binary(&mut self, b: &'a ruff_python_ast::ExprBinOp) -> Value<'a> {
        let left = self.expr(&b.left);
        let right = self.expr(&b.right);
        let mut out = Value { constant: left.constant && right.constant, ..Value::of(left.taints.clone()) };
        out.kind = match (b.op, left.kind, right.kind) {
            (Operator::BitOr, Kind::Model, _) | (Operator::BitOr, _, Kind::Model) => Kind::Model,
            (Operator::Div, l, r) if l == Kind::Path || r == Kind::Path || b.right.is_string_literal_expr() => Kind::Path,
            _ => Kind::Unknown,
        };
        if matches!(b.op, Operator::Add | Operator::Mod) && !right.taints.is_empty() {
            let url = Family::Url.bit();
            let fixed = if !left.taints.is_empty() {
                matches!(&*b.left, Expr::BinOp(_) | Expr::FString(_)) && left.taints.iter().all(|t| t.settled & url != 0)
            } else if b.op == Operator::Mod {
                self.template_pins_host(&b.left, '%')
            } else {
                self.host_is_fixed(&b.left)
            };
            out.taints.join(&right.taints.marked(if fixed { url } else { 0 }, 0));
        } else {
            out.taints.join(&right.taints);
        }
        out.taints = out.taints.map(|t| t.resolved = false);
        out
    }

    fn comprehension(&mut self, generators: &'a [Comprehension], value: &'a Expr, key: Option<&'a Expr>) -> Value<'a> {
        let saved = self.env.clone();
        for g in generators {
            let iter = self.expr(&g.iter);
            let element = Value { constant: iter.constant, ..Value::of(iter.taints) };
            self.assign(&g.target, element, None);
            for test in &g.ifs {
                self.expr(test);
                self.refine(test, true);
            }
        }
        let mut out = self.expr(value);
        if let Some(key) = key {
            let k = self.expr(key);
            out.taints.join(&k.taints);
            out.constant &= k.constant;
        }
        self.env = saved;
        Value { constant: out.constant, ..Value::of(out.taints) }
    }

    pub fn sink(&mut self, family: Family, taints: &Taints, weak: u8, at: TextRange, name: &str) {
        if taints.is_empty() {
            return;
        }
        let hit = Hit { family, module: self.module, line: self.here().line(at.start()), name: name.into(), weak };
        for t in taints.iter() {
            self.effect(Target::Sink(hit.clone()), t.clone());
        }
    }
}

enum Part<'a> {
    Text(&'a str),
    Expr(&'a Expr),
}

fn flatten<'a>(e: &'a Expr, out: &mut Vec<Part<'a>>) {
    match e {
        Expr::FString(f) => {
            for part in f.value.iter() {
                match part {
                    ruff_python_ast::FStringPartRef::Literal(l) => out.push(Part::Text(&l.value)),
                    ruff_python_ast::FStringPartRef::FString(f) => out.extend(f.elements.iter().map(|e| match e {
                        InterpolatedStringElement::Literal(l) => Part::Text(&l.value),
                        InterpolatedStringElement::Interpolation(i) => Part::Expr(&i.expression),
                    })),
                }
            }
        }
        Expr::StringLiteral(s) => out.push(Part::Text(s.value.to_str())),
        Expr::BinOp(b) if b.op == Operator::Add => {
            flatten(&b.left, out);
            flatten(&b.right, out);
        }
        e => out.push(Part::Expr(e)),
    }
}

struct Names<'a>(BTreeSet<&'a str>);

impl<'a> Visitor<'a> for Names<'a> {
    fn visit_expr(&mut self, e: &'a Expr) {
        if let Expr::Name(n) = e {
            self.0.insert(n.id.as_str());
        }
        walk_expr(self, e);
    }
}

fn literal(pattern: &Pattern) -> bool {
    match pattern {
        Pattern::MatchOr(o) => o.patterns.iter().all(literal),
        Pattern::MatchValue(v) => v.value.is_literal_expr() || v.value.is_attribute_expr(),
        Pattern::MatchSingleton(_) => true,
        _ => false,
    }
}

/// `Field(pattern=r"...")`; pydantic searches, so the pattern needs its anchors.
fn field_pattern(e: &Expr) -> u8 {
    let Expr::Call(c) = e else { return 0 };
    let pattern = c.arguments.keywords.iter().find(|k| k.arg.as_ref().is_some_and(|a| a == "pattern" || a == "regex")).and_then(|k| text(&k.value));
    pattern.map_or(0, |p| catalog::regex_settles(p, "search"))
}

fn meet(all: &mut Option<Vec<Proof>>, now: Vec<Proof>) {
    match all {
        // Partly covered on one path and settled on the other is partly covered.
        Some(all) => all.iter_mut().zip(now).for_each(|(a, b)| *a = (a.0 & b.0, (a.0 | a.1) & (b.0 | b.1) & !(a.0 & b.0))),
        None => *all = Some(now),
    }
}
