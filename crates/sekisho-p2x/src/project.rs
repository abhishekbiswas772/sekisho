//! Modules, functions and classes of the scanned project, and import resolution between them.

use crate::catalog;
use crate::flow::Kind;
use ruff_python_ast::visitor::{Visitor, walk_expr, walk_stmt};
use ruff_python_ast::{Decorator, Expr, ExprLambda, Parameters, Stmt, StmtFunctionDef};
use ruff_text_size::TextSize;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// A module and a dotted name inside it.
type Location = (u32, String);

pub struct Module<'a> {
    pub path: String,
    pub name: String,
    pub body: &'a [Stmt],
    pub source: &'a str,
    /// Byte offset at which each line starts.
    pub lines: Vec<u32>,
    pub aliases: HashMap<&'a str, String>,
    stars: Vec<String>,
}

impl Module<'_> {
    pub fn line(&self, at: TextSize) -> u32 {
        self.lines.partition_point(|&start| start <= at.to_u32()) as u32
    }

    pub fn line_text(&self, line: u32) -> &str {
        let start = self.lines.get((line as usize).saturating_sub(1)).copied().unwrap_or(0) as usize;
        let end = self.lines.get(line as usize).map_or(self.source.len(), |&e| e as usize);
        self.source.get(start..end).unwrap_or("").trim()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Positional,
    KeywordOnly,
    Rest,
    KeywordRest,
}

pub struct Param<'a> {
    pub name: &'a str,
    pub slot: Slot,
    pub annotation: Option<&'a Expr>,
    pub default: Option<&'a Expr>,
}

#[derive(Clone, Copy)]
pub enum Body<'a> {
    Block(&'a [Stmt]),
    Expr(&'a Expr),
}

pub struct Func<'a> {
    pub module: u32,
    /// Qualified inside its module.
    pub name: String,
    pub body: Body<'a>,
    pub params: Vec<Param<'a>>,
    pub class: Option<u32>,
    /// Enclosing function.
    pub parent: Option<u32>,
    pub decorators: Vec<String>,
    /// The first parameter is the instance or class.
    pub bound: bool,
    pub nested: Vec<u32>,
    /// Name of the web framework response class, for a route handler.
    pub html_route: bool,
}

pub struct Class<'a> {
    pub module: u32,
    pub bases: Vec<String>,
    pub methods: HashMap<&'a str, u32>,
    pub fields: Vec<(&'a str, Option<&'a Expr>, Option<&'a Expr>)>,
}

#[derive(Default)]
pub struct Project<'a> {
    pub modules: Vec<Module<'a>>,
    pub funcs: Vec<Func<'a>>,
    pub classes: Vec<Class<'a>>,
    /// Function definitions and lambdas by address.
    pub by_node: HashMap<usize, u32>,
    pub class_by_node: HashMap<usize, u32>,
    /// Methods by bare name, for calls on an object of unknown type.
    pub methods: HashMap<&'a str, Vec<u32>>,
    symbols: HashMap<String, Kind>,
    by_last: HashMap<String, Vec<u32>>,
    lineages: RefCell<HashMap<u32, Rc<[u32]>>>,
    cache: RefCell<HashMap<Location, Option<Location>>>,
}

pub fn address<T>(node: &T) -> usize {
    std::ptr::from_ref(node) as usize
}

/// `a.b().c` of an expression, without resolving anything. `?` stands for what has no name.
pub fn spelled(e: &Expr) -> String {
    match e {
        Expr::Name(n) => n.id.to_string(),
        Expr::Attribute(a) => format!("{}.{}", spelled(&a.value), a.attr),
        Expr::Call(c) => spelled(&c.func) + "()",
        Expr::Subscript(s) => spelled(&s.value) + "[]",
        Expr::Await(a) => spelled(&a.value),
        _ => "?".into(),
    }
}

impl<'a> Project<'a> {
    pub fn add(&mut self, path: String, source: &'a str, body: &'a [Stmt]) {
        let index = self.modules.len() as u32;
        let (name, package) = module_name(&path);
        let bytes = source.as_bytes();
        let breaks = bytes.iter().enumerate().filter(|&(i, &b)| b == b'\n' || (b == b'\r' && bytes.get(i + 1) != Some(&b'\n')));
        let lines = std::iter::once(0).chain(breaks.map(|(i, _)| i as u32 + 1)).collect();
        self.by_last.entry(name.rsplit('.').next().unwrap_or("").to_string()).or_default().push(index);
        self.modules.push(Module { path, name, body, source, lines, aliases: HashMap::new(), stars: Vec::new() });
        let mut collector = Collector { project: self, module: index, package, prefix: String::new(), class: None, direct: false, func: None };
        collector.visit_body(body);
    }

    /// The project's own function, class or module behind a dotted name used in module `from`.
    pub fn resolve(&self, from: u32, name: &str) -> Option<Kind> {
        let (module, rest) = self.locate(from, name)?;
        if rest.is_empty() { Some(Kind::Module(module)) } else { self.symbols.get(&format!("{module}:{rest}")).copied() }
    }

    /// The module a dotted name leads to through imports and re-exports, and what remains of the name there.
    pub fn locate(&self, from: u32, name: &str) -> Option<Location> {
        let key = (from, name.to_string());
        if let Some(known) = self.cache.borrow().get(&key) {
            return known.clone();
        }
        let found = self.locate_in(from, name, &mut HashSet::new());
        self.cache.borrow_mut().insert(key, found.clone());
        found
    }

    /// `seen` keeps cycles of `import *` from being walked along every path.
    fn locate_in(&self, module: u32, name: &str, seen: &mut HashSet<Location>) -> Option<Location> {
        let first = seen.is_empty();
        if seen.len() > 500 || !seen.insert((module, name.to_string())) {
            return None;
        }
        if self.symbols.contains_key(&format!("{module}:{name}")) {
            return Some((module, name.to_string()));
        }
        let (head, tail) = name.split_once('.').unwrap_or((name, ""));
        let m = &self.modules[module as usize];
        if let Some(target) = m.aliases.get(head) {
            let full = if tail.is_empty() { target.clone() } else { format!("{target}.{tail}") };
            return self.locate_absolute(module, &full, seen);
        }
        // A plain global of this module.
        if !first && self.symbols.contains_key(&format!("{module}:{head}")) {
            return Some((module, name.to_string()));
        }
        if let Some(found) = m.stars.iter().find_map(|star| self.locate_absolute(module, &format!("{star}.{name}"), seen)) {
            return Some(found);
        }
        // `import pkg.sub` makes `sub` an attribute of `pkg`.
        let sub = format!("{}.{head}", m.name);
        let inner = self.by_last.get(head)?.iter().copied().find(|&i| self.modules[i as usize].name == sub)?;
        if tail.is_empty() { Some((inner, String::new())) } else { self.locate_in(inner, tail, seen) }
    }

    fn locate_absolute(&self, from: u32, full: &str, seen: &mut HashSet<Location>) -> Option<Location> {
        if let Some(module) = self.module_named(from, full) {
            return Some((module, String::new()));
        }
        full.rmatch_indices('.').take(8).find_map(|(at, _)| {
            let module = self.module_named(from, &full[..at])?;
            self.locate_in(module, &full[at + 1..], seen)
        })
    }

    /// The scan root may sit inside or above the import root, so suffixes count; the closest module wins.
    fn module_named(&self, from: u32, name: &str) -> Option<u32> {
        let ends = |long: &str, short: &str| long.strip_suffix(short).is_some_and(|r| r.is_empty() || r.ends_with('.'));
        let here = &self.modules[from as usize].name;
        self.by_last
            .get(name.rsplit('.').next()?)?
            .iter()
            .copied()
            .filter(|&m| {
                let full = &self.modules[m as usize].name;
                m != from && !full.is_empty() && (ends(full, name) || ends(name, full))
            })
            .max_by_key(|&m| {
                let full = &self.modules[m as usize].name;
                (full == name, full.split('.').zip(here.split('.')).take_while(|(a, b)| a == b).count(), std::cmp::Reverse(m))
            })
    }

    /// The class and its project base classes, nearest first.
    pub fn lineage(&self, class: u32) -> Rc<[u32]> {
        if let Some(known) = self.lineages.borrow().get(&class) {
            return known.clone();
        }
        let mut out = vec![class];
        let mut at = 0;
        while at < out.len() && out.len() < 32 {
            let c = &self.classes[out[at] as usize];
            for base in &c.bases {
                if let Some(Kind::ClassObject(b)) = self.resolve(c.module, base)
                    && !out.contains(&b)
                {
                    out.push(b);
                }
            }
            at += 1;
        }
        let out: Rc<[u32]> = out.into();
        self.lineages.borrow_mut().insert(class, out.clone());
        out
    }

    pub fn method(&self, class: u32, name: &str) -> Option<u32> {
        self.lineage(class).iter().find_map(|&c| self.classes[c as usize].methods.get(name).copied())
    }

    /// True if the class or a base derives from an outside class whose name ends in one of `names`.
    pub fn derives(&self, class: u32, names: &[&str]) -> bool {
        self.lineage(class).iter().any(|&c| {
            self.classes[c as usize].bases.iter().any(|b| {
                let last = b.rsplit('.').next().unwrap_or(b);
                names.contains(&last)
            })
        })
    }

    /// Dotted name with the first part replaced by what it was imported as.
    pub fn imported(&self, module: u32, name: &str) -> String {
        let cut = name.find(['.', '(', '[']).unwrap_or(name.len());
        match self.modules[module as usize].aliases.get(&name[..cut]) {
            Some(full) => format!("{full}{}", &name[cut..]),
            None => name.to_string(),
        }
    }

    pub fn encloses(&self, outer: u32, inner: Option<u32>) -> bool {
        std::iter::successors(inner, |&f| self.funcs[f as usize].parent).any(|f| f == outer)
    }
}

fn module_name(path: &str) -> (String, bool) {
    let stem = path.strip_suffix(".py").or_else(|| path.strip_suffix(".pyw")).unwrap_or(path);
    let mut parts: Vec<_> = stem.split(['/', '\\']).filter(|p| !p.is_empty() && *p != "." && *p != "..").collect();
    let package = parts.last() == Some(&"__init__");
    if package {
        parts.pop();
    }
    (parts.join("."), package)
}

struct Collector<'p, 'a> {
    project: &'p mut Project<'a>,
    module: u32,
    package: bool,
    prefix: String,
    class: Option<u32>,
    /// Statements belong to the class body itself, not to a method in it.
    direct: bool,
    func: Option<u32>,
}

impl<'a> Collector<'_, 'a> {
    fn alias(&mut self, name: &'a str, target: String) {
        self.project.modules[self.module as usize].aliases.insert(name, target);
    }

    fn params(parameters: &'a Parameters) -> Vec<Param<'a>> {
        let plain = |slot| {
            move |p: &'a ruff_python_ast::ParameterWithDefault| Param {
                name: p.parameter.name.as_str(),
                slot,
                annotation: p.parameter.annotation.as_deref(),
                default: p.default.as_deref(),
            }
        };
        let rest = |slot| move |p: &'a ruff_python_ast::Parameter| Param { name: p.name.as_str(), slot, annotation: None, default: None };
        let mut out: Vec<_> = parameters.posonlyargs.iter().chain(&parameters.args).map(plain(Slot::Positional)).collect();
        out.extend(parameters.vararg.as_deref().map(rest(Slot::Rest)));
        out.extend(parameters.kwonlyargs.iter().map(plain(Slot::KeywordOnly)));
        out.extend(parameters.kwarg.as_deref().map(rest(Slot::KeywordRest)));
        out
    }

    fn function(&mut self, node: usize, name: &str, params: Vec<Param<'a>>, body: Body<'a>, decorators: &'a [Decorator]) -> u32 {
        let index = self.project.funcs.len() as u32;
        let names: Vec<_> = decorators.iter().map(|d| self.project.imported(self.module, &spelled(&d.expression))).collect();
        let class = self.class;
        let bound = self.direct && !names.iter().any(|d| d == "staticmethod") && !params.is_empty();
        let html_class = decorators.iter().any(|d| match &d.expression {
            Expr::Call(c) => {
                c.arguments.keywords.iter().any(|k| k.arg.as_ref().is_some_and(|a| a == "response_class") && spelled(&k.value).ends_with("HTMLResponse"))
            }
            _ => false,
        });
        let flask = self.project.modules[self.module as usize].aliases.values().any(|a| a.starts_with("flask") || a.starts_with("quart"));
        let html_route = names.iter().any(|d| catalog::ROUTE_DECORATOR.is_match(d)) && (flask || html_class);
        self.project.funcs.push(Func {
            module: self.module,
            name: format!("{}{name}", self.prefix),
            body,
            params,
            class,
            parent: self.func,
            decorators: names,
            bound,
            nested: Vec::new(),
            html_route,
        });
        self.project.by_node.insert(node, index);
        if let Some(parent) = self.func {
            self.project.funcs[parent as usize].nested.push(index);
        }
        index
    }

    fn within(&mut self, prefix: String, class: Option<u32>, direct: bool, func: Option<u32>, walk: impl FnOnce(&mut Self)) {
        let saved = (std::mem::replace(&mut self.prefix, prefix), self.class, self.direct, self.func);
        (self.class, self.direct, self.func) = (class, direct, func);
        walk(self);
        (self.prefix, self.class, self.direct, self.func) = saved;
    }

    fn symbol(&mut self, name: &str, kind: Kind) {
        self.project.symbols.insert(format!("{}:{}{name}", self.module, self.prefix), kind);
    }

    fn define(&mut self, f: &'a StmtFunctionDef) {
        let index = self.function(address(f), &f.name, Self::params(&f.parameters), Body::Block(&f.body), &f.decorator_list);
        self.symbol(&f.name, Kind::Func(index));
        if let (Some(class), true) = (self.class, self.direct) {
            self.project.classes[class as usize].methods.insert(f.name.as_str(), index);
            self.project.methods.entry(f.name.as_str()).or_default().push(index);
        }
        let prefix = format!("{}{}.", self.prefix, f.name);
        let class = self.class;
        self.within(prefix, class, false, Some(index), |c| {
            for p in f.parameters.iter_non_variadic_params().filter_map(|p| p.default.as_deref()) {
                c.visit_expr(p);
            }
            c.visit_body(&f.body);
        });
    }
}

impl<'a> Visitor<'a> for Collector<'_, 'a> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        match stmt {
            Stmt::FunctionDef(f) => self.define(f),
            Stmt::ClassDef(c) => {
                let index = self.project.classes.len() as u32;
                let bases = c.arguments.iter().flat_map(|a| &a.args).map(spelled).collect();
                self.project.classes.push(Class { module: self.module, bases, methods: HashMap::new(), fields: Vec::new() });
                self.project.class_by_node.insert(address(c), index);
                self.symbol(&c.name, Kind::ClassObject(index));
                let func = self.func;
                self.within(format!("{}{}.", self.prefix, c.name), Some(index), true, func, |s| s.visit_body(&c.body));
            }
            Stmt::Import(i) => {
                for a in &i.names {
                    let full = a.name.as_str();
                    match &a.asname {
                        Some(short) => self.alias(short.as_str(), full.to_string()),
                        None => {
                            let head = full.split('.').next().unwrap_or(full);
                            self.alias(head, head.to_string());
                        }
                    }
                }
            }
            Stmt::ImportFrom(i) => {
                let mut base = i.module.as_ref().map_or(String::new(), |m| m.to_string());
                if i.level > 0 {
                    let name = &self.project.modules[self.module as usize].name;
                    let up = (i.level as usize).saturating_sub(self.package as usize);
                    let parts: Vec<_> = name.split('.').collect();
                    let kept = parts[..parts.len().saturating_sub(up)].iter().copied().chain((!base.is_empty()).then_some(base.as_str()));
                    base = kept.collect::<Vec<_>>().join(".");
                }
                for a in &i.names {
                    if a.name.as_str() == "*" {
                        self.project.modules[self.module as usize].stars.push(base.clone());
                    } else {
                        let full = if base.is_empty() { a.name.to_string() } else { format!("{base}.{}", a.name) };
                        self.alias(a.asname.as_ref().unwrap_or(&a.name).as_str(), full);
                    }
                }
            }
            Stmt::Assign(_) | Stmt::AnnAssign(_) => {
                let (targets, annotation, value) = match stmt {
                    Stmt::Assign(a) => (a.targets.as_slice(), None, Some(&*a.value)),
                    Stmt::AnnAssign(a) => (std::slice::from_ref(&*a.target), Some(&*a.annotation), a.value.as_deref()),
                    _ => return,
                };
                for name in targets.iter().filter_map(Expr::as_name_expr) {
                    if let (Some(class), true) = (self.class, self.direct) {
                        self.project.classes[class as usize].fields.push((name.id.as_str(), annotation, value));
                    } else if self.func.is_none() {
                        self.project.symbols.entry(format!("{}:{}", self.module, name.id)).or_default();
                    }
                }
                walk_stmt(self, stmt);
            }
            _ => walk_stmt(self, stmt),
        }
    }

    fn visit_annotation(&mut self, _: &'a Expr) {}

    fn visit_expr(&mut self, expr: &'a Expr) {
        if let Expr::Lambda(l) = expr {
            let l: &'a ExprLambda = l;
            let params = l.parameters.as_deref().map(Self::params).unwrap_or_default();
            let direct = std::mem::replace(&mut self.direct, false);
            let index = self.function(address(l), "<lambda>", params, Body::Expr(&l.body), &[]);
            self.direct = direct;
            let (prefix, class) = (format!("{}<lambda>.", self.prefix), self.class);
            self.within(prefix, class, false, Some(index), |c| c.visit_expr(&l.body));
        } else {
            walk_expr(self, expr);
        }
    }
}
