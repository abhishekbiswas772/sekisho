//! A small tree that owns its data, made from the parser's tree. Names are resolved, types and other noise are gone.

use oxc_ast::ast::*;
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::{AssignmentOperator, BinaryOperator, LogicalOperator, UnaryOperator};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// Nesting that is still followed. Dropping and walking the tree recurse this deep.
const MAX_DEPTH: u32 = 1000;

pub type Name = Arc<str>;

pub struct Node {
    pub line: u32,
    pub kind: Expr,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Cmp {
    Equal,
    Unequal,
    AtLeast,
    Below,
    In,
    Other,
}

pub enum Key {
    Named(Name),
    Computed(Node),
    Spread,
}

pub enum Expr {
    Const,
    Bool(bool),
    Str(Name),
    /// Pattern and flags.
    Regex(Name, Name),
    /// Index into `Module::vars`.
    Var(u32),
    Global(Name),
    This,
    Member(Box<Node>, Name),
    Index(Box<Node>, Box<Node>),
    Call(Box<Node>, Vec<Arg>),
    New(Box<Node>, Vec<Arg>),
    /// A template or a chain of `+`, constant pieces included.
    Concat(Vec<Node>),
    Tagged(Box<Node>, Vec<Node>),
    Func(u32),
    Class(u32),
    Array(Vec<Arg>),
    Object(Vec<(Key, Node)>),
    And(Box<Node>, Box<Node>),
    /// `||` and `??`.
    Or(Box<Node>, Box<Node>),
    Cond(Box<(Node, Node, Node)>),
    Assign(Box<Pat>, Box<Node>),
    /// `x += y`, `x ||= y`.
    Update(Box<Pat>, Box<Node>),
    Compare(Cmp, Box<Node>, Box<Node>),
    Not(Box<Node>),
    /// The parts are evaluated and the result is harmless, as with `typeof` or arithmetic.
    Harmless(Vec<Node>),
    Seq(Vec<Node>),
    Import(Name),
    Yield(Box<Node>),
    /// Component to call, attributes, children.
    Jsx(Option<Box<Node>>, Vec<(Key, Node)>, Vec<Node>),
}

pub struct Arg {
    pub spread: bool,
    pub node: Node,
}

pub enum Pat {
    None,
    Var(u32),
    Object(Vec<(Option<Name>, Pat)>, Option<Box<Pat>>),
    Array(Vec<Pat>, Option<Box<Pat>>),
    Default(Box<Pat>, Box<Node>),
    Place(Box<Node>),
}

pub enum Stmt {
    Expr(Node),
    /// Target, value, and the expression that names its type.
    Let(Pat, Option<Node>, Option<Node>),
    If(Node, Vec<Stmt>, Vec<Stmt>),
    Loop {
        test: Option<Node>,
        update: Option<Node>,
        body: Vec<Stmt>,
        runs: bool,
    },
    Each {
        target: Pat,
        over: Node,
        keys: bool,
        body: Vec<Stmt>,
    },
    Return(Option<Node>),
    Throw(Node),
    /// Leaves or restarts a loop. True: an outer one.
    Jump(bool),
    Try(Vec<Stmt>, Option<(Pat, Vec<Stmt>)>, Vec<Stmt>),
    Switch(Node, Vec<(Option<Node>, Vec<Stmt>)>),
    Block(Vec<Stmt>),
}

pub struct Param {
    pub pat: Pat,
    pub typed: Option<Node>,
}

#[derive(Default)]
pub struct Func {
    pub name: String,
    pub params: Vec<Param>,
    /// The last parameter takes all that are left.
    pub rest: bool,
    pub body: Vec<Stmt>,
    pub parent: Option<u32>,
    pub class: Option<u32>,
    /// Variables of enclosing functions or the module that are used in here or further in.
    pub captures: BTreeSet<u32>,
    pub getter: bool,
}

#[derive(Default)]
pub struct Class {
    pub base: Option<Node>,
    pub methods: BTreeMap<Name, u32>,
}

pub struct Var {
    pub name: Name,
    /// Function that declares it; none for the module itself.
    pub owner: Option<u32>,
    /// Assigned after its declaration.
    pub changes: bool,
    /// Assigned by a function further in.
    pub shared: bool,
    pub captured: bool,
}

#[derive(Default)]
pub struct Module {
    pub vars: Vec<Var>,
    pub funcs: Vec<Func>,
    pub classes: Vec<Class>,
    pub body: Vec<Stmt>,
    /// Module names in imports, `require` and `export from`.
    pub imports: BTreeSet<Name>,
    /// Some code was nested too deeply and is missing.
    pub cut: bool,
}

/// Variable 0 of every module holds what it exports.
pub const EXPORTS: u32 = 0;

#[derive(Default)]
struct Scope {
    names: HashMap<Name, u32>,
}

pub struct Lower<'s> {
    lines: &'s [u32],
    out: Module,
    scopes: Vec<Scope>,
    func: Option<u32>,
    class: Option<u32>,
    tail: Vec<Stmt>,
    depth: u32,
}

pub fn lower(program: &Program, lines: &[u32]) -> Module {
    let mut l = Lower { lines, out: Module::default(), scopes: vec![Scope::default()], func: None, class: None, tail: Vec::new(), depth: 0 };
    l.declare("exports");
    l.hoist(&program.body, 0);
    // Imports take effect before anything else runs.
    let (first, rest): (Vec<_>, Vec<_>) = program.body.iter().partition(|s| matches!(s, Statement::ImportDeclaration(_)));
    let mut body = l.all(first.into_iter().chain(rest));
    body.append(&mut l.tail);
    l.out.body = body;
    l.out
}

fn at(line: u32, kind: Expr) -> Node {
    Node { line, kind }
}

fn export_name(name: &ModuleExportName) -> Name {
    name.name().as_str().into()
}

impl Lower<'_> {
    fn line(&self, span: Span) -> u32 {
        self.lines.partition_point(|&start| start <= span.start) as u32
    }

    /// Runs `go` one level further down, or gives up on what is below.
    fn deeper<T>(&mut self, none: T, go: impl FnOnce(&mut Self) -> T) -> T {
        if self.depth >= MAX_DEPTH {
            self.out.cut = true;
            return none;
        }
        self.depth += 1;
        let out = go(self);
        self.depth -= 1;
        out
    }

    // --- names ---

    fn declare(&mut self, name: &str) -> u32 {
        let name: Name = name.into();
        let owner = self.func;
        let next = self.out.vars.len() as u32;
        let Some(scope) = self.scopes.last_mut() else { return EXPORTS };
        let id = *scope.names.entry(name.clone()).or_insert(next);
        if id == next {
            self.out.vars.push(Var { name, owner, changes: false, shared: false, captured: owner.is_none() });
        } else {
            // Declared twice, as `var` may be.
            self.out.vars[id as usize].changes = true;
        }
        id
    }

    fn lookup(&mut self, name: &str, write: bool) -> Option<u32> {
        let id = self.scopes.iter().rev().find_map(|s| s.names.get(name)).copied()?;
        let var = &mut self.out.vars[id as usize];
        var.changes |= write;
        let (owner, mut at) = (var.owner, self.func);
        if owner != at {
            var.captured = true;
            var.shared |= write;
        }
        while at != owner
            && let Some(f) = at
        {
            self.out.funcs[f as usize].captures.insert(id);
            at = self.out.funcs[f as usize].parent;
        }
        Some(id)
    }

    fn name(&mut self, name: &str, line: u32) -> Node {
        let kind = match name {
            "undefined" | "NaN" | "Infinity" => Expr::Const,
            _ => self.lookup(name, false).map_or_else(|| Expr::Global(name.into()), Expr::Var),
        };
        at(line, kind)
    }

    fn declare_pattern(&mut self, pattern: &BindingPattern, depth: u32) {
        if depth > MAX_DEPTH {
            self.out.cut = true;
            return;
        }
        match pattern {
            BindingPattern::BindingIdentifier(i) => {
                self.declare(i.name.as_str());
            }
            BindingPattern::ObjectPattern(o) => {
                o.properties.iter().for_each(|p| self.declare_pattern(&p.value, depth + 1));
                o.rest.iter().for_each(|r| self.declare_pattern(&r.argument, depth + 1));
            }
            BindingPattern::ArrayPattern(a) => {
                a.elements.iter().filter_map(|e| e.as_binding_pattern()).for_each(|p| self.declare_pattern(p, depth + 1));
                a.rest.iter().for_each(|r| self.declare_pattern(&r.argument, depth + 1));
            }
            BindingPattern::AssignmentPattern(a) => self.declare_pattern(&a.left, depth + 1),
        }
    }

    /// Declares what these statements declare in the current scope, so that earlier functions can refer to it.
    fn hoist(&mut self, body: &[Statement], depth: u32) {
        for stmt in body {
            let exported = match stmt {
                Statement::ExportDeclaration(e) => Some(&e.declaration),
                _ => None,
            };
            match exported.or(stmt.as_declaration()) {
                Some(Declaration::VariableDeclaration(v)) if v.kind != VariableDeclarationKind::Var => {
                    v.declarations.iter().for_each(|d| self.declare_pattern(&d.id, depth));
                }
                Some(Declaration::FunctionDeclaration(f)) => f.id.iter().for_each(|i| {
                    self.declare(i.name.as_str());
                }),
                Some(Declaration::ClassDeclaration(c)) => c.id.iter().for_each(|i| {
                    self.declare(i.name.as_str());
                }),
                Some(Declaration::TSEnumDeclaration(e)) => {
                    self.declare(e.id.name.as_str());
                }
                Some(Declaration::TSImportEqualsDeclaration(i)) => {
                    self.declare(i.id.name.as_str());
                }
                _ => {}
            }
            match stmt {
                Statement::ImportDeclaration(i) => i.specifiers.iter().flatten().for_each(|s| {
                    self.declare(s.local().name.as_str());
                }),
                Statement::ExportDefaultDeclaration(e) => match &e.declaration {
                    ExportDefaultDeclarationKind::FunctionDeclaration(f) => f.id.iter().for_each(|i| {
                        self.declare(i.name.as_str());
                    }),
                    ExportDefaultDeclarationKind::ClassDeclaration(c) => c.id.iter().for_each(|i| {
                        self.declare(i.name.as_str());
                    }),
                    _ => {}
                },
                _ => {}
            }
        }
        if self.scopes.len() == 1 || depth == 0 {
            self.hoist_vars(body, depth);
        }
    }

    /// `var` belongs to the whole function, wherever it stands.
    fn hoist_vars<'a, 'b: 'a>(&mut self, body: impl IntoIterator<Item = &'a Statement<'b>>, depth: u32) {
        if depth > MAX_DEPTH {
            self.out.cut = true;
            return;
        }
        for stmt in body {
            let vars = |l: &mut Self, v: &VariableDeclaration| {
                if v.kind == VariableDeclarationKind::Var {
                    v.declarations.iter().for_each(|d| l.declare_pattern(&d.id, depth));
                }
            };
            match stmt {
                Statement::VariableDeclaration(v) => vars(self, v),
                Statement::ExportDeclaration(e) => {
                    if let Declaration::VariableDeclaration(v) = &e.declaration {
                        vars(self, v);
                    }
                }
                Statement::BlockStatement(b) => self.hoist_vars(&b.body, depth + 1),
                Statement::IfStatement(i) => {
                    self.hoist_vars(std::iter::once(&i.consequent).chain(&i.alternate), depth + 1);
                }
                Statement::ForStatement(f) => {
                    if let Some(ForStatementInit::VariableDeclaration(v)) = &f.init {
                        vars(self, v);
                    }
                    self.hoist_vars([&f.body], depth + 1);
                }
                Statement::ForInStatement(f) => {
                    if let ForStatementLeft::VariableDeclaration(v) = &f.left {
                        vars(self, v);
                    }
                    self.hoist_vars([&f.body], depth + 1);
                }
                Statement::ForOfStatement(f) => {
                    if let ForStatementLeft::VariableDeclaration(v) = &f.left {
                        vars(self, v);
                    }
                    self.hoist_vars([&f.body], depth + 1);
                }
                Statement::WhileStatement(w) => self.hoist_vars([&w.body], depth + 1),
                Statement::DoWhileStatement(w) => self.hoist_vars([&w.body], depth + 1),
                Statement::LabeledStatement(l) => self.hoist_vars([&l.body], depth + 1),
                Statement::WithStatement(w) => self.hoist_vars([&w.body], depth + 1),
                Statement::SwitchStatement(s) => s.cases.iter().for_each(|c| self.hoist_vars(&c.consequent, depth + 1)),
                Statement::TryStatement(t) => {
                    let handler = t.handler.iter().map(|h| &h.body);
                    std::iter::once(&t.block).chain(handler).chain(&t.finalizer).for_each(|b| self.hoist_vars(&b.body, depth + 1));
                }
                _ => {}
            }
        }
    }

    // --- statements ---

    fn all<'a, 'b: 'a>(&mut self, body: impl Iterator<Item = &'a Statement<'b>>) -> Vec<Stmt> {
        let mut out = Vec::new();
        for stmt in body {
            self.deeper((), |l| l.stmt(stmt, &mut out));
        }
        out
    }

    fn scoped<T>(&mut self, go: impl FnOnce(&mut Self) -> T) -> T {
        self.scopes.push(Scope::default());
        let out = go(self);
        self.scopes.pop();
        out
    }

    fn block(&mut self, body: &[Statement]) -> Vec<Stmt> {
        self.scoped(|l| {
            l.hoist(body, 1);
            l.all(body.iter())
        })
    }

    fn one(&mut self, stmt: &Statement) -> Vec<Stmt> {
        self.all(std::iter::once(stmt))
    }

    fn declaration(&mut self, d: &VariableDeclaration, out: &mut Vec<Stmt>) {
        for v in &d.declarations {
            let value = v.init.as_ref().map(|e| self.expr(e));
            let typed = self.typed(v.type_annotation.as_deref());
            if let (BindingPattern::BindingIdentifier(i), Some(Node { kind: Expr::Func(f), .. })) = (&v.id, &value) {
                self.out.funcs[*f as usize].name = i.name.to_string();
            }
            if value.is_some() || typed.is_some() {
                let pat = self.binding(&v.id);
                out.push(Stmt::Let(pat, value, typed));
            }
        }
    }

    /// Defines a declared name. Its declaration has been hoisted.
    fn define(&mut self, name: &str, value: Node) -> Stmt {
        let id = self.scopes.iter().rev().find_map(|s| s.names.get(name)).copied().unwrap_or(EXPORTS);
        Stmt::Let(Pat::Var(id), Some(value), None)
    }

    fn export(&mut self, name: Name, value: Node) -> Stmt {
        let line = value.line;
        let place = at(line, Expr::Member(Box::new(at(line, Expr::Var(EXPORTS))), name));
        Stmt::Let(Pat::Place(Box::new(place)), Some(value), None)
    }

    fn import(&mut self, from: &str, line: u32) -> Node {
        self.out.imports.insert(from.into());
        at(line, Expr::Import(from.into()))
    }

    fn declared(&mut self, d: &Declaration, out: &mut Vec<Stmt>) {
        let line = self.line(d.span());
        match d {
            Declaration::VariableDeclaration(v) => self.declaration(v, out),
            Declaration::FunctionDeclaration(f) => {
                if let (Some(id), Some(_)) = (&f.id, &f.body) {
                    let func = self.function(f, id.name.as_str());
                    // Functions are defined before the first statement of their block.
                    let stmt = self.define(id.name.as_str(), at(line, Expr::Func(func)));
                    out.insert(0, stmt);
                }
            }
            Declaration::ClassDeclaration(c) => {
                let name = c.id.as_ref().map_or("", |i| i.name.as_str());
                let class = self.class(c, name, line);
                let stmt = self.define(name, class);
                out.push(stmt);
            }
            Declaration::TSEnumDeclaration(e) => {
                let members = e.body.members.iter().map(|m| {
                    let value = m.initializer.as_ref().map_or_else(|| at(line, Expr::Const), |i| self.expr(i));
                    (Key::Named(m.id.static_name().display().to_string().into()), value)
                });
                let value = at(line, Expr::Object(members.collect()));
                let stmt = self.define(e.id.name.as_str(), value);
                out.push(stmt);
            }
            Declaration::TSImportEqualsDeclaration(i) => {
                if let TSModuleReference::ExternalModuleReference(m) = &i.module_reference {
                    let value = self.import(&m.expression.value.display().to_string(), line);
                    let stmt = self.define(i.id.name.as_str(), value);
                    out.push(stmt);
                }
            }
            Declaration::TSNamespaceDeclaration(n) => {
                if let TSNamespaceDeclarationBody::TSModuleBlock(b) = &n.body {
                    let body = self.block(&b.body);
                    out.push(Stmt::Block(body));
                }
            }
            _ => {}
        }
    }

    fn each(&mut self, left: &ForStatementLeft, right: &Expression, body: &Statement, keys: bool) -> Stmt {
        let over = self.expr(right);
        self.scoped(|l| {
            let target = match left {
                ForStatementLeft::VariableDeclaration(v) => {
                    if v.kind != VariableDeclarationKind::Var {
                        v.declarations.iter().for_each(|d| l.declare_pattern(&d.id, 0));
                    }
                    v.declarations.first().map_or(Pat::None, |d| l.binding(&d.id))
                }
                _ => left.as_assignment_target().map_or(Pat::None, |t| l.target(t)),
            };
            let body = l.one(body);
            Stmt::Each { target, over, keys, body }
        })
    }

    fn stmt(&mut self, stmt: &Statement, out: &mut Vec<Stmt>) {
        let line = self.line(stmt.span());
        if let Some(d) = stmt.as_declaration() {
            return self.declared(d, out);
        }
        let new = match stmt {
            Statement::BlockStatement(b) => Stmt::Block(self.block(&b.body)),
            Statement::BreakStatement(b) => Stmt::Jump(b.label.is_some()),
            Statement::ContinueStatement(c) => Stmt::Jump(c.label.is_some()),
            Statement::DoWhileStatement(w) => {
                let body = self.one(&w.body);
                Stmt::Loop { test: Some(self.expr(&w.test)), update: None, body, runs: true }
            }
            Statement::WhileStatement(w) => {
                let test = Some(self.expr(&w.test));
                Stmt::Loop { test, update: None, body: self.one(&w.body), runs: false }
            }
            Statement::ForStatement(f) => {
                let all = self.scoped(|l| {
                    let mut all = Vec::new();
                    match &f.init {
                        Some(ForStatementInit::VariableDeclaration(v)) => {
                            if v.kind != VariableDeclarationKind::Var {
                                v.declarations.iter().for_each(|d| l.declare_pattern(&d.id, 0));
                            }
                            l.declaration(v, &mut all);
                        }
                        Some(init) => all.extend(init.as_expression().map(|e| Stmt::Expr(l.expr(e)))),
                        None => {}
                    }
                    let test = f.test.as_ref().map(|e| l.expr(e));
                    let update = f.update.as_ref().map(|e| l.expr(e));
                    let body = l.one(&f.body);
                    all.push(Stmt::Loop { test, update, body, runs: false });
                    all
                });
                Stmt::Block(all)
            }
            Statement::ForInStatement(f) => self.each(&f.left, &f.right, &f.body, true),
            Statement::ForOfStatement(f) => self.each(&f.left, &f.right, &f.body, false),
            Statement::ExpressionStatement(e) => Stmt::Expr(self.expr(&e.expression)),
            Statement::IfStatement(i) => {
                let test = self.expr(&i.test);
                let then = self.one(&i.consequent);
                Stmt::If(test, then, i.alternate.as_ref().map(|s| self.one(s)).unwrap_or_default())
            }
            Statement::LabeledStatement(l) => {
                let body = self.one(&l.body);
                // `break label` leaves a labelled block the way it leaves a switch.
                Stmt::Switch(at(line, Expr::Const), vec![(None, body)])
            }
            Statement::ReturnStatement(r) => Stmt::Return(r.argument.as_ref().map(|e| self.expr(e))),
            Statement::SwitchStatement(s) => {
                let on = self.expr(&s.discriminant);
                let cases = self.scoped(|l| {
                    s.cases.iter().for_each(|c| l.hoist(&c.consequent, 1));
                    s.cases.iter().map(|c| (c.test.as_ref().map(|t| l.expr(t)), l.all(c.consequent.iter()))).collect()
                });
                Stmt::Switch(on, cases)
            }
            Statement::ThrowStatement(t) => Stmt::Throw(self.expr(&t.argument)),
            Statement::TryStatement(t) => {
                let body = self.block(&t.block.body);
                let handler = t.handler.as_ref().map(|h| {
                    self.scoped(|l| {
                        let pat = h.param.as_ref().map_or(Pat::None, |p| {
                            l.declare_pattern(&p.pattern, 0);
                            l.binding(&p.pattern)
                        });
                        (pat, l.block(&h.body.body))
                    })
                });
                let last = t.finalizer.as_ref().map(|f| self.block(&f.body)).unwrap_or_default();
                Stmt::Try(body, handler, last)
            }
            Statement::WithStatement(w) => {
                let mut all = vec![Stmt::Expr(self.expr(&w.object))];
                all.extend(self.one(&w.body));
                Stmt::Block(all)
            }
            Statement::ImportDeclaration(i) => {
                let from = i.source.value.display().to_string();
                self.out.imports.insert(from.as_str().into());
                for s in i.specifiers.iter().flatten() {
                    let whole = self.import(&from, line);
                    let (local, value) = match s {
                        ImportDeclarationSpecifier::ImportSpecifier(s) => (&s.local, at(line, Expr::Member(Box::new(whole), export_name(&s.imported)))),
                        ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => (&s.local, at(line, Expr::Member(Box::new(whole), "default".into()))),
                        ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => (&s.local, whole),
                    };
                    let stmt = self.define(local.name.as_str(), value);
                    out.push(stmt);
                }
                return;
            }
            Statement::ExportAllDeclaration(e) => {
                let from = self.import(&e.source.value.display().to_string(), line);
                match &e.exported {
                    Some(name) => self.export(export_name(name), from),
                    None => {
                        let all = vec![(Key::Spread, at(line, Expr::Var(EXPORTS))), (Key::Spread, from)];
                        Stmt::Let(Pat::Var(EXPORTS), Some(at(line, Expr::Object(all))), None)
                    }
                }
            }
            Statement::ExportFromDeclaration(e) => {
                for s in &e.specifiers {
                    let whole = self.import(&e.source.value.display().to_string(), line);
                    let value = at(line, Expr::Member(Box::new(whole), export_name(&s.local)));
                    let stmt = self.export(export_name(&s.exported), value);
                    out.push(stmt);
                }
                return;
            }
            Statement::ExportNamedDeclaration(e) => {
                for s in &e.specifiers {
                    let value = self.name(&export_name(&s.local), line);
                    let stmt = self.export(export_name(&s.exported), value);
                    self.tail.push(stmt);
                }
                return;
            }
            Statement::ExportDeclaration(e) => {
                self.declared(&e.declaration, out);
                let mut names = Vec::new();
                match &e.declaration {
                    Declaration::VariableDeclaration(v) => {
                        for d in &v.declarations {
                            let pat = self.binding(&d.id);
                            bound(&pat, &mut names);
                        }
                    }
                    Declaration::FunctionDeclaration(f) => names.extend(f.id.as_ref().and_then(|i| self.lookup(i.name.as_str(), false))),
                    Declaration::ClassDeclaration(c) => names.extend(c.id.as_ref().and_then(|i| self.lookup(i.name.as_str(), false))),
                    Declaration::TSEnumDeclaration(t) => names.extend(self.lookup(t.id.name.as_str(), false)),
                    _ => {}
                }
                for id in names {
                    let name = self.out.vars[id as usize].name.clone();
                    let stmt = self.export(name, at(line, Expr::Var(id)));
                    self.tail.push(stmt);
                }
                return;
            }
            Statement::ExportDefaultDeclaration(e) => {
                let value = match &e.declaration {
                    ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                        let name = f.id.as_ref().map(|i| i.name.as_str());
                        let func = at(line, Expr::Func(self.function(f, name.unwrap_or("default"))));
                        self.named_default(name, func, out)
                    }
                    ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                        let name = c.id.as_ref().map(|i| i.name.as_str());
                        let class = self.class(c, name.unwrap_or("default"), line);
                        self.named_default(name, class, out)
                    }
                    other => match other.as_expression() {
                        Some(e) => self.expr(e),
                        None => return,
                    },
                };
                self.export("default".into(), value)
            }
            Statement::TSExportAssignment(e) => Stmt::Let(Pat::Var(EXPORTS), Some(self.expr(&e.expression)), None),
            _ => return,
        };
        out.push(new);
    }

    fn named_default(&mut self, name: Option<&str>, value: Node, out: &mut Vec<Stmt>) -> Node {
        let Some(name) = name else { return value };
        let line = value.line;
        let stmt = self.define(name, value);
        out.push(stmt);
        self.name(name, line)
    }

    // --- functions and classes ---

    /// The expression behind a plain type name, such as `OpenAI`.
    fn typed(&mut self, annotation: Option<&TSTypeAnnotation>) -> Option<Node> {
        let annotation = annotation?;
        let TSType::TSTypeReference(r) = &annotation.type_annotation else { return None };
        let line = self.line(r.span());
        let mut parts = Vec::new();
        let mut name = &r.type_name;
        let root = loop {
            match name {
                TSTypeName::IdentifierReference(i) => break i.name.as_str(),
                TSTypeName::QualifiedName(q) if parts.len() < 8 => {
                    parts.push(q.right.name.as_str().into());
                    name = &q.left;
                }
                _ => return None,
            }
        };
        let root = at(line, Expr::Var(self.lookup(root, false)?));
        Some(parts.into_iter().rev().fold(root, |base, part| at(line, Expr::Member(Box::new(base), part))))
    }

    fn enter(&mut self, name: &str, params: &FormalParameters, go: impl FnOnce(&mut Self) -> Vec<Stmt>) -> u32 {
        let index = self.out.funcs.len() as u32;
        self.out.funcs.push(Func { name: name.into(), parent: self.func, class: self.class, ..Func::default() });
        let outer = self.func.replace(index);
        let (params, rest, body) = self.scoped(|l| {
            params.items.iter().for_each(|p| l.declare_pattern(&p.pattern, 0));
            params.rest.iter().for_each(|r| l.declare_pattern(&r.rest.argument, 0));
            let mut own = Vec::new();
            let mut lowered: Vec<_> = params
                .items
                .iter()
                .map(|p| {
                    let mut pat = l.binding(&p.pattern);
                    // `constructor(private db: Pool)` also declares a field.
                    if let (true, Pat::Var(id)) = (p.accessibility.is_some() || p.readonly, &pat) {
                        let (line, name) = (l.line(p.span()), l.out.vars[*id as usize].name.clone());
                        let place = at(line, Expr::Member(Box::new(at(line, Expr::This)), name));
                        own.push(Stmt::Let(Pat::Place(Box::new(place)), Some(at(line, Expr::Var(*id))), None));
                    }
                    if let Some(init) = &p.initializer {
                        pat = Pat::Default(Box::new(pat), Box::new(l.expr(init)));
                    }
                    Param { pat, typed: l.typed(p.type_annotation.as_deref()) }
                })
                .collect();
            if let Some(r) = &params.rest {
                lowered.push(Param { pat: l.binding(&r.rest.argument), typed: None });
            }
            own.extend(go(l));
            (lowered, params.rest.is_some(), own)
        });
        self.func = outer;
        let func = &mut self.out.funcs[index as usize];
        (func.params, func.rest, func.body) = (params, rest, body);
        index
    }

    fn function(&mut self, f: &Function, name: &str) -> u32 {
        let own = f.id.as_ref().map(|i| i.name.to_string()).filter(|_| f.is_expression());
        self.enter(name, &f.params, |l| {
            // A function expression can call itself by its own name.
            if let Some(own) = own {
                l.declare(&own);
            }
            l.body(f.body.as_deref())
        })
    }

    fn body(&mut self, body: Option<&FunctionBody>) -> Vec<Stmt> {
        let Some(body) = body else { return Vec::new() };
        self.hoist(&body.statements, 0);
        self.all(body.statements.iter())
    }

    fn arrow(&mut self, f: &ArrowFunctionExpression) -> u32 {
        self.enter("<arrow>", &f.params, |l| match &f.body {
            ArrowFunctionBody::FunctionBody(b) => l.body(Some(b)),
            other => other.as_expression().map(|e| Stmt::Return(Some(l.expr(e)))).into_iter().collect(),
        })
    }

    fn class(&mut self, c: &oxc_ast::ast::Class, name: &str, line: u32) -> Node {
        let base = c.heritage.as_ref().map(|h| self.expr(&h.expression));
        let index = self.out.classes.len() as u32;
        self.out.classes.push(Class { base, methods: BTreeMap::new() });
        let outer = self.class.replace(index);
        let none = self.out.funcs.len() as u32;
        self.out.funcs.push(Func { name: format!("{name}.<fields>"), parent: self.func, class: Some(index), ..Func::default() });
        let outside = self.func.replace(none);
        let mut fields = Vec::new();
        for element in &c.body.body {
            match element {
                ClassElement::MethodDefinition(m) => {
                    let Some(key) = m.key.name() else { continue };
                    let method = self.function(&m.value, &format!("{name}.{}", key.display()));
                    self.out.funcs[method as usize].getter = m.kind == MethodDefinitionKind::Get;
                    if m.kind != MethodDefinitionKind::Set && m.value.body.is_some() {
                        self.out.classes[index as usize].methods.insert(key.display().to_string().into(), method);
                    }
                }
                ClassElement::PropertyDefinition(p) => {
                    let Some(key) = p.key.name() else { continue };
                    let value = p.value.as_ref().map(|v| self.expr(v));
                    let typed = self.typed(p.type_annotation.as_deref());
                    if let Some(Node { kind: Expr::Func(f), .. }) = &value {
                        self.out.funcs[*f as usize].name = format!("{name}.{}", key.display());
                        self.out.classes[index as usize].methods.insert(key.display().to_string().into(), *f);
                    }
                    let line = self.line(p.span());
                    let place = at(line, Expr::Member(Box::new(at(line, Expr::This)), key.display().to_string().into()));
                    fields.push(Stmt::Let(Pat::Place(Box::new(place)), value, typed));
                }
                ClassElement::StaticBlock(b) => {
                    let body = self.block(&b.body);
                    fields.extend(body);
                }
                _ => {}
            }
        }
        self.out.funcs[none as usize].body = fields;
        self.func = outside;
        self.class = outer;
        at(line, Expr::Class(index))
    }

    // --- patterns ---

    fn binding(&mut self, pattern: &BindingPattern) -> Pat {
        self.deeper(Pat::None, |l| match pattern {
            BindingPattern::BindingIdentifier(i) => l.scopes.iter().rev().find_map(|s| s.names.get(i.name.as_str())).map_or(Pat::None, |id| Pat::Var(*id)),
            BindingPattern::ObjectPattern(o) => {
                let all = o.properties.iter().map(|p| (p.key.name().map(|n| n.display().to_string().into()), l.binding(&p.value))).collect();
                Pat::Object(all, o.rest.as_ref().map(|r| Box::new(l.binding(&r.argument))))
            }
            BindingPattern::ArrayPattern(a) => {
                let all = a.elements.iter().map(|e| e.as_binding_pattern().map_or(Pat::None, |p| l.binding(p))).collect();
                Pat::Array(all, a.rest.as_ref().map(|r| Box::new(l.binding(&r.argument))))
            }
            BindingPattern::AssignmentPattern(a) => Pat::Default(Box::new(l.binding(&a.left)), Box::new(l.expr(&a.right))),
        })
    }

    fn maybe_default(&mut self, target: &AssignmentTargetMaybeDefault) -> Pat {
        match target {
            AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(d) => Pat::Default(Box::new(self.target(&d.binding)), Box::new(self.expr(&d.init))),
            other => other.as_assignment_target().map_or(Pat::None, |t| self.target(t)),
        }
    }

    fn assigned(&mut self, name: &str) -> Pat {
        self.lookup(name, true).map_or_else(|| Pat::Place(Box::new(at(0, Expr::Global(name.into())))), Pat::Var)
    }

    fn target(&mut self, target: &AssignmentTarget) -> Pat {
        self.deeper(Pat::None, |l| match target {
            AssignmentTarget::AssignmentTargetIdentifier(i) => l.assigned(i.name.as_str()),
            AssignmentTarget::ArrayAssignmentTarget(a) => {
                let all = a.elements.iter().map(|e| e.as_assignment_target_maybe_default().map_or(Pat::None, |t| l.maybe_default(t))).collect();
                Pat::Array(all, a.rest.as_ref().map(|r| Box::new(l.target(&r.target))))
            }
            AssignmentTarget::ObjectAssignmentTarget(o) => {
                let all = o.properties.iter().map(|p| match p {
                    AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(p) => {
                        let name = p.binding.name.as_str();
                        let own = l.assigned(name);
                        let pat = match &p.init {
                            Some(e) => Pat::Default(Box::new(own), Box::new(l.expr(e))),
                            None => own,
                        };
                        (Some(name.into()), pat)
                    }
                    AssignmentTargetProperty::AssignmentTargetPropertyProperty(p) => {
                        (p.name.name().map(|n| n.display().to_string().into()), l.maybe_default(&p.binding))
                    }
                });
                let all = all.collect();
                Pat::Object(all, o.rest.as_ref().map(|r| Box::new(l.target(&r.target))))
            }
            AssignmentTarget::TSAsExpression(e) => l.place(&e.expression),
            AssignmentTarget::TSSatisfiesExpression(e) => l.place(&e.expression),
            AssignmentTarget::TSNonNullExpression(e) => l.place(&e.expression),
            AssignmentTarget::TSTypeAssertion(e) => l.place(&e.expression),
            other => other.as_member_expression().map_or(Pat::None, |m| Pat::Place(Box::new(l.member(m)))),
        })
    }

    fn place(&mut self, e: &Expression) -> Pat {
        let node = self.expr(e);
        if let Expr::Var(id) = node.kind {
            let name = self.out.vars[id as usize].name.clone();
            return self.assigned(&name);
        }
        Pat::Place(Box::new(node))
    }

    // --- expressions ---

    fn boxed(&mut self, e: &Expression) -> Box<Node> {
        Box::new(self.expr(e))
    }

    fn args(&mut self, args: &[Argument]) -> Vec<Arg> {
        args.iter()
            .map(|a| match a {
                Argument::SpreadElement(s) => Arg { spread: true, node: self.expr(&s.argument) },
                other => Arg { spread: false, node: self.expr(other.to_expression()) },
            })
            .collect()
    }

    fn member(&mut self, m: &MemberExpression) -> Node {
        let line = match m {
            MemberExpression::StaticMemberExpression(s) => self.line(s.property.span),
            other => self.line(other.span()),
        };
        let (object, key) = match m {
            MemberExpression::StaticMemberExpression(s) => (&s.object, Ok(s.property.name.as_str().to_string())),
            MemberExpression::PrivateFieldExpression(p) => (&p.object, Ok(p.field.name.to_string())),
            MemberExpression::ComputedMemberExpression(c) => match &c.expression {
                Expression::StringLiteral(s) => (&c.object, Ok(s.value.display().to_string())),
                Expression::NumericLiteral(n) => (&c.object, Ok(n.value.to_string())),
                other => (&c.object, Err(other)),
            },
        };
        let base = self.boxed(object);
        let kind = match (&base.kind, key) {
            (Expr::Global(g), Ok(key)) if &**g == "module" && key == "exports" => Expr::Var(EXPORTS),
            (Expr::Global(g), Ok(key)) if matches!(&**g, "window" | "globalThis" | "global" | "self") => return self.name(&key, line),
            (_, Ok(key)) => Expr::Member(base, key.into()),
            (_, Err(key)) => Expr::Index(base, self.boxed(key)),
        };
        at(line, kind)
    }

    fn call(&mut self, c: &CallExpression) -> Node {
        let callee = self.boxed(&c.callee);
        // The line of `.exec(` says more than the line on which its chain begins.
        let line = callee.line;
        if let (Expr::Global(name), Some(Argument::StringLiteral(s))) = (&callee.kind, c.arguments.first())
            && &**name == "require"
        {
            return self.import(&s.value.display().to_string(), line);
        }
        let args = self.args(&c.arguments);
        at(line, Expr::Call(callee, args))
    }

    fn template(&mut self, t: &TemplateLiteral, line: u32) -> Vec<Node> {
        let mut parts = Vec::new();
        for (i, q) in t.quasis.iter().enumerate() {
            let text = q.value.cooked.map_or_else(|| q.value.raw.to_string(), |c| c.display().to_string());
            parts.push(at(line, Expr::Str(text.into())));
            parts.extend(t.expressions.get(i).map(|e| self.expr(e)));
        }
        parts
    }

    fn jsx_children(&mut self, children: &[JSXChild]) -> Vec<Node> {
        let child = |c: &JSXChild| match c {
            JSXChild::Element(e) => Some(self.element(e)),
            JSXChild::Fragment(f) => {
                let all = self.deeper(Vec::new(), |l| l.jsx_children(&f.children));
                Some(at(0, Expr::Jsx(None, Vec::new(), all)))
            }
            JSXChild::ExpressionContainer(c) => c.expression.as_expression().map(|e| self.expr(e)),
            JSXChild::Spread(s) => Some(self.expr(&s.expression)),
            JSXChild::Text(_) => None,
        };
        children.iter().filter_map(child).collect()
    }

    fn element(&mut self, e: &JSXElement) -> Node {
        self.deeper(at(0, Expr::Const), |l| {
            let line = l.line(e.span());
            let mut props = Vec::new();
            for a in &e.opening_element.attributes {
                props.push(match a {
                    JSXAttributeItem::SpreadAttribute(s) => (Key::Spread, l.expr(&s.argument)),
                    JSXAttributeItem::Attribute(a) => {
                        let line = l.line(a.span());
                        let name = match &a.name {
                            JSXAttributeName::Identifier(i) => i.name.as_str(),
                            JSXAttributeName::NamespacedName(n) => n.name.name.as_str(),
                        };
                        let mut value = match &a.value {
                            Some(JSXAttributeValue::ExpressionContainer(c)) => c.expression.as_expression().map_or(at(line, Expr::Const), |e| l.expr(e)),
                            Some(JSXAttributeValue::Element(e)) => l.element(e),
                            Some(JSXAttributeValue::StringLiteral(s)) => at(line, Expr::Str(s.value.display().to_string().into())),
                            _ => at(line, Expr::Const),
                        };
                        value.line = line;
                        (Key::Named(name.into()), value)
                    }
                });
            }
            let children = l.jsx_children(&e.children);
            let component = match &e.opening_element.name {
                JSXElementName::IdentifierReference(i) => l.lookup(i.name.as_str(), false).map(|id| Box::new(at(line, Expr::Var(id)))),
                _ => None,
            };
            at(line, Expr::Jsx(component, props, children))
        })
    }

    fn expr(&mut self, e: &Expression) -> Node {
        let line = self.line(e.span());
        self.deeper(at(line, Expr::Const), |l| l.lowered(e, line))
    }

    fn lowered(&mut self, e: &Expression, line: u32) -> Node {
        let kind = match e {
            Expression::BooleanLiteral(b) => Expr::Bool(b.value),
            Expression::StringLiteral(s) => Expr::Str(s.value.display().to_string().into()),
            Expression::RegExpLiteral(r) => Expr::Regex(r.regex.pattern.text.as_str().into(), r.regex.flags.to_string().into()),
            Expression::TemplateLiteral(t) => Expr::Concat(self.template(t, line)),
            Expression::Identifier(i) => return self.name(i.name.as_str(), line),
            Expression::ThisExpression(_) | Expression::Super(_) => Expr::This,
            Expression::ArrayExpression(a) => {
                let items = a.elements.iter().map(|e| match e {
                    ArrayExpressionElement::SpreadElement(s) => Arg { spread: true, node: self.expr(&s.argument) },
                    other => Arg { spread: false, node: other.as_expression().map_or(at(line, Expr::Const), |e| self.expr(e)) },
                });
                Expr::Array(items.collect())
            }
            Expression::ArrowFunctionExpression(f) => Expr::Func(self.arrow(f)),
            Expression::FunctionExpression(f) => Expr::Func(self.function(f, f.id.as_ref().map_or("<function>", |i| i.name.as_str()))),
            Expression::ClassExpression(c) => return self.class(c, c.id.as_ref().map_or("<class>", |i| i.name.as_str()), line),
            Expression::AssignmentExpression(a) => {
                let value = self.boxed(&a.right);
                let pat = Box::new(self.target(&a.left));
                match a.operator {
                    AssignmentOperator::Assign => Expr::Assign(pat, value),
                    AssignmentOperator::Addition | AssignmentOperator::LogicalOr | AssignmentOperator::LogicalAnd | AssignmentOperator::LogicalNullish => {
                        Expr::Update(pat, value)
                    }
                    _ => Expr::Harmless(vec![*value]),
                }
            }
            Expression::AwaitExpression(a) => return self.expr(&a.argument),
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
                // A long chain leans left, so it is taken apart in a loop.
                let mut parts = vec![self.expr(&b.right)];
                let mut left = &b.left;
                while let Expression::BinaryExpression(b) = left
                    && b.operator == BinaryOperator::Addition
                {
                    parts.push(self.expr(&b.right));
                    left = &b.left;
                }
                parts.push(self.expr(left));
                parts.reverse();
                Expr::Concat(parts)
            }
            Expression::BinaryExpression(b) => {
                let (left, right) = (self.boxed(&b.left), self.boxed(&b.right));
                use BinaryOperator as B;
                let cmp = match b.operator {
                    B::Equality | B::StrictEquality => Cmp::Equal,
                    B::Inequality | B::StrictInequality => Cmp::Unequal,
                    B::GreaterThan | B::GreaterEqualThan => Cmp::AtLeast,
                    B::LessThan | B::LessEqualThan => Cmp::Below,
                    B::In => Cmp::In,
                    _ => Cmp::Other,
                };
                Expr::Compare(cmp, left, right)
            }
            Expression::LogicalExpression(b) => {
                let (left, right) = (self.boxed(&b.left), self.boxed(&b.right));
                if b.operator == LogicalOperator::And { Expr::And(left, right) } else { Expr::Or(left, right) }
            }
            Expression::ConditionalExpression(c) => Expr::Cond(Box::new((self.expr(&c.test), self.expr(&c.consequent), self.expr(&c.alternate)))),
            Expression::CallExpression(c) => return self.call(c),
            Expression::NewExpression(n) => {
                let callee = self.boxed(&n.callee);
                Expr::New(callee, self.args(&n.arguments))
            }
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::CallExpression(c) => return self.call(c),
                ChainElement::TSNonNullExpression(n) => return self.expr(&n.expression),
                other => return other.as_member_expression().map_or(at(line, Expr::Const), |m| self.member(m)),
            },
            Expression::ImportExpression(i) => match &i.source {
                Expression::StringLiteral(s) => return self.import(&s.value.display().to_string(), line),
                other => {
                    let node = self.expr(other);
                    Expr::Call(Box::new(at(line, Expr::Global("import".into()))), vec![Arg { spread: false, node }])
                }
            },
            Expression::ObjectExpression(o) => {
                let mut all = Vec::new();
                for p in &o.properties {
                    all.push(match p {
                        ObjectPropertyKind::SpreadProperty(s) => (Key::Spread, self.expr(&s.argument)),
                        ObjectPropertyKind::ObjectProperty(p) => {
                            let value = self.expr(&p.value);
                            let key = self.key(&p.key);
                            if let (Key::Named(name), Expr::Func(f)) = (&key, &value.kind) {
                                self.out.funcs[*f as usize].name = name.to_string();
                            }
                            (key, value)
                        }
                        ObjectPropertyKind::MethodProperty(m) => {
                            let key = self.key(&m.key);
                            let name = if let Key::Named(n) = &key { n.to_string() } else { "<method>".into() };
                            (key, at(line, Expr::Func(self.function(&m.value, &name))))
                        }
                    });
                }
                Expr::Object(all)
            }
            Expression::ParenthesizedExpression(p) => return self.expr(&p.expression),
            Expression::SequenceExpression(s) => Expr::Seq(s.expressions.iter().map(|e| self.expr(e)).collect()),
            Expression::TaggedTemplateExpression(t) => {
                let tag = self.boxed(&t.tag);
                Expr::Tagged(tag, self.template(&t.quasi, line))
            }
            Expression::UnaryExpression(u) => {
                let inner = self.expr(&u.argument);
                if u.operator == UnaryOperator::LogicalNot { Expr::Not(Box::new(inner)) } else { Expr::Harmless(vec![inner]) }
            }
            Expression::YieldExpression(y) => Expr::Yield(Box::new(y.argument.as_ref().map_or(at(line, Expr::Const), |a| self.expr(a)))),
            Expression::JSXElement(e) => return self.element(e),
            Expression::JSXFragment(f) => Expr::Jsx(None, Vec::new(), self.jsx_children(&f.children)),
            Expression::TSAsExpression(t) => return self.expr(&t.expression),
            Expression::TSSatisfiesExpression(t) => return self.expr(&t.expression),
            Expression::TSTypeAssertion(t) => return self.expr(&t.expression),
            Expression::TSNonNullExpression(t) => return self.expr(&t.expression),
            Expression::TSInstantiationExpression(t) => return self.expr(&t.expression),
            Expression::PrivateInExpression(p) => Expr::Harmless(vec![self.expr(&p.right)]),
            other => return other.as_member_expression().map_or(at(line, Expr::Const), |m| self.member(m)),
        };
        at(line, kind)
    }

    fn key(&mut self, key: &PropertyKey) -> Key {
        match key.name() {
            Some(name) => Key::Named(name.display().to_string().into()),
            None => key.as_expression().map_or(Key::Spread, |e| Key::Computed(self.expr(e))),
        }
    }
}

/// Variables that a pattern binds.
fn bound(pat: &Pat, out: &mut Vec<u32>) {
    match pat {
        Pat::Var(id) => out.push(*id),
        Pat::Object(all, rest) => {
            all.iter().for_each(|(_, p)| bound(p, out));
            rest.iter().for_each(|p| bound(p, out));
        }
        Pat::Array(all, rest) => {
            all.iter().for_each(|p| bound(p, out));
            rest.iter().for_each(|p| bound(p, out));
        }
        Pat::Default(p, _) => bound(p, out),
        Pat::None | Pat::Place(_) => {}
    }
}
