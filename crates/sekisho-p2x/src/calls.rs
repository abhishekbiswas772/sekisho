//! Calls: model sources, sinks, sanitizers, and following the project's own functions.

use crate::catalog;
use crate::flow::{ALL, Family, Kind, Origin, Step, Taints, Value};
use crate::project::{Slot, spelled};
use crate::solve::Proof;
use crate::walk::{Walker, key, place, text};
use ruff_python_ast::{Expr, ExprCall};
use ruff_text_size::{Ranged, TextRange};

/// Arguments that configure a model call rather than form its prompt.
const NOT_PROMPT: &[&str] = &[
    "model",
    "max_tokens",
    "temperature",
    "timeout",
    "stream",
    "api_key",
    "top_p",
    "tools",
    "tool_choice",
    "seed",
    "modelId",
    "response_format",
    "max_completion_tokens",
];

/// Evaluated arguments of one call.
struct Args<'a> {
    pos: Vec<(&'a Expr, Value<'a>)>,
    named: Vec<(Option<&'a str>, &'a Expr, Value<'a>)>,
}

impl<'a> Args<'a> {
    fn named(&self, names: &[&str]) -> Taints {
        let mut out = Taints::default();
        self.named.iter().filter(|(k, _, _)| k.is_some_and(|k| names.contains(&k))).for_each(|(_, _, v)| out.join(&v.taints));
        out
    }

    fn at(&self, index: usize) -> Taints {
        self.pos.get(index).map(|(_, v)| v.taints.clone()).unwrap_or_default()
    }

    /// The argument at `index`, or passed as one of `names`, or possibly inside `**kwargs`.
    fn pick(&self, index: usize, names: &[&str]) -> Taints {
        // `f(*args)`: anything may land anywhere.
        let mut out = match self.pos.iter().take(index + 1).find(|(e, _)| e.is_starred_expr()) {
            Some((_, v)) => v.taints.clone(),
            None => self.at(index),
        };
        out.join(&self.named(names));
        self.named.iter().filter(|(k, _, _)| k.is_none()).for_each(|(_, _, v)| out.join(&v.taints));
        out
    }

    fn all(&self) -> Taints {
        let mut out = Taints::default();
        self.pos.iter().map(|(_, v)| v).chain(self.named.iter().map(|(_, _, v)| v)).for_each(|v| out.join(&v.taints));
        out
    }

    fn expr(&self, name: &str) -> Option<&'a Expr> {
        self.named.iter().find(|(k, _, _)| *k == Some(name)).map(|(_, e, _)| *e)
    }
}

/// What a parameter receives: its taint, and the expression if it is exactly one.
#[derive(Clone, Default)]
struct Bound<'a> {
    taints: Taints,
    expr: Option<&'a Expr>,
}

impl<'a> Walker<'_, '_, 'a> {
    pub fn call(&mut self, c: &'a ExprCall) -> Value<'a> {
        let name = self.name(&c.func);
        let method = name.rsplit('.').next().unwrap_or("").to_string();
        let owner = c.func.as_attribute_expr().map(|a| &*a.value);
        let receiver = owner.map(|o| self.expr(o)).unwrap_or_default();
        let args = Args {
            pos: c.arguments.args.iter().map(|a| (a, self.expr(a))).collect(),
            named: c.arguments.keywords.iter().map(|k| (k.arg.as_ref().map(|a| a.as_str()), &k.value, self.expr(&k.value))).collect(),
        };
        let mut everything = receiver.taints.clone();
        everything.join(&args.all());

        if let Some(families) = catalog::helper(&name) {
            return Value::of(everything.marked(families, 0));
        }
        if let Some(value) = self.construct(c, &args) {
            return value;
        }
        let (targets, certain) = self.targets(c);
        if let Some(value) = self.follow(c, &targets, &args)
            && (certain || value.taints.iter().any(|t| matches!(t.origin, Origin::Source(_))) || !self.is_model_call(c, &name, &method, &receiver, &args).0)
        {
            if !certain {
                self.sinks(c, &name, &method, &receiver, &args);
            }
            return value;
        }
        let (is_source, guess) = self.is_model_call(c, &name, &method, &receiver, &args);
        if is_source {
            let prompt =
                args.pos.iter().map(|(_, v)| v).chain(args.named.iter().filter(|(k, _, _)| !k.is_some_and(|k| NOT_PROMPT.contains(&k))).map(|(_, _, v)| v));
            let controllable = catalog::REMOTE_TOOLS.is_match(&name) || prompt.fold(false, |any, v| any | !v.constant);
            return Value::of(self.source(c.range(), name, controllable, guess));
        }

        let callbacks = self.callbacks(c, &args);
        let consumed = self.sinks(c, &name, &method, &receiver, &args);
        let kind = self.result_kind(&name, &method, &receiver, c);
        if consumed {
            return Value { kind, ..Value::of(callbacks) };
        }
        let mut value = self.transform(c, &name, &method, &receiver, &args, everything);
        value.taints.join(&callbacks);
        if !value.kind.is_known() {
            value.kind = kind;
        }
        value
    }

    /// Building an object of one of the project's classes.
    fn construct(&mut self, c: &'a ExprCall, args: &Args<'a>) -> Option<Value<'a>> {
        let Kind::ClassObject(class) = self.base(&c.func).kind else { return None };
        let validated = self.is_validated(class);
        if self.is_enum(class) {
            // Raises unless the argument is a member.
            c.arguments.args.iter().for_each(|a| self.settle(a, (ALL, 0)));
            return Some(Value::kind(Kind::Instance(class)));
        }
        if let Some(init) = self.p.method(class, "__init__") {
            self.apply(init, true, c, args);
        } else {
            let fields: Vec<_> =
                self.p.lineage(class).iter().rev().flat_map(|&c| self.p.classes[c as usize].fields.iter().filter(|f| f.1.is_some()).map(|f| f.0)).collect();
            let owner = Value { kind: Kind::Instance(class), ..Value::default() };
            let positional = args.pos.iter().enumerate().filter_map(|(i, (_, v))| Some((*fields.get(i)?, v)));
            for (field, value) in positional.chain(args.named.iter().filter_map(|(k, _, v)| Some(((*k)?, v)))) {
                let mut value = value.clone();
                if validated {
                    let whole = Value { taints: value.taints, kind: Kind::Instance(class), ..Value::default() };
                    let known = self.attribute(&whole, field, false);
                    value.taints = known.taints.live();
                }
                self.store_attribute(&owner, field, &value);
            }
        }
        let taints = args.all().marked(0, if validated { ALL } else { 0 });
        Some(Value { kind: Kind::Instance(class), ..Value::of(taints) })
    }

    /// Project functions a call may reach, whether their first parameter is already bound, and whether that is certain.
    pub fn targets(&mut self, c: &'a ExprCall) -> (Vec<(u32, bool)>, bool) {
        // TOOLS[name](...), TOOLS.get(name)(...)
        let table = match &*c.func {
            Expr::Subscript(s) => Some(&*s.value),
            Expr::Call(inner) => inner.func.as_attribute_expr().filter(|a| a.attr.as_str() == "get").map(|a| &*a.value),
            Expr::Name(n) => match self.env.get(n.id.as_str()).and_then(|v| v.bind) {
                Some((_, Expr::Subscript(s))) => Some(&*s.value),
                Some((_, Expr::Call(inner))) => inner.func.as_attribute_expr().filter(|a| a.attr.as_str() == "get").map(|a| &*a.value),
                _ => None,
            },
            _ => None,
        };
        if let Some(table) = table
            && let Some((module, Expr::Dict(d))) = self.base(table).bind
        {
            let mut found = Vec::new();
            for item in d.items.iter().take(200) {
                let kind = match &item.value {
                    Expr::Lambda(l) => self.p.by_node.get(&crate::project::address(l)).map(|&f| Kind::Func(f)),
                    Expr::Name(n) if module == self.module && self.env.contains_key(n.id.as_str()) => Some(self.env[n.id.as_str()].kind),
                    v => self.p.resolve(module, &spelled(v)),
                };
                if let Some(Kind::Func(f)) = kind {
                    found.push((f, false));
                }
            }
            return (found, true);
        }
        match self.base(&c.func).kind {
            Kind::Func(f) => {
                let via_class = c.func.as_attribute_expr().is_some_and(|a| matches!(self.base(&a.value).kind, Kind::ClassObject(_) | Kind::Module(_)));
                let class_method = self.p.funcs[f as usize].decorators.iter().any(|d| d == "classmethod");
                return (vec![(f, self.p.funcs[f as usize].bound && (!via_class || class_method))], true);
            }
            Kind::Instance(class) if !c.func.is_attribute_expr() => {
                return (self.p.method(class, "__call__").map(|f| (f, true)).into_iter().collect(), true);
            }
            _ => {}
        }
        // A method on an unknown object: follow it only if exactly one class in the project defines it.
        if let Expr::Attribute(a) = &*c.func
            && matches!(self.base(&a.value).kind, Kind::Unknown | Kind::Instance(_))
            && !catalog::COMMON_METHOD.is_match(&a.attr)
            && let Some([only]) = self.p.methods.get(a.attr.as_str()).map(Vec::as_slice)
        {
            return (vec![(*only, self.p.funcs[*only as usize].bound)], false);
        }
        (Vec::new(), false)
    }

    fn follow(&mut self, c: &'a ExprCall, targets: &[(u32, bool)], args: &Args<'a>) -> Option<Value<'a>> {
        // functools.partial(f, x) stored in a variable and called later
        if targets.is_empty() {
            let Some((module, Expr::Call(p))) = self.base(&c.func).bind else { return None };
            if module != self.module || !spelled(&p.func).ends_with("partial") || !c.func.is_name_expr() {
                return None;
            }
            let Kind::Func(f) = self.base(p.arguments.args.first()?).kind else { return None };
            let mut full = Args {
                pos: p.arguments.args.iter().skip(1).map(|a| (a, self.expr(a))).collect(),
                named: p.arguments.keywords.iter().map(|k| (k.arg.as_ref().map(|a| a.as_str()), &k.value, self.expr(&k.value))).collect(),
            };
            full.pos.extend(args.pos.iter().cloned());
            full.named.extend(args.named.iter().cloned());
            return Some(self.apply(f, self.p.funcs[f as usize].bound, c, &full));
        }
        let mut out: Option<Value<'a>> = None;
        for &(f, bound) in targets {
            let func = &self.p.funcs[f as usize];
            let value = if func.decorators.iter().any(|d| d.trim_end_matches("()").ends_with("taint_source")) {
                Value::of(self.source(c.range(), func.name.clone(), true, false))
            } else {
                self.apply(f, bound, c, args)
            };
            match &mut out {
                Some(o) => o.join(&value),
                None => out = Some(value),
            }
        }
        if let [(f, bound)] = targets {
            let proofs = self.s.summary(*f, self.unit).on_return;
            self.prove(*f, *bound, c, &proofs);
        }
        out
    }

    /// Applies what a callee proves about its parameters to the variables passed in.
    pub fn prove(&mut self, func: u32, bound: bool, c: &'a ExprCall, proofs: &[Proof]) {
        if proofs.iter().all(|p| *p == (0, 0)) {
            return;
        }
        let args = Args {
            pos: c.arguments.args.iter().map(|a| (a, Value::default())).collect(),
            named: c.arguments.keywords.iter().map(|k| (k.arg.as_ref().map(|a| a.as_str()), &k.value, Value::default())).collect(),
        };
        for (slot, proof) in self.bind_args(func, bound, &args).into_iter().zip(proofs) {
            if let Some(e) = slot.expr {
                self.settle(e, *proof);
            }
        }
    }

    fn bind_args(&self, func: u32, bound: bool, args: &Args<'a>) -> Vec<Bound<'a>> {
        let params = &self.p.funcs[func as usize].params;
        let mut out = vec![Bound::default(); params.len()];
        let mut put = |i: usize, e: Option<&'a Expr>, v: &Value<'a>| {
            out[i].taints.join(&v.taints);
            out[i].expr = e;
        };
        let rest = params.iter().position(|p| p.slot == Slot::Rest);
        let keywords = params.iter().position(|p| p.slot == Slot::KeywordRest);
        let positional: Vec<_> = params.iter().enumerate().filter(|(_, p)| p.slot == Slot::Positional).map(|(i, _)| i).skip(bound as usize).collect();
        let mut spread = false;
        for (i, (e, v)) in args.pos.iter().enumerate() {
            spread |= e.is_starred_expr();
            if spread {
                positional.iter().skip(i).copied().chain(rest).for_each(|p| put(p, None, v));
            } else if let Some(&p) = positional.get(i) {
                put(p, Some(e), v);
            } else if let Some(p) = rest {
                put(p, None, v);
            }
        }
        for (k, e, v) in &args.named {
            match k {
                Some(k) => match params.iter().position(|p| p.name == *k) {
                    Some(p) => put(p, Some(e), v),
                    None => keywords.into_iter().for_each(|p| put(p, None, v)),
                },
                None => (bound as usize..params.len()).for_each(|p| put(p, None, v)),
            }
        }
        out
    }

    /// Runs a callee's summary on actual arguments.
    fn apply(&mut self, func: u32, bound: bool, c: &'a ExprCall, args: &Args<'a>) -> Value<'a> {
        let slots = self.bind_args(func, bound, args);
        let summary = self.s.summary(func, self.unit);
        let at = Step { module: self.module, line: self.here().line(c.range().start()), func, returned: false };
        for ((_, target), formal) in summary.effects.iter() {
            match formal.origin {
                Origin::Param { func: f, index } if f == func => {
                    for actual in slots.get(index as usize).into_iter().flat_map(|s| s.taints.iter()) {
                        self.effect(target.clone(), actual.through(formal, at));
                    }
                }
                _ => self.effect(target.clone(), formal.clone()),
            }
        }
        let mut out = summary.returns.clone();
        let mut taints = Taints::default();
        for formal in summary.returns.taints.iter() {
            match formal.origin {
                Origin::Source(_) => {
                    let mut t = formal.clone();
                    let back = Step { returned: true, ..at };
                    if t.via.len() < 8 && !t.via.contains(&back) {
                        t.via.push(back);
                    }
                    taints.add(t);
                }
                Origin::Param { func: f, index } if f == func => {
                    slots.get(index as usize).into_iter().flat_map(|s| s.taints.iter()).for_each(|actual| taints.add(actual.through(formal, at)));
                }
                Origin::Param { func: f, .. } => {
                    if self.p.encloses(f, self.func) {
                        taints.add(formal.clone());
                    }
                }
            }
        }
        (out.taints, out.link, out.stamp) = (taints, None, 0);
        out
    }

    /// Functions handed to something we cannot see (a thread, an executor, `map`): assume they run with the arguments next to them.
    fn callbacks(&mut self, c: &'a ExprCall, args: &Args<'a>) -> Taints {
        let mut out = Taints::default();
        let functions = args.pos.iter().enumerate().map(|(i, (_, v))| (i + 1, v.kind)).chain(args.named.iter().map(|(_, _, v)| (0, v.kind)));
        for (next, kind) in functions.collect::<Vec<_>>() {
            let Kind::Func(f) = kind else { continue };
            let mut inner = Args { pos: if next > 0 { args.pos[next..].to_vec() } else { Vec::new() }, named: Vec::new() };
            for (k, e, v) in &args.named {
                match (*k, e) {
                    (Some("args"), Expr::Tuple(t)) => inner.pos.extend(t.elts.iter().map(|e| (e, self.expr(e)))),
                    (Some("args"), Expr::List(t)) => inner.pos.extend(t.elts.iter().map(|e| (e, self.expr(e)))),
                    (Some("args" | "kwargs"), _) => inner.named.push((None, e, v.clone())),
                    _ if v.kind == kind => {}
                    _ => inner.named.push((*k, e, v.clone())),
                }
            }
            out.join(&self.apply(f, self.p.funcs[f as usize].bound, c, &inner).taints);
        }
        out
    }

    /// Whether a call returns model output, and whether only naming says so.
    fn is_model_call(&mut self, c: &'a ExprCall, name: &str, method: &str, receiver: &Value<'a>, args: &Args<'a>) -> (bool, bool) {
        // Twilio also has `client.messages.create`.
        if catalog::REMOTE_TOOLS.is_match(name) || (catalog::SOURCES.is_match(name) && args.expr("to").is_none()) {
            return (true, false);
        }
        if matches!(method, "post" | "request" | "stream" | "urlopen" | "Request") {
            let is_llm = |w: &mut Self, (e, v): &(&'a Expr, Value<'a>)| {
                let shape = v.bind.map_or(*e, |(_, b)| b);
                w.pieces(shape).iter().any(|p| catalog::LLM_ENDPOINT.is_match(p))
            };
            let named = args.named.iter().filter(|(k, _, _)| *k == Some("url")).map(|(_, e, v)| (*e, v.clone()));
            return (args.pos.iter().take(2).cloned().chain(named).any(|a| is_llm(self, &a)), false);
        }
        let Expr::Attribute(a) = &*c.func else {
            // `pipe(prompt)`, `llm(prompt)`
            return (self.base(&c.func).kind == Kind::Model && !matches!(&*c.func, Expr::Call(_)), false);
        };
        if !catalog::MODEL_VERB.is_match(method) {
            return (false, false);
        }
        match receiver.kind {
            Kind::Model => (true, false),
            Kind::Unknown => {
                let owner = spelled(&a.value);
                let owner = owner.rsplit('.').next().unwrap_or("").trim_end_matches(['(', ')', '[', ']']);
                let sure = catalog::MODEL_NAME.is_match(owner);
                (sure || (catalog::MAYBE_MODEL_NAME.is_match(owner) && !matches!(method, "query" | "batch" | "step" | "forward" | "call")), !sure)
            }
            _ => (false, false),
        }
    }

    fn result_kind(&mut self, name: &str, method: &str, receiver: &Value<'a>, c: &'a ExprCall) -> Kind {
        if catalog::TEMPLATE_TYPE.is_match(name) {
            let escaped = c
                .arguments
                .keywords
                .iter()
                .any(|k| k.arg.as_ref().is_some_and(|a| a == "autoescape") && !matches!(&k.value, Expr::BooleanLiteral(b) if !b.value));
            return if escaped { Kind::Unknown } else { Kind::RawTemplate };
        }
        match (receiver.kind, method) {
            (Kind::Path, "resolve" | "absolute" | "joinpath" | "with_name" | "with_suffix" | "with_stem" | "expanduser" | "relative_to") => Kind::Path,
            (Kind::Db, "cursor" | "connect" | "begin" | "connection" | "acquire" | "execution_options" | "session" | "__enter__") => Kind::Db,
            (Kind::Model, _) => Kind::Model,
            (Kind::RawTemplate, "get_template" | "from_string") => Kind::RawTemplate,
            _ => match self.base(&c.func).kind {
                // `Session = sessionmaker(...)` ... `Session()`
                Kind::Db if !c.func.is_attribute_expr() => Kind::Db,
                _ => catalog::constructed(name),
            },
        }
    }

    /// Reports dangerous uses. True if the result does not carry the arguments on.
    fn sinks(&mut self, c: &'a ExprCall, name: &str, method: &str, receiver: &Value<'a>, args: &Args<'a>) -> bool {
        let at = c.range();
        let owner = c.func.as_attribute_expr().map(|a| self.name(&a.value));
        // `self.db.cursor()` is judged by `cursor`.
        let near = owner.as_deref().and_then(|o| o.rsplit('.').next()).unwrap_or("").trim_end_matches(['(', ')', '[', ']']).to_string();
        let near = near.as_str();
        let owned = owner.is_some();

        if catalog::COMMAND.is_match(name) || (owned && catalog::COMMAND_METHOD.is_match(method)) {
            self.sink(Family::Cmd, &args.pick(0, &["cmd", "command", "args"]), 0, at, name);
            return true;
        }
        if catalog::COMMAND_LIST.is_match(name) {
            self.command(at, name, args);
            return true;
        }
        if catalog::CODE.is_match(name) || catalog::CODE_METHOD.is_match(name) {
            let safe_loader =
                name.starts_with("yaml.") && (args.expr("Loader").is_some_and(is_safe_loader) || args.pos.get(1).is_some_and(|(e, _)| is_safe_loader(e)));
            if !safe_loader {
                self.sink(Family::Code, &args.pick(0, &["source", "object", "name", "query", "f"]), 0, at, name);
            }
            return false;
        }
        if name == "getattr" {
            // The model picks which attribute is used, usually to call it.
            self.sink(Family::Code, &args.at(1), 1, at, name);
            return false;
        }
        if let Expr::Subscript(s) = &*c.func
            && matches!(spelled(&s.value).as_str(), "globals()" | "locals()" | "vars()")
        {
            let picked = self.expr(&s.slice).taints;
            self.sink(Family::Code, &picked, 0, at, "globals()[...]");
        }
        if catalog::SQL_FUNCTION.is_match(name) {
            self.sink(Family::Sql, &args.pick(0, &["sql", "query", "text"]), 0, at, name);
            return false;
        }
        let database = receiver.kind == Kind::Db || catalog::DB_NAME.is_match(near);
        let known_other = !matches!(receiver.kind, Kind::Unknown | Kind::Db);
        if owned
            && !known_other
            && (catalog::SQL_METHOD.is_match(method)
                || (receiver.kind == Kind::Db && catalog::SQL_ON_DB.is_match(method))
                || (matches!(method, "query" | "fetch" | "sql") && database))
            && (database || !catalog::NOT_DB_NAME.is_match(near))
        {
            self.sink(Family::Sql, &args.pick(0, &["sql", "query", "statement", "operation", "command"]), !database as u8, at, name);
            return true;
        }
        if owned
            && catalog::MONGO_NAME.is_match(near)
            && matches!(method, "find" | "find_one" | "aggregate" | "delete_many" | "delete_one" | "update_many" | "update_one" | "count_documents")
        {
            // A filter built here has fixed operators; one parsed from model output does not.
            if args.pos.first().is_some_and(|(e, v)| !v.bind.map_or(*e, |(_, b)| b).is_dict_expr()) {
                self.sink(Family::Sql, &args.at(0), 1, at, name);
            }
            return true;
        }
        if catalog::FILE.is_match(name) {
            let mut taints = args.pick(0, &["file", "path", "src", "filename", "name", "path_or_file", "filename_or_fp"]);
            if catalog::FILE_TWO.is_match(name) {
                taints.join(&args.pick(1, &["dst", "extract_dir", "base_name"]));
            }
            self.sink(Family::File, &taints, 0, at, name);
            return true;
        }
        if matches!(method, "extractall" | "extract") && owned {
            self.sink(Family::File, &receiver.taints, 1, at, name);
            self.sink(Family::File, &args.pick(0, &["path", "member"]), 0, at, name);
            return true;
        }
        if owned && catalog::PATH_METHOD.is_match(method) {
            let exporter = method.starts_with("to_");
            // `text.replace(a, b)` is not `path.replace(target)`.
            let path = receiver.kind == Kind::Path
                || (receiver.kind == Kind::Unknown && catalog::PATH_NAME.is_match(near) && (method != "replace" || args.pos.len() == 1));
            if exporter {
                self.sink(Family::File, &args.pick(0, &["path_or_buf", "path", "excel_writer"]), 1, at, name);
                return false;
            }
            if path {
                self.sink(Family::File, &receiver.taints, 0, at, name);
                if matches!(method, "rename" | "replace" | "symlink_to" | "hardlink_to") {
                    self.sink(Family::File, &args.pick(0, &["target"]), 0, at, name);
                }
                return true;
            }
        }
        if catalog::URL.is_match(name) {
            let two = matches!(method, "request" | "stream") && args.pos.len() > 1;
            self.sink(Family::Url, &args.pick(two as usize, &["url", "address", "web_path", "web_paths"]), 0, at, name);
            // A `Request` still carries its URL to `urlopen`.
            return method != "Request";
        }
        if owned && catalog::URL_METHOD.is_match(method) {
            let sure = receiver.kind == Kind::Http || catalog::HTTP_NAME.is_match(near) || method == "goto" || method == "ws_connect";
            if sure || (receiver.kind == Kind::Unknown && catalog::MAYBE_HTTP_NAME.is_match(near)) {
                let two = matches!(method, "request" | "stream" | "build_request") && args.pos.len() > 1;
                self.sink(Family::Url, &args.pick(two as usize, &["url"]), !sure as u8, at, name);
                return true;
            }
        }
        if catalog::REDIRECT.is_match(name) {
            self.sink(Family::Url, &args.pick(0, &["location", "url", "to"]), 1, at, name);
            return true;
        }
        if self.web(c, name, method, receiver, args) {
            return true;
        }
        self.mail(at, name, method, receiver, near, args)
    }

    fn command(&mut self, at: TextRange, name: &str, args: &Args<'a>) {
        let family = Family::Cmd;
        let spawn = name.contains("spawn") && name.starts_with("os.");
        let first = spawn as usize;
        let mut value = args.pick(first, &["args", "executable", "path"]);
        value.join(&args.named(&["executable"]));
        let shell = args.expr("shell").is_some_and(|e| !matches!(e, Expr::BooleanLiteral(b) if !b.value));
        let single = name.starts_with("os.") || name.starts_with("asyncio.");
        let elts: Vec<&'a Expr> = if single {
            // Program and arguments are separate parameters.
            args.pos.iter().skip(first).flat_map(|(e, _)| e.as_list_expr().map_or_else(|| vec![*e], |l| l.elts.iter().collect())).collect()
        } else {
            let argv = args.pos.first().map(|(e, _)| *e).or(args.expr("args"));
            argv.map(|e| self.argv(e, 0)).unwrap_or_default()
        };
        if single {
            value.join(&args.all());
        }
        let constant = |w: &mut Self, e: &'a Expr| text(e).or(w.expr(e).bind.and_then(|(_, b)| text(b)));
        let program = elts.first().and_then(|e| constant(self, e));
        let Some(program) = program.filter(|_| !shell) else {
            // sys.executable and other programs we chose without spelling them out.
            let trusted = elts.first().is_some_and(|e| !e.is_starred_expr() && self.expr(e).taints.is_empty()) && !shell;
            let evaluated = elts.iter().any(|e| text(e).is_some_and(|t| catalog::EVAL_FLAG.is_match(t)));
            return self.sink(family, &value, (trusted && !evaluated) as u8, at, name);
        };
        let interpreter = catalog::INTERPRETER.is_match(program);
        if interpreter {
            self.sink(family, &args.named(&["input"]), 0, at, name);
        }
        let runs_text = catalog::LAUNCHER.is_match(program)
            || (interpreter
                && (elts.iter().any(|e| text(e).is_some_and(|t| catalog::EVAL_FLAG.is_match(t)))
                    || elts.get(1).is_some_and(|e| !self.expr(e).taints.is_empty())));
        // After `--` nothing is read as an option any more.
        let terminated = elts.iter().take_while(|e| self.expr(e).taints.is_empty()).any(|e| text(e) == Some("--"));
        self.sink(
            family,
            &value,
            if runs_text {
                0
            } else if terminated && !interpreter {
                2
            } else {
                1
            },
            at,
            name,
        );
    }

    /// Elements of an argument list, following variables and `[...] + rest`. Empty if the shape is unknown.
    fn argv(&mut self, e: &'a Expr, depth: usize) -> Vec<&'a Expr> {
        match e {
            Expr::List(l) => l.elts.iter().collect(),
            Expr::Tuple(t) => t.elts.iter().collect(),
            Expr::BinOp(b) => {
                let mut left = self.argv(&b.left, depth);
                if !left.is_empty() {
                    let right = self.argv(&b.right, depth);
                    left.extend(if right.is_empty() { vec![&*b.right] } else { right });
                }
                left
            }
            Expr::Name(_) | Expr::Attribute(_) if depth < 4 => match self.base(e).bind {
                Some((m, bound)) if m == self.module && !std::ptr::eq(bound, e) => self.argv(bound, depth + 1),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    fn web(&mut self, c: &'a ExprCall, name: &str, method: &str, receiver: &Value<'a>, args: &Args<'a>) -> bool {
        let at = c.range();
        let mut content = args.pick(0, &["content", "source", "text", "body", "html", "response", "data", "value", "base", "format_string"]);
        if catalog::TEMPLATE.is_match(name)
            || (method == "from_string" && (receiver.kind == Kind::RawTemplate || spelled(&c.func).to_lowercase().contains("env")))
        {
            // Escaping HTML does not stop template syntax.
            content = content.map(|t| t.settled &= !Family::Web.bit());
            self.sink(Family::Web, &content, 0, at, name);
            let template = args.pos.first().map(|(e, v)| v.bind.map_or(*e, |(_, b)| b)).and_then(text).unwrap_or("");
            if template.contains("|safe") || template.contains("| safe") || template.contains("autoescape false") {
                args.named.iter().map(|(_, _, v)| v.taints.clone()).for_each(|t| self.sink(Family::Web, &t, 0, at, name));
            }
            return true;
        }
        if catalog::WEB.is_match(name) {
            self.sink(Family::Web, &content, 0, at, name);
            // Markup stays markup, and it has been reported here.
            return true;
        }
        if name.ends_with("markdown") && matches!(args.expr("unsafe_allow_html"), Some(Expr::BooleanLiteral(b)) if b.value) {
            self.sink(Family::Web, &content, 0, at, name);
            return true;
        }
        let html_by_default = catalog::HTML_RESPONSE.is_match(name);
        if html_by_default || catalog::ANY_RESPONSE.is_match(name) {
            let declared = ["mimetype", "content_type", "media_type"].iter().find_map(|k| args.expr(k));
            let html = declared.map_or(html_by_default, |e| text(e).is_none_or(|t| t.contains("html")));
            if html {
                self.sink(Family::Web, &content, 0, at, name);
            }
            return html;
        }
        if receiver.kind == Kind::RawTemplate && matches!(method, "render" | "render_async" | "generate" | "stream") {
            // Templates also build prompts and mails; only a template that is visibly HTML counts.
            let origin = c.func.as_attribute_expr().map(|a| self.template_text(&a.value)).unwrap_or_default();
            if catalog::HTML_TAG.is_match(&origin) || origin.ends_with(".html") || origin.ends_with(".htm") {
                self.sink(Family::Web, &args.all(), 0, at, name);
                return true;
            }
        }
        false
    }

    /// Text or file name a template was made from.
    fn template_text(&mut self, e: &'a Expr) -> String {
        let made = self.base(e).bind.map_or(e, |(_, b)| b);
        let Expr::Call(c) = made else { return String::new() };
        let Some(first) = c.arguments.args.first() else { return String::new() };
        text(first).or(self.expr(first).bind.and_then(|(_, b)| text(b))).unwrap_or("").to_string()
    }

    fn mail(&mut self, at: TextRange, name: &str, method: &str, receiver: &Value<'a>, near: &str, args: &Args<'a>) -> bool {
        let family = Family::Mail;
        let mailer = receiver.kind == Kind::Mail || catalog::MAIL_NAME.is_match(near);
        if !catalog::MAIL.is_match(name) && !(mailer && matches!(method, "send_message" | "send")) {
            return false;
        }
        if catalog::MESSAGE_TYPE.is_match(name) {
            return false;
        }
        // (sender, recipients, message) for smtplib; django puts recipients fourth.
        let recipient = match method {
            "sendmail" => Some(1),
            "send_mail" | "EmailMessage" | "EmailMultiAlternatives" => Some(3),
            _ => None,
        };
        for (i, (_, v)) in args.pos.iter().enumerate() {
            self.sink(family, &v.taints, (recipient != Some(i) && method != "send_message") as u8, at, name);
        }
        for (k, _, v) in &args.named {
            let weak = match k {
                Some(k) if catalog::MAIL_TO.is_match(k) => 0,
                Some(k) if catalog::MAIL_BODY.is_match(k) && !matches!(method, "sendmail" | "send_raw_email") => 2,
                _ => 1,
            };
            self.sink(family, &v.taints, weak, at, name);
        }
        true
    }

    /// The result of a call that is neither ours, a source, nor a sink.
    fn transform(&mut self, c: &'a ExprCall, name: &str, method: &str, receiver: &Value<'a>, args: &Args<'a>, everything: Taints) -> Value<'a> {
        let first = c.arguments.args.first();
        let constant = args.pos.iter().map(|(_, v)| v).chain(args.named.iter().map(|(_, _, v)| v)).all(|v| v.constant);
        let owned = c.func.is_attribute_expr();
        if matches!(name, "int" | "float" | "uuid.UUID" | "UUID" | "decimal.Decimal" | "ipaddress.ip_address") {
            // These raise on anything else, so past this point the argument is one of them too.
            if let Some(first) = first.filter(|f| !f.is_starred_expr()) {
                let families = if name == "ipaddress.ip_address" { ALL & !Family::Url.bit() } else { ALL };
                self.settle(first, (families, 0));
            }
            return Value { constant, ..Value::default() };
        }
        if catalog::CLEAN.is_match(name) || (owned && catalog::CLEAN_METHOD.is_match(method)) {
            return Value { constant: constant && (!owned || receiver.constant), ..Value::default() };
        }
        if owned && catalog::PARTIAL_METHOD.is_match(method) {
            let kind = match receiver.kind {
                Kind::ClassObject(c) => Kind::Instance(c),
                _ => Kind::Unknown,
            };
            return Value { kind, ..Value::of(everything.marked(0, ALL)) };
        }
        if catalog::ESCAPES_HTML.is_match(name) {
            return Value::of(everything.marked(Family::Web.bit(), 0));
        }
        if catalog::BASENAME.is_match(name) {
            return Value { kind: if name.ends_with("safe_join") { Kind::Path } else { Kind::Unknown }, ..Value::of(everything.marked(Family::File.bit(), 0)) };
        }
        let half = match name {
            "shlex.quote" | "shlex.join" | "pipes.quote" => Family::Cmd.bit(),
            "urllib.parse.quote" | "urllib.parse.quote_plus" | "urllib.parse.urlencode" => Family::Url.bit() | Family::Web.bit(),
            "re.sub" | "re.escape" => ALL,
            _ if everything.is_empty() => 0,
            _ if catalog::CLAIMS_SAFE.is_match(method) => ALL,
            _ => 0,
        };
        if half != 0 {
            return Value::of(everything.marked(0, half));
        }
        if matches!(name, "os.path.realpath" | "os.path.join" | "posixpath.join")
            || (receiver.kind == Kind::Path && matches!(method, "resolve" | "joinpath"))
            || (method == "resolve" && args.pos.is_empty())
        {
            let resolved = !method.starts_with("join");
            return Value { kind: receiver.kind, ..Value::of(everything.map(|t| t.resolved = resolved)) };
        }
        if owned && method == "relative_to" && args.pos.len() == 1 && args.all().is_empty() {
            // Raises when the path is not below the argument.
            if let Expr::Attribute(a) = &*c.func {
                let file = Family::File.bit();
                let canonical = receiver.taints.iter().all(|t| t.resolved);
                self.settle(&a.value, if canonical { (file, 0) } else { (0, file) });
                return Value { kind: receiver.kind, ..Value::of(receiver.taints.marked(if canonical { file } else { 0 }, 0)) };
            }
        }
        if owned
            && matches!(method, "get" | "pop")
            && !args.pos.is_empty()
            && let Expr::Attribute(a) = &*c.func
        {
            // A lookup returns something from the table or the default, never the key.
            let mut out = if key(&c.arguments.args[0]).is_some() { self.whole_or_part(&a.value) } else { receiver.clone() };
            out.taints.join(&args.at(1));
            out.constant &= args.pos.get(1).is_none_or(|(_, v)| v.constant);
            return Value { constant: out.constant, ..Value::of(out.taints) };
        }
        if owned && catalog::MUTATOR.is_match(method) {
            let Expr::Attribute(a) = &*c.func else { return Value::default() };
            if receiver.kind == Kind::Message && matches!(method, "set_content" | "attach" | "add_alternative") {
                return Value::default();
            }
            let added = Value { constant, ..Value::of(args.all()) };
            if place(&a.value).is_some() && (!added.taints.is_empty() || !constant) {
                self.escape(&a.value, &added);
                self.taint_container(&a.value, &added);
            }
            return if method == "setdefault" { Value::of(everything) } else { Value::default() };
        }
        if catalog::MESSAGE_TYPE.is_match(name) {
            // The body is encoded and cannot add headers or recipients.
            return Value { kind: Kind::Message, ..Value::of(everything.marked(Family::Mail.bit(), 0)) };
        }
        if owned && method == "format" && receiver.taints.is_empty() {
            let Expr::Attribute(a) = &*c.func else { return Value::default() };
            let host = if self.template_pins_host(&a.value, '{') { Family::Url.bit() } else { 0 };
            return Value { constant: constant && receiver.constant, ..Value::of(everything.marked(host, 0).map(|t| t.resolved = false)) };
        }
        let pure = matches!(
            name,
            "set"
                | "frozenset"
                | "list"
                | "tuple"
                | "dict"
                | "sorted"
                | "str"
                | "re.compile"
                | "textwrap.dedent"
                | "dedent"
                | "max"
                | "min"
                | "enumerate"
                | "zip"
        ) || (owned
            && receiver.constant
            && matches!(
                method,
                "format" | "join" | "strip" | "lower" | "upper" | "split" | "splitlines" | "keys" | "values" | "items" | "union" | "copy" | "encode"
            ));
        let kind = match name {
            "str" => Kind::Unknown,
            _ if owned && matches!(method, "copy" | "__enter__") => receiver.kind,
            _ => Kind::Unknown,
        };
        Value {
            constant: pure && constant && (!owned || receiver.constant || name == "re.compile" || name == "textwrap.dedent"),
            kind,
            ..Value::of(everything)
        }
    }
}

fn is_safe_loader(e: &Expr) -> bool {
    spelled(e).ends_with("SafeLoader")
}
