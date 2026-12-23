//! Calls: sources, sinks, and functions that change what a value can do.

use crate::catalog as cat;
use crate::ir::{Arg, Expr, Name, Node};
use crate::value::{Value, fitted};
use crate::walk::{Walker, spread};
use sekisho_p2x::catalog::{EVAL_FLAG, INTERPRETER, LAUNCHER, regex_settles};
use sekisho_p2x::flow::{ALL, Family, Origin, Taint, Taints};
use sekisho_p2x::report::Source;

const CMD: u8 = 1 << Family::Cmd as u8;
const SQL: u8 = 1 << Family::Sql as u8;
const FILE: u8 = 1 << Family::File as u8;
const URL: u8 = 1 << Family::Url as u8;
const WEB: u8 = 1 << Family::Web as u8;

/// Families made safe by `replace(/pattern/flags, ...)`: `[^...]` keeps harmless characters only, `[<&]` and the like escape HTML.
fn stripped(pattern: &str, flags: &str) -> u8 {
    if !flags.contains('g') {
        return 0;
    }
    if let Some(kept) = pattern.strip_prefix("[^").and_then(|p| p.trim_end_matches('+').strip_suffix(']')) {
        let mask = regex_settles(&format!("[{kept}]*"), "fullmatch");
        // Without a slash, dots cannot lead to another directory's files.
        let slash = kept.contains('/') || kept.contains("\\\\");
        return if mask != 0 && !slash { mask | FILE } else { mask };
    }
    if pattern == "<" || pattern.starts_with('[') && pattern.contains('<') { WEB } else { 0 }
}

impl<'p> Walker<'p, '_> {
    pub fn call(&mut self, callee: &'p Node, arg_nodes: &'p [Arg], line: u32) -> Value {
        let (receiver, mut func) = match &callee.kind {
            Expr::Member(base, name) => {
                let owner = self.eval(base);
                let func = self.member(&owner, name);
                (Some((&**base, &**name, owner)), func)
            }
            _ => (None, self.eval(callee)),
        };
        let args = self.args(arg_nodes);
        if let Some((_, method, owner)) = &receiver
            && owner.is_callable()
        {
            match *method {
                "bind" => return owner.clone(),
                "call" => return self.invoke(owner, args.get(1..).unwrap_or_default(), line),
                "apply" => return self.invoke(owner, &args.get(1).map(spread).unwrap_or_default(), line),
                _ => {}
            }
        }
        // `super(...)` runs the constructor of the base class.
        if let (Expr::This, Some(own)) = (&callee.kind, func.instance) {
            func = Value { class: self.lineage(own).get(1).copied(), ..Value::default() };
        }
        if let Some(class) = func.class {
            if let Some(f) = self.lineage(class).into_iter().find_map(|c| self.method(c, "constructor")) {
                self.apply_func(f, &args, line);
            }
            return Value { instance: Some(class), path: func.path.and_then(|p| Value::named(format!("{p}()")).path), ..Value::constant() };
        }
        if let Some(funcs) = func.funcs.clone() {
            let result = self.invoke(&func, &args, line);
            if let (1, Some(&f)) = (funcs.len(), funcs.first()) {
                let proofs = self.state.summary(f, self.unit).0.on_return;
                let facts = self.proven(&proofs, arg_nodes);
                self.apply(facts);
            }
            return result;
        }
        // A name that starts with `?` is only how the call is written.
        let name: Name = func.path.clone().unwrap_or_else(|| format!("?{}", self.spelled(callee)).into());
        if &*name == "process.exit" {
            self.dead = true;
            return Value::default();
        }
        if cat::ASSERT.is_match(&name)
            && let Some(first) = arg_nodes.first()
        {
            self.assume(&first.node, true);
            return Value::default();
        }
        let mut result = self.outside(&name, receiver.as_ref().map(|(_, _, v)| v), &args, line);
        let variable = |w: &Self, i: usize| arg_nodes.get(i).and_then(|a| w.spot(&a.node)).filter(|(_, path)| path.is_empty()).map(|(var, _)| var);
        match &*name {
            "URL" => result.link = variable(self, 0).map(|v| (v, URL)),
            "path.relative" => result.link = variable(self, 1).map(|v| (v, FILE)),
            "Object.assign" => {
                if let (Some(first), Some(node)) = (args.first(), arg_nodes.first()) {
                    let all = args[1..].iter().fold(first.clone(), |a, b| a.joined(b));
                    self.put_back(&node.node, all.clone());
                    return all;
                }
            }
            _ => {}
        }
        if let Some((base, method, mut owner)) = receiver
            && cat::MUTATOR.is_match(method)
            && owner.path.as_deref().is_none_or(|p| cat::CONTAINER.is_match(p))
        {
            match (method, args.first().and_then(|a| a.whole_text()), args.get(1)) {
                ("set", Some(key), Some(value)) => owner.set(key.into(), value.clone()),
                _ => args.iter().for_each(|a| owner.put(a)),
            }
            self.put_back(base, owner);
        }
        result
    }

    fn model_output(&mut self, name: &str, line: u32, controllable: bool, guess: bool) -> Value {
        let source = Source { module: self.module, line, name: name.trim_start_matches('?').into(), controllable, guess };
        Value::of(Taints::one(Taint::new(self.state.source(source))))
    }

    /// Handlers in the options of a model call or a tool are called with what the model wrote.
    fn handlers(&mut self, value: &Value, input: &Value, line: u32, levels: u8) {
        let schema = ["parameters", "inputSchema", "schema"].iter().find_map(|k| value.field(k));
        for (key, field) in value.fields() {
            if cat::HANDLER.is_match(key) && field.is_callable() {
                let input = schema.map_or_else(|| input.clone(), |s| fitted(s, input));
                self.invoke(field, &[input], line);
            } else if levels > 0 && field.fields.is_some() {
                self.handlers(field, input, line, levels - 1);
            }
        }
    }

    fn source(&mut self, name: &str, args: &[Value], line: u32) -> Option<Value> {
        let guess = if cat::SDK.is_match(name) {
            let known = [&cat::SOURCE, &cat::AI_SOURCE, &cat::AGENT_SOURCE].iter().any(|p| p.is_match(name));
            (known || cat::LANGCHAIN.is_match(name) && !cat::NOT_MODEL.is_match(name)).then_some(false)?
        } else if name.starts_with('?') {
            match cat::LOOSE_SOURCE.captures(name) {
                Some(c) => c.get(1).is_none(),
                None => cat::LOOSE_MODEL.is_match(name).then_some(true)?,
            }
        } else {
            let endpoint = args.first().is_some_and(|a| a.text.as_ref().is_some_and(|t| cat::LLM_ENDPOINT.is_match(t)));
            (endpoint && cat::URL.is_match(name)).then_some(false)?
        };
        // A React hook sends what the user types later.
        let hook = name.contains(".use");
        let out = self.model_output(name, line, hook || args.iter().any(|a| !a.is_constant()), guess);
        args.iter().for_each(|a| self.handlers(a, &out, line, 3));
        if hook {
            // It also returns what the user typed and functions to change it.
            let mut state = Value::constant();
            ["messages", "completion", "object", "data"].into_iter().for_each(|k| state.set(k.into(), out.clone()));
            return Some(state);
        }
        Some(out)
    }

    /// A call of something that is not in the scanned code.
    pub fn outside(&mut self, name: &str, owner: Option<&Value>, args: &[Value], line: u32) -> Value {
        let method = name.rsplit('.').next().unwrap_or(name).trim_start_matches('?');
        if cat::TOOL.is_match(name) || cat::LOOSE_TOOL.is_match(name) {
            let input = self.model_output("tool input", line, true, name.starts_with('?'));
            // The schema of an MCP tool stands before the handler; it is an object of schemas.
            let schema = args.iter().find(|a| a.path.as_ref().is_some_and(|p| p.starts_with("zod"))).or(args.iter().rev().find(|a| a.fields.is_some()));
            let input_fit = schema.map_or_else(|| input.clone(), |s| fitted(s.field("inputSchema").or(s.field("schema")).unwrap_or(s), &input));
            for arg in args {
                if arg.funcs.is_some() {
                    self.invoke(arg, std::slice::from_ref(&input_fit), line);
                }
                self.handlers(arg, &input, line, 1);
            }
            return Value::constant();
        }
        if let Some(out) = self.source(name, args, line) {
            return out;
        }
        if self.sinks(name, method, owner, args, line) {
            // What a command, query or page returns was not written by the model.
            return Value::named(format!("{}()", name.trim_start_matches('?')));
        }
        self.known(name, method, owner, args).unwrap_or_else(|| self.unknown(name, method, owner, args, line))
    }

    /// True if the call is a sink, whether or not anything bad reaches it.
    fn sinks(&mut self, name: &str, method: &str, owner: Option<&Value>, args: &[Value], line: u32) -> bool {
        let none = Value::default();
        let first = args.first().unwrap_or(&none);
        if cat::COMMAND.is_match(name) {
            self.sink(Family::Cmd, name, line, 0, first);
        } else if cat::COMMAND_LIST.is_match(name) {
            self.command(name, args, line);
        } else if cat::CODE.is_match(name) {
            args.iter().take(if name == "Function" { args.len() } else { 1 }).for_each(|a| self.sink(Family::Code, name, line, 0, a));
        } else if cat::TIMER.is_match(name) {
            if first.is_callable() {
                self.invoke(first, args.get(2..).unwrap_or_default(), line);
            } else {
                self.sink(Family::Code, name, line, 1, first);
            }
        } else if cat::FILE.is_match(name) {
            let paths = if cat::FILE_TWO.is_match(name) { 2 } else { 1 };
            args.iter().take(paths).for_each(|a| self.sink(Family::File, name, line, 0, a));
        } else if cat::URL.is_match(name) || cat::BROWSER_GOTO.is_match(name) || cat::REDIRECT.is_match(name) {
            let weak = u8::from(cat::REDIRECT.is_match(name) || name.starts_with("location"));
            let mut address = first.clone();
            if first.fields.is_some() {
                // A request described by an object: only some fields say where it goes.
                address = Value::of(first.taints.clone());
                for part in ["url", "uri", "baseURL", "hostname", "host", "href", "origin"].iter().filter_map(|k| first.field(k)) {
                    let fixed = part.text.as_ref().is_some_and(|t| cat::FIXED_HOST.is_match(t));
                    address.taints.join(&part.all().marked(if fixed { URL } else { 0 }, 0));
                }
            }
            self.sink(Family::Url, name, line, weak, &address);
        } else if cat::HTML_METHOD.is_match(name) {
            self.sink(Family::Web, name, line, 0, if method == "insertAdjacentHTML" { args.get(1).unwrap_or(&none) } else { first });
        } else if cat::JQUERY.is_match(name) {
            // `append` also takes elements, and text that happens to have no tag in it.
            self.sink(Family::Web, name, line, u8::from(method != "html" && !first.html), first);
        } else if cat::HTML_RESPONSE.is_match(name) {
            if first.html {
                self.sink(Family::Web, name, line, 0, first);
            }
        } else {
            return self.sql(name, method, owner, first, line);
        }
        true
    }

    fn command(&mut self, name: &str, args: &[Value], line: u32) {
        let none = Value::default();
        let (program, list) = (args.first().unwrap_or(&none), args.get(1).unwrap_or(&none));
        // Bun.spawn(["git", ...]) takes both in one list.
        let (program, list) = program.field("0").map_or((program, list), |p| (p, program));
        self.sink(Family::Cmd, name, line, 0, program);
        let shell = args.iter().skip(1).filter_map(|a| a.field("shell")).any(|s| s.whole_text() != Some("false"));
        let runs = |pattern: &regex::Regex| program.whole_text().is_some_and(|p| pattern.is_match(p));
        let flag = list.fields().any(|(_, v)| v.whole_text().is_some_and(|t| EVAL_FLAG.is_match(t)));
        if shell || runs(&INTERPRETER) && (flag || !list.taints.is_empty()) {
            self.sink(Family::Cmd, name, line, 0, list);
        } else if runs(&LAUNCHER) {
            self.sink(Family::Cmd, name, line, 1, list);
        } else {
            // The model wrote the whole list, options included. One element among ours stays one argument.
            self.sink(Family::Cmd, name, line, 1, &Value::of(list.taints.clone()));
        }
    }

    fn sql(&mut self, name: &str, method: &str, owner: Option<&Value>, first: &Value, line: u32) -> bool {
        let base = name.strip_suffix(method).unwrap_or("").trim_end_matches('.');
        // The arguments of a prepared statement are values.
        if base.ends_with("prepare()") {
            return true;
        }
        let last = base.rsplit('.').next().unwrap_or("").trim_start_matches('?').trim_end_matches("()");
        let sure = cat::SQL_RAW.is_match(method) || cat::SQL_FRAGMENT.is_match(name) || cat::DB.is_match(name) && cat::SQL_METHOD.is_match(method);
        let likely = name.starts_with('?')
            && (cat::LOOSE_SQL.is_match(method) && cat::DB_NAME.is_match(last) || cat::LOOSE_SQL_ON_DB.is_match(method) && cat::SURE_DB_NAME.is_match(last));
        // Model output is no database, whatever its variable is called.
        let output = owner.is_some_and(|o| o.path.is_none() && o.taints.iter().any(|t| matches!(t.origin, Origin::Source(_))));
        if output || !sure && !likely {
            return false;
        }
        // `query({text, values})`: the values are bound.
        let text = ["text", "sql", "query"].iter().find_map(|k| first.field(k)).unwrap_or(first);
        self.sink(Family::Sql, name, line, 0, text);
        true
    }

    /// Functions of the runtime and of well-known packages that change what a value can do.
    fn known(&mut self, name: &str, method: &str, owner: Option<&Value>, args: &[Value]) -> Option<Value> {
        let none = Value::default();
        let first = args.first().unwrap_or(&none);
        let settle = |settled| {
            Some(Value::of(args.iter().fold(Taints::default(), |mut a, b| {
                a.join(&b.all().marked(settled, 0));
                a
            })))
        };
        if cat::CLEAN.is_match(name) || cat::CLEAN_METHOD.is_match(method) && (name.starts_with('?') || owner.is_some_and(Value::is_tainted)) {
            // `list.some(callback)` still calls back.
            return (!args.iter().any(Value::is_callable)).then(Value::default);
        }
        for (pattern, settled) in
            [(&cat::ESCAPES_HTML, WEB), (&cat::ESCAPES_SQL, SQL), (&cat::ESCAPES_SHELL, CMD), (&cat::BASENAME, FILE), (&cat::ENCODES, URL | WEB)]
        {
            if pattern.is_match(name) {
                return settle(settled);
            }
        }
        if cat::RESOLVES.is_match(name) {
            return settle(0).map(|v| Value::of(v.taints.map(|t| t.resolved = true)));
        }
        match name {
            "util.promisify" | "Object.freeze" | "structuredClone" | "Promise.resolve" | "Promise.all" | "Promise.allSettled" | "Array.from"
            | "Object.values"
                if args.len() == 1 =>
            {
                return Some(first.clone());
            }
            "Set" | "Map" | "Array" if args.len() <= 1 => return Some(Value { path: Some(format!("{name}()").into()), ..first.clone() }),
            "JSON.stringify" => return Some(Value { constant: first.is_constant(), html: first.html, ..Value::of(first.all()) }),
            "Object.keys" => return Some(Value::of(first.taints.clone())),
            "Object.entries" => {
                let mut pair = Value::constant();
                pair.set("0".into(), Value::of(first.taints.clone()));
                pair.set("1".into(), first.element());
                return Some(pair.many());
            }
            _ => {}
        }
        if name.starts_with("zod") {
            let schema = owner.cloned().unwrap_or_default();
            return Some(match method {
                "parse" | "parseAsync" => fitted(&schema, first),
                "safeParse" | "safeParseAsync" => {
                    let mut out = Value::default();
                    out.set("data".into(), fitted(&schema, first));
                    out
                }
                // A schema keeps the schemas of its fields.
                _ => {
                    let from = if method.ends_with("bject") { first } else { &schema };
                    Value { fields: from.fields.clone(), levels: from.levels, ..Value::named(format!("{name}()")) }
                }
            });
        }
        let owner = owner.filter(|o| o.is_tainted())?;
        if !matches!(method, "replace" | "replaceAll") {
            return None;
        }
        let mask = match (&first.text, &first.regex) {
            (Some(pattern), Some(flags)) => stripped(pattern, flags),
            (Some(text), None) if first.whole && method == "replaceAll" && &**text == "<" => WEB,
            _ => 0,
        };
        let mut out = Value::of(owner.all().marked(mask, 0).live());
        args.get(1).iter().for_each(|a| out.taints.join(&a.all()));
        Some(out)
    }

    fn unknown(&mut self, name: &str, method: &str, owner: Option<&Value>, args: &[Value], line: u32) -> Value {
        let own = owner.cloned().unwrap_or_default();
        // Chains of LangChain parts: one model among them makes the whole a model.
        if method == "pipe" && cat::SDK.is_match(name) || name.ends_with("RunnableSequence.from") {
            let parts = args.iter().chain(args.iter().flat_map(|a| a.fields().map(|(_, v)| v))).chain(owner);
            let model = parts.filter_map(|v| v.path.as_deref()).any(|p| cat::SDK.is_match(p) && !cat::NOT_MODEL.is_match(p));
            return Value::named(if model { "langchain.Chain()" } else { "langchain.Prompt()" }.into());
        }
        let item = own.element();
        let callbacks: Vec<_> = args.iter().filter(|a| a.is_callable()).collect();
        if let Some(callback) = callbacks.first() {
            match method {
                "then" => {
                    let out = self.invoke(callback, &[own], line);
                    // The second callback handles errors.
                    callbacks[1..].iter().for_each(|c| drop(self.invoke(c, &[], line)));
                    return out;
                }
                "catch" | "finally" => return own.joined(&self.invoke(callback, &[], line)),
                "map" => return self.invoke(callback, &[item], line).many(),
                "flatMap" => return self.invoke(callback, &[item], line).element().many(),
                "filter" | "find" | "findLast" => {
                    self.invoke(callback, std::slice::from_ref(&item), line);
                    let only = callback.funcs.as_ref().filter(|f| f.len() == 1).and_then(|f| f.first().copied());
                    let (settled, partial) = only.and_then(|f| self.state.summary(f, self.unit).0.on_true.get(&0).copied()).unwrap_or_default();
                    let kept = item.marked(settled, partial);
                    return if method == "filter" { kept.many() } else { kept };
                }
                "forEach" | "some" | "every" | "findIndex" | "sort" => {
                    self.invoke(callback, &[item.clone(), item], line);
                    return if method == "sort" { own } else { Value::default() };
                }
                "reduce" | "reduceRight" => {
                    let start = args.get(1).cloned().unwrap_or_default();
                    return self.invoke(callback, &[start.clone().joined(&item), item], line).joined(&start);
                }
                _ => {}
            }
            // Something unknown calls back, with parts of what it was given as far as anybody can tell.
            let mut given = item;
            args.iter().filter(|a| !a.is_callable()).for_each(|a| given.taints.join(&a.all()));
            let mut out = Value { path: None, funcs: None, constant: false, ..own };
            for callback in callbacks {
                // `on("text", cb)` passes the text first; elsewhere an error may come first.
                let value = self.invoke(callback, &[given.clone(), given.clone()], line);
                out.taints.join(&value.all());
            }
            return out;
        }
        if own.fields.is_some() {
            match method {
                "slice" | "concat" | "reverse" | "flat" | "values" => return args.iter().fold(own, |a, b| a.joined(b)),
                "get" | "pop" | "shift" | "at" => return args.first().and_then(|a| own.field(a.whole_text()?)).cloned().unwrap_or(item),
                _ => {}
            }
        }
        let mut taints = own.all();
        args.iter().for_each(|a| taints.join(&a.all()));
        if cat::CLAIMS_SAFE.is_match(method) {
            taints = taints.marked(0, ALL);
        }
        let path = if name.starts_with('?') { None } else { Value::named(format!("{name}()")).path };
        Value { path, html: own.html, ..Value::of(taints) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacing_is_judged_by_what_can_remain() {
        assert_eq!(stripped("[^a-z0-9]", "gi"), ALL);
        assert_ne!(stripped(r"[^\w.-]", "g") & FILE, 0);
        assert_eq!(stripped(r"[^\w./-]", "g") & FILE, 0);
        assert_eq!(stripped("[^a-z]", ""), 0, "only the first one is replaced");
        assert_eq!(stripped("[^;]", "g"), 0);
        assert_eq!(stripped("[<>&]", "g"), WEB);
        assert_eq!(stripped("rm", "g"), 0);
    }
}
