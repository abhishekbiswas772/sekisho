//! What a condition proves about the values it looks at.

use crate::catalog as cat;
use crate::ir::{Arg, Cmp, Expr, Name, Node, Stmt};
use crate::solve::Proofs;
use crate::value::Value;
use crate::walk::{Walker, weaker};
use sekisho_p2x::catalog::regex_settles;
use sekisho_p2x::flow::{ALL, Family};
use std::rc::Rc;

/// A variable and the fields that lead to a part of it.
pub type Spot = (u32, Vec<Name>);
/// Families settled and families partly covered for a part of a variable.
pub type Fact = (Spot, u8, u8);

enum Derived {
    Same,
    /// Only a part of the value was looked at.
    Part,
    /// The host of an address.
    Host,
}

fn is_host(name: &str) -> bool {
    matches!(name, "hostname" | "host" | "origin")
}

fn matched(pattern: &Value) -> u8 {
    match (&pattern.text, &pattern.regex) {
        // With `m` the anchors hold for one line only.
        (Some(text), Some(flags)) if !flags.contains('m') => regex_settles(text, "search"),
        _ => 0,
    }
}

impl<'p> Walker<'p, '_> {
    /// The part of a variable that an expression names.
    pub fn spot(&self, node: &Node) -> Option<Spot> {
        match &node.kind {
            Expr::Var(id) => Some((*id, Vec::new())),
            Expr::Member(base, name) => {
                let (var, mut path) = self.spot(base)?;
                path.push(name.clone());
                Some((var, path))
            }
            _ => None,
        }
    }

    fn derived(&self, node: &'p Node) -> Option<(Spot, Derived)> {
        if let Some(spot) = self.spot(node) {
            return Some((spot, Derived::Same));
        }
        match &node.kind {
            Expr::Call(callee, args) => match (&callee.kind, args.first()) {
                (Expr::Member(base, name), _) if matches!(&**name, "trim" | "toLowerCase" | "toUpperCase" | "toString" | "normalize") => self.derived(base),
                (Expr::Member(base, _), _) => self.derived(base).map(|(s, _)| (s, Derived::Part)),
                (Expr::Global(name), Some(arg)) if &**name == "String" => self.derived(&arg.node),
                _ => None,
            },
            Expr::Member(base, name) => match &base.kind {
                Expr::New(callee, args) if is_host(name) && matches!(&callee.kind, Expr::Global(n) if &**n == "URL") => {
                    self.derived(&args.first()?.node).map(|(s, _)| (s, Derived::Host))
                }
                _ => self.derived(base).map(|(s, _)| (s, Derived::Part)),
            },
            Expr::Or(a, _) => self.derived(a),
            _ => None,
        }
    }

    /// Facts about whatever `node` was made from.
    pub fn about(&self, node: &'p Node, settled: u8, partial: u8) -> Vec<Fact> {
        let url = settled & Family::Url.bit();
        match self.derived(node) {
            None => Vec::new(),
            Some((spot, Derived::Part)) => vec![(spot, 0, settled | partial)],
            Some((spot, Derived::Host)) => vec![(spot, url, partial)],
            Some(((var, path), Derived::Same)) => {
                let mut out = vec![((var, path.clone()), settled, partial)];
                if let Some((last, rest)) = path.split_last()
                    && is_host(last)
                {
                    out.push(((var, rest.to_vec()), url, 0));
                }
                out
            }
        }
    }

    pub fn proven(&self, proofs: &Proofs, args: &'p [Arg]) -> Vec<Fact> {
        // After `...list` nobody knows which argument is which.
        let plain = args.iter().take_while(|a| !a.spread).enumerate();
        plain.filter_map(|(i, a)| proofs.get(&(i as u32)).map(|p| self.about(&a.node, p.0, p.1))).flatten().collect()
    }

    pub fn assume(&mut self, test: &'p Node, holds: bool) {
        let facts = self.facts(test, holds, 0);
        self.apply(facts);
    }

    pub fn apply(&mut self, facts: Vec<Fact>) {
        for ((var, path), settled, partial) in facts {
            if settled | partial == 0 {
                continue;
            }
            let value = self.read(var);
            let link = value.link.filter(|(_, families)| path.is_empty() && settled & families != 0);
            let value = self.vouch(&value, &path, settled, partial);
            // Not stored for other functions: they did not see the check.
            Rc::make_mut(&mut self.env).insert(var, value);
            if let Some((other, families)) = link {
                let value = self.read(other).marked(families, 0);
                Rc::make_mut(&mut self.env).insert(other, value);
            }
        }
    }

    fn vouch(&mut self, value: &Value, path: &[Name], settled: u8, partial: u8) -> Value {
        let Some((name, rest)) = path.split_first() else { return value.marked(settled, partial) };
        let part = self.member(value, name);
        let part = self.vouch(&part, rest, settled, partial);
        let mut out = value.clone();
        out.set(name.clone(), part);
        out
    }

    fn facts(&mut self, test: &'p Node, holds: bool, depth: u32) -> Vec<Fact> {
        if depth > 40 || self.stop() {
            return Vec::new();
        }
        match &test.kind {
            Expr::Not(a) => self.facts(a, !holds, depth + 1),
            Expr::And(a, b) | Expr::Or(a, b) => {
                let (left, right) = (self.facts(a, holds, depth + 1), self.facts(b, holds, depth + 1));
                if matches!(test.kind, Expr::And(..)) == holds {
                    return left.into_iter().chain(right).collect();
                }
                // Either side may be the reason, so only what both prove counts.
                let both = |(spot, s, p): Fact| {
                    let (_, s2, p2) = right.iter().find(|f| f.0 == spot)?;
                    Some((spot, s & s2, (s | p) & (s2 | p2) & !(s & s2)))
                };
                left.into_iter().filter_map(both).collect()
            }
            Expr::Var(id) => self.checks.get(id).copied().map(|n| self.facts(n, holds, depth + 1)).unwrap_or_default(),
            Expr::Compare(op, a, b) => self.compared(*op, a, b, holds),
            Expr::Call(callee, args) => self.checked(callee, args, holds),
            _ => Vec::new(),
        }
    }

    fn compared(&mut self, op: Cmp, a: &'p Node, b: &'p Node, holds: bool) -> Vec<Fact> {
        if let Expr::Call(callee, args) = &a.kind
            && let (Expr::Member(list, name), Some(item)) = (&callee.kind, args.first())
            && &**name == "indexOf"
        {
            // `indexOf(x) !== -1` and `>= 0` mean that it was found.
            let found = match op {
                Cmp::Unequal | Cmp::AtLeast => holds,
                Cmp::Equal | Cmp::Below => !holds,
                _ => false,
            };
            return if found { self.listed(list, &item.node) } else { Vec::new() };
        }
        match op {
            Cmp::Equal | Cmp::Unequal if holds == (op == Cmp::Equal) => {
                let (left, right) = (self.eval(a), self.eval(b));
                match (left.is_tainted(), right.is_tainted()) {
                    (true, false) => self.about(a, ALL, 0),
                    (false, true) => self.about(b, ALL, 0),
                    _ => Vec::new(),
                }
            }
            Cmp::In if holds && !self.eval(b).is_tainted() => self.about(a, ALL, 0),
            _ => Vec::new(),
        }
    }

    /// `item` is in `list`.
    fn listed(&mut self, list: &'p Node, item: &'p Node) -> Vec<Fact> {
        let value = self.eval(list);
        if value.is_tainted() {
            return Vec::new();
        }
        let ours = value.is_constant() && (value.constant || value.fields.is_some());
        if ours || cat::ALLOW_NAME.is_match(&self.spelled(list)) { self.about(item, ALL, 0) } else { self.about(item, 0, ALL) }
    }

    fn checked(&mut self, callee: &'p Node, args: &'p [Arg], holds: bool) -> Vec<Fact> {
        let Some(first) = args.first().map(|a| &a.node) else { return Vec::new() };
        let file = Family::File.bit();
        if let Expr::Member(base, name) = &callee.kind {
            match &**name {
                "includes" | "has" if holds => return self.listed(base, first),
                "includes" => return if self.eval(first).whole_text() == Some("..") { self.about(base, 0, file) } else { Vec::new() },
                "startsWith" if !holds => {
                    // `path.relative(root, x)` that does not start with `..` is inside of root. The link says that it is one.
                    let inside = self.eval(first).whole_text() == Some("..") && self.eval(base).link.is_some_and(|(_, f)| f == file);
                    return if inside { self.about(base, file, 0) } else { Vec::new() };
                }
                "startsWith" => {
                    let (value, start) = (self.eval(base), self.eval(first));
                    if start.is_tainted() {
                        return Vec::new();
                    }
                    let host = start.text.as_ref().is_some_and(|t| cat::FIXED_HOST.is_match(t));
                    let inside = value.is_tainted() && value.all().iter().all(|t| t.resolved);
                    let settled = if host { Family::Url.bit() } else { 0 } | if inside { file } else { 0 };
                    return self.about(base, settled, ALL & !settled);
                }
                "hasOwn" | "hasOwnProperty" if holds => {
                    let (table, key) = if &**name == "hasOwn" { (first, args.get(1).map_or(first, |a| &a.node)) } else { (&**base, first) };
                    return if self.eval(table).is_tainted() { Vec::new() } else { self.about(key, ALL, 0) };
                }
                "test" if holds => {
                    let settled = matched(&self.eval(base));
                    return self.about(first, settled, 0);
                }
                "match" if holds => {
                    let settled = matched(&self.eval(first));
                    return self.about(base, settled, 0);
                }
                "some" if holds && !self.eval(base).is_tainted() => {
                    // `hosts.some(h => host === h)`: an entry equals it, or at least says something about it.
                    let Expr::Func(f) = &first.kind else { return Vec::new() };
                    let [Stmt::Return(Some(body))] = &self.file.ir.funcs[*f as usize].body[..] else { return Vec::new() };
                    return match &body.kind {
                        Expr::Compare(Cmp::Equal, a, b) => [a, b].into_iter().flat_map(|n| self.about(n, ALL, 0)).collect(),
                        Expr::Call(callee, _) if let Expr::Member(base, _) = &callee.kind => self.about(base, 0, ALL),
                        _ => Vec::new(),
                    };
                }
                _ => {}
            }
        }
        if !holds {
            return Vec::new();
        }
        if let Some(funcs) = &self.eval(callee).funcs {
            let all = funcs.iter().map(|f| self.state.summary(*f, self.unit).0.on_true);
            let proofs = all.reduce(|a, b| weaker(a, &b)).unwrap_or_default();
            return self.proven(&proofs, args);
        }
        let name = self.spelled(callee);
        if cat::CLAIMS_SAFE.is_match(name.rsplit('.').next().unwrap_or(&name)) { self.about(first, 0, ALL) } else { Vec::new() }
    }
}
