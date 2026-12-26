//! Run by rustc in the author's crate: the type against the last released edition. It proves that
//! every stored place has a place now, and that every new place that must be answered has a word
//! for the stored ones. (The idea of the check: Ledger; of the sealed table: Views.)
//! What it cannot see (patterns, conditions, strangers' limits) `plan` finds in a test.
use crate::table::*;

/// One line of the last edition; the derive writes them from the sealed file.
pub struct SealedAt {
    pub at: &'static str,
    pub kind: &'static str,
    pub absent: Was,
    pub min: Num,
    pub max: Num,
    pub options: &'static [&'static str],
}
#[derive(Clone, Copy)]
pub enum Was {
    Must,
    Nothing,
    Means,
}
/// `(from, to)` of moves that an earlier edition has made already.
pub struct Past {
    pub last: &'static [SealedAt],
    pub spent: &'static [(&'static str, &'static str)],
}

const CAP: usize = 200;
#[derive(Clone, Copy)]
struct P {
    b: [u8; CAP],
    n: usize,
}
impl P {
    const NEW: P = P { b: [0; CAP], n: 0 };
    const fn add(mut self, s: &str) -> P {
        let s = s.as_bytes();
        let mut i = 0;
        while i < s.len() && self.n < CAP {
            self.b[self.n] = s[i];
            self.n += 1;
            i += 1
        }
        self
    }
    const fn key(self, k: &str) -> P {
        self.add("/").add(k)
    }
    const fn cut(mut self, n: usize) -> P {
        self.n = n;
        self
    }
    /// The address is `s` or lies under it.
    const fn under(&self, s: &str) -> bool {
        let s = s.as_bytes();
        if s.len() > self.n {
            return false;
        }
        let mut i = s.len();
        while i > 0 {
            i -= 1;
            if s[i] != self.b[i] {
                return false;
            }
        }
        self.n == s.len() || self.b[s.len()] == b'/'
    }
    const fn is(&self, s: &str) -> bool {
        self.n == s.len() && self.under(s)
    }
    const fn text(&self) -> &str {
        match core::str::from_utf8(self.b.split_at(self.n).0) {
            Ok(s) => s,
            Err(_) => "?",
        }
    }
}
const fn same(a: &str, b: &str) -> bool {
    P::NEW.add(a).is(b)
}
#[track_caller]
const fn stop(parts: &[&str]) -> ! {
    const N: usize = 640;
    let (mut b, mut n, mut i) = ([0u8; N], 0, 0);
    while i < parts.len() {
        let (p, mut j) = (parts[i].as_bytes(), 0);
        while j < p.len() && n < N {
            b[n] = p[j];
            n += 1;
            j += 1
        }
        i += 1
    }
    match core::str::from_utf8(b.split_at(n).0) {
        Ok(s) => panic!("{}", s),
        Err(_) => panic!("the form and its last edition differ"),
    }
}
const fn kind(ty: &Ty) -> &'static str {
    match ty {
        Ty::Text => "text",
        Ty::Int(..) => "int",
        Ty::Number => "number",
        Ty::Bool => "bool",
        Ty::Open => "open",
        Ty::Secret => "secret",
        Ty::Cells => "cells",
        Ty::Cases(_) => "group",
        Ty::Changed(_) => "record",
        Ty::Shown(over) => kind(over),
        Ty::Use(_) => "use",
        Ty::Choice(_) => "choice",
        Ty::List(_) => "list",
        Ty::Map(_) => "map",
        Ty::Record(_) => "record",
        Ty::Union(_) => "one_of",
        Ty::Named { over, .. } => kind(over),
        Ty::Later(_) => "later",
    }
}
const fn real(n: Num, open: f64) -> f64 {
    match n {
        Num::Int(i) => i as f64,
        Num::Real(f) => f,
        Num::Open => open,
    }
}

struct Audit<const N: usize> {
    past: &'static Past,
    /// Found again.
    seen: [bool; N],
    /// A `was` names it, wherever that field stands in the struct.
    claimed: [bool; N],
    claims: bool,
}
pub const fn audit<const N: usize>(ty: &Ty, past: &'static Past, dropped: &'static [&'static str]) {
    let mut a = Audit {
        past,
        seen: [false; N],
        claimed: [false; N],
        claims: true,
    };
    a.ty(ty, P::NEW, P::NEW, 0, dropped, "");
    a.claims = false;
    a.ty(ty, P::NEW, P::NEW, 0, dropped, "");
    let mut i = 0;
    while i < dropped.len() {
        if a.find(&P::NEW.add(dropped[i])).is_none() && !spent(past, dropped[i], "") {
            stop(&[
                "`dropped(\"",
                dropped[i],
                "\")`: the last edition has no such place",
            ])
        }
        i += 1
    }
    let mut i = 0;
    while i < past.last.len() {
        let row = &past.last[i];
        if !a.seen[i] && !same(row.kind, "group") && !covered(row.at, dropped) {
            stop(&[
                "stored values at `",
                row.at,
                "` have no place in this type. ",
                "Renamed or moved? Write `was = \"",
                row.at,
                "\"` on the field that has them now. ",
                "Gone? Write `dropped(\"",
                row.at,
                "\")` on the type.",
            ])
        }
        i += 1
    }
}
/// Exactly one key below the first `n` bytes.
const fn child(at: &P, n: usize) -> bool {
    let mut i = n + 1;
    while i < at.n {
        if at.b[i] == b'/' {
            return false;
        }
        i += 1
    }
    at.n > n + 1
}
const fn covered(at: &str, dropped: &[&str]) -> bool {
    let (p, mut i) = (P::NEW.add(at), 0);
    while i < dropped.len() {
        if p.under(dropped[i]) {
            return true;
        }
        i += 1
    }
    false
}
const fn spent(past: &Past, from: &str, to: &str) -> bool {
    let mut i = 0;
    while i < past.spent.len() {
        if same(past.spent[i].0, from) && same(past.spent[i].1, to) {
            return true;
        }
        i += 1
    }
    false
}
impl<const N: usize> Audit<N> {
    const fn find(&self, at: &P) -> Option<usize> {
        let mut i = 0;
        while i < self.past.last.len() {
            if at.is(self.past.last[i].at) {
                return Some(i);
            }
            i += 1
        }
        None
    }
    const fn cover(&mut self, at: &P) {
        let mut i = 0;
        while i < self.past.last.len() {
            if P::NEW.add(self.past.last[i].at).under(at.text()) {
                self.seen[i] = true
            }
            i += 1
        }
    }
    /// `now` and `old`: the same place in the type and in the edition; `scope`: how much of `old`
    /// belongs to the nearest row, alternative or root, where a `was` begins.
    const fn ty(&mut self, ty: &Ty, now: P, old: P, scope: usize, drops: &[&str], breaks: &str) {
        match ty {
            Ty::Named { over, .. } => self.ty(over, now, old, scope, drops, breaks),
            // A form that comes back to itself, and forms made from others, are left to `plan`.
            Ty::Later(_) | Ty::Changed(_) | Ty::Shown(_) => self.cover(&old),
            Ty::List(i) | Ty::Map(i) => {
                let (n, o) = (now.key("*"), old.key("*"));
                if let Some(row) = self.find(&o) {
                    self.kind(row, i, &n, breaks);
                    self.ty(i, n, o, o.n, drops, breaks)
                }
            }
            Ty::Record(t) => {
                let mut i = 0;
                while i < t.rows.len() {
                    self.row(&t.rows[i], now, old, scope, drops);
                    i += 1
                }
            }
            Ty::Cases(a) => {
                let mut i = 0;
                while i < a.arms.len() {
                    if let Some(Ty::Record(t)) = &a.arms[i].of {
                        let mut j = 0;
                        while j < t.rows.len() {
                            // The same question in two alternatives is one place.
                            let (r, mut k, mut twice) = (&t.rows[j], 0, false);
                            while k < i {
                                if let Some(of) = &a.arms[k].of
                                    && let Some(other) = found(r.key, of)
                                {
                                    twice = true;
                                    if !same(other.was, r.was) {
                                        stop(&[
                                            "`",
                                            r.rust,
                                            "` stands in two alternatives: write the same `was` on both",
                                        ])
                                    }
                                }
                                k += 1
                            }
                            if !twice {
                                self.row(r, now, old, scope, drops)
                            }
                            j += 1
                        }
                    }
                    i += 1
                }
            }
            Ty::Union(a) => {
                let mut i = 0;
                while i < a.arms.len() {
                    let arm = &a.arms[i];
                    let o = old.key(if arm.was.is_empty() { arm.key } else { arm.was });
                    let (n, o) = (
                        now.key(arm.key),
                        if self.find(&o).is_some() {
                            o
                        } else {
                            old.key(arm.key)
                        },
                    );
                    if let Some(row) = self.find(&o) {
                        self.seen[row] = true;
                        if let Some(of) = &arm.of {
                            self.ty(of, n, o, o.n, drops, breaks)
                        }
                    }
                    i += 1
                }
                if !breaks.is_empty() {
                    return self.cover(&old);
                }
                let mut i = 0;
                while i < self.past.last.len() && !self.claims {
                    let at = P::NEW.add(self.past.last[i].at);
                    if !self.seen[i] && at.under(old.text()) && child(&at, old.n) {
                        stop(&[
                            "`",
                            now.text(),
                            "` has no alternative for `",
                            at.text(),
                            "` of its last edition. ",
                            "Renamed? `was = \"..\"` on the variant. Gone? `breaks = \"why\"` on the field.",
                        ])
                    }
                    i += 1
                }
            }
            _ => {}
        }
    }
    const fn row(&mut self, r: &Row, now: P, old: P, scope: usize, drops: &[&str]) {
        if r.rest {
            return;
        }
        if r.flat {
            return self.ty(&r.ty, now, old, scope, drops, "");
        }
        let now = now.key(r.key);
        let mut at = old.key(r.key);
        let moved =
            !r.was.is_empty() && !spent(self.past, old.cut(scope).add(r.was).text(), now.text());
        if moved {
            at = old.cut(scope).add(r.was);
            let Some(i) = self.find(&at) else {
                stop(&[
                    "`was = \"",
                    r.was,
                    "\"` on `",
                    r.rust,
                    "`: the last edition has no place `",
                    at.text(),
                    "`",
                ])
            };
            if self.claims {
                if self.claimed[i] {
                    stop(&["two fields say that they were `", at.text(), "`"])
                }
                self.claimed[i] = true
            }
        }
        let group = matches!(r.ty, Ty::Record(_) | Ty::Cases(_))
            && matches!(r.absent, Absence::Must)
            && r.when.is_none();
        let inner = if group { scope } else { at.n };
        let found = match self.find(&at) {
            Some(i) if moved || (!self.claimed[i] && !covered(at.text(), drops)) => Some(i),
            _ => None,
        };
        if self.claims {
            // The first round only collects the claims.
            if found.is_some() || group {
                self.ty(&r.ty, now, at, inner, drops, r.breaks)
            }
            return;
        }
        let must = matches!(r.absent, Absence::Must);
        let Some(i) = found else {
            if group {
                self.ty(&r.ty, now, at, scope, drops, r.breaks)
            } else if r.follow {
                stop(&[
                    "`",
                    now.text(),
                    "` is new: it has no old meaning that `follow` could change",
                ])
            } else if must && r.breaks.is_empty() {
                stop(&[
                    "`",
                    now.text(),
                    "` is new and must be answered, but nobody has asked the stored nodes. ",
                    "Say what they mean: `absent = ..`. Or that they stop: `breaks = \"why\"`.",
                ])
            }
            return;
        };
        let was = &self.past.last[i];
        if same(was.kind, "secret") && !same(kind(&r.ty), "secret") {
            stop(&[
                "`",
                now.text(),
                "` was a secret. No word makes it readable: write `dropped(\"",
                at.text(),
                "\")` on the type and ask anew under another name",
            ])
        }
        if !r.table.is_empty() {
            return self.cover(&at);
        }
        self.kind(i, &r.ty, &now, r.breaks);
        if same(kind(&r.ty), "open") {
            let mut j = 0;
            while j < self.past.last.len() {
                let row = &self.past.last[j];
                if P::NEW.add(row.at).under(at.text())
                    && (same(row.kind, "secret") || same(row.kind, "use"))
                {
                    stop(&[
                        "`",
                        now.text(),
                        "` is open data now, and `",
                        row.at,
                        "` was a ",
                        row.kind,
                        ": it would show. Ask anew under another name",
                    ])
                }
                j += 1
            }
            self.cover(&at)
        }
        if group
            && same(was.kind, "record")
            && !matches!(was.absent, Was::Nothing)
            && r.breaks.is_empty()
        {
            stop(&[
                "`",
                now.text(),
                "` was a record of its own and is only a group now: `breaks = \"why\"`",
            ])
        }
        if must && matches!(was.absent, Was::Nothing) && r.breaks.is_empty() {
            stop(&[
                "`",
                now.text(),
                "` could be left out and must be answered now: `absent = ..` or `breaks = \"why\"`",
            ])
        }
        // `u32` that becomes `u8` is a tighter limit too.
        let (mut low, mut high) = match r.ty {
            Ty::Int(min, max) if same(was.kind, "int") => (Num::Int(min), Num::Int(max)),
            _ => (Num::Open, Num::Open),
        };
        let mut j = 0;
        let number = matches!(kind(&r.ty).as_bytes(), b"int" | b"number");
        while number && j < r.limits.len() {
            if let (Args::MinMax(min, max), true) =
                (r.limits[j].args, same(r.limits[j].id, "range"))
            {
                if !matches!(min, Num::Open) {
                    low = min
                }
                if !matches!(max, Num::Open) {
                    high = max
                }
            }
            j += 1
        }
        {
            {
                let (min, max) = (low, high);
                let (inf, neg) = (f64::INFINITY, f64::NEG_INFINITY);
                let tighter =
                    real(min, neg) > real(was.min, neg) || real(max, inf) < real(was.max, inf);
                if tighter && r.breaks.is_empty() {
                    stop(&[
                        "`",
                        now.text(),
                        "` has a tighter limit than its last edition: stored values can fall out. ",
                        "Say it to their owners: `breaks = \"why\"`",
                    ])
                }
            }
        }
        self.ty(&r.ty, now, at, inner, drops, r.breaks)
    }
    const fn kind(&mut self, i: usize, ty: &Ty, now: &P, breaks: &str) {
        let was = &self.past.last[i];
        self.seen[i] = true;
        let k = kind(ty);
        if same(k, "later") || (same(was.kind, "group") && same(k, "record")) {
            return;
        }
        // Everything is open data, a whole number is a number, an option is a text.
        let wider = match k.as_bytes() {
            b"open" => !same(was.kind, "use") && !same(was.kind, "group"),
            b"number" => same(was.kind, "int"),
            b"text" => same(was.kind, "choice"),
            b"secret" => same(was.kind, "text"),
            _ => false,
        };
        if !same(k, was.kind) && !wider && breaks.is_empty() {
            stop(&[
                "`",
                now.text(),
                "` was `",
                was.kind,
                "` and is `",
                k,
                "`: say `was(..)` with a table, or `breaks = \"why\"`",
            ])
        }
        if let Ty::Choice(opts) = ty {
            let mut i = 0;
            while i < opts.len() {
                if !opts[i].was.is_empty()
                    && !in_list(opts[i].was, was.options)
                    && !in_list(opts[i].key, was.options)
                {
                    stop(&[
                        "`was = \"",
                        opts[i].was,
                        "\"`: `",
                        now.text(),
                        "` had no such option",
                    ])
                }
                i += 1
            }
            let mut i = 0;
            while i < was.options.len() {
                let (o, mut j, mut ok) = (was.options[i], 0, false);
                while j < opts.len() {
                    ok = ok || same(opts[j].key, o) || same(opts[j].was, o);
                    j += 1
                }
                if !ok && breaks.is_empty() {
                    stop(&[
                        "`",
                        now.text(),
                        "` has no option `",
                        o,
                        "` any more. Renamed? `was = \"",
                        o,
                        "\"` on the variant. Gone? `breaks = \"why\"` on the field.",
                    ])
                }
                i += 1
            }
        }
    }
}
const fn in_list(s: &str, all: &[&str]) -> bool {
    let mut i = 0;
    while i < all.len() {
        if same(all[i], s) {
            return true;
        }
        i += 1
    }
    false
}
const fn known(name: &str, ty: &Ty) -> bool {
    match ty {
        Ty::Record(t) => {
            let mut i = 0;
            while i < t.rows.len() {
                if if t.rows[i].flat {
                    known(name, &t.rows[i].ty)
                } else {
                    same(t.rows[i].key, name) && !t.rows[i].rest
                } {
                    return true;
                }
                i += 1
            }
            false
        }
        _ => false,
    }
}
const fn found<'t>(key: &str, ty: &'t Ty) -> Option<&'t Row> {
    if let Ty::Record(t) = ty {
        let mut i = 0;
        while i < t.rows.len() {
            if same(t.rows[i].key, key) {
                return Some(&t.rows[i]);
            }
            i += 1
        }
    }
    None
}
/// A key that stands in both asks the same kind of answer; `lower` compares the rest.
const fn alike(own: &str, a: &Ty, b: &Ty) {
    if let Ty::Record(t) = b {
        let mut i = 0;
        while i < t.rows.len() {
            let r = &t.rows[i];
            if let Some(o) = found(r.key, a)
                && !same(kind(&o.ty), kind(&r.ty))
            {
                stop(&[
                    "the key `",
                    r.key,
                    "` of `",
                    own,
                    "` asks for two kinds of answers in two alternatives",
                ])
            }
            i += 1
        }
    }
}
/// Each key of `b` is new in `a`.
const fn apart(own: &str, a: &Ty, b: &Ty) {
    if let Ty::Record(t) = b {
        let mut i = 0;
        while i < t.rows.len() {
            let r = &t.rows[i];
            if r.flat {
                apart(own, a, &r.ty)
            } else if !r.rest && known(r.key, a) {
                stop(&[
                    "the key `",
                    r.key,
                    "` of `",
                    own,
                    "` is taken: two answers cannot stand at one place",
                ])
            }
            i += 1
        }
    }
}
/// What one struct must fulfil by itself: `flat` is a struct and brings no taken key, `rest` stands
/// at the end of its own level, every alternative of a computed enum is named once.
pub const fn whole(t: &Table) {
    let mut i = 0;
    while i < t.rows.len() {
        let r = &t.rows[i];
        if r.flat {
            if !matches!(r.ty, Ty::Record(_)) {
                stop(&["`", r.rust, "`: `flat` is for a struct"])
            }
            let mut j = 0;
            while j < t.rows.len() {
                let o = &t.rows[j];
                if j != i && !(o.flat && j > i) {
                    if o.flat {
                        apart(r.rust, &o.ty, &r.ty)
                    } else if known(o.key, &r.ty) {
                        stop(&[
                            "the key `",
                            o.key,
                            "` of `",
                            o.rust,
                            "` stands in the flat `",
                            r.rust,
                            "` too: two answers cannot stand at one place",
                        ])
                    }
                }
                j += 1
            }
            if let Ty::Record(inner) = r.ty {
                let mut j = 0;
                while j < inner.rows.len() {
                    if inner.rows[j].rest {
                        stop(&["`", r.rust, "`: a struct with `rest` cannot be `flat`"])
                    }
                    j += 1
                }
            }
        }
        if r.rest && !matches!(kind(&r.ty).as_bytes(), b"map") {
            stop(&["`", r.rust, "`: `rest` is for a `BTreeMap<String, Value>`"])
        }
        if let Ty::Cases(a) = r.ty {
            cases(r.rust, a, r.cases)
        } else if !r.cases.is_empty() {
            stop(&[
                "`",
                r.rust,
                "`: `case(..)` is for an enum with `#[form(computed)]`",
            ])
        }
        i += 1
    }
}
const fn cases(rust: &str, a: &Arms, cases: &[(&str, Option<C>)]) {
    let mut i = 0;
    while i < a.arms.len() {
        let (mut j, mut n) = (0, 0);
        while j < cases.len() {
            if same(cases[j].0, a.arms[i].key) {
                n += 1;
                if cases[j].1.is_none() && j + 1 < cases.len() {
                    stop(&["`", rust, "`: `otherwise` is the last case"])
                }
            }
            j += 1
        }
        if n != 1 {
            stop(&[
                "`",
                rust,
                "`: say once when `",
                a.arms[i].key,
                "` is asked: `case(..: when(..), ..: otherwise)`",
            ])
        }
        if let Some(of) = &a.arms[i].of {
            if let Ty::Record(t) = of {
                let mut k = 0;
                while k < t.rows.len() {
                    let r = &t.rows[k];
                    if r.flat || r.rest {
                        stop(&["`", rust, "`: a computed alternative has plain fields only"])
                    }
                    k += 1
                }
            }
            let mut k = 0;
            while k < i {
                if let Some(other) = &a.arms[k].of {
                    alike(rust, other, of)
                }
                k += 1
            }
        }
        i += 1
    }
    if cases.len() == 0 || cases[cases.len() - 1].1.is_some() {
        stop(&[
            "`",
            rust,
            "`: the last case is `otherwise`, so that one always holds",
        ])
    }
}
/// `when = ..` on a type that cannot be absent, a limit on a type without a size.
pub const fn sound(rust: &str, ty: &Ty, limits: &[Limit], absent: Absence) {
    // The limits of a `Patch` are for what it sets.
    if let Ty::Union(a) = ty
        && same(a.name, PATCH)
    {
        let mut i = 0;
        while i < a.arms.len() {
            if let Some(of) = &a.arms[i].of {
                sound(rust, of, limits, Absence::Must)
            }
            i += 1
        }
        return;
    }
    let mut i = 0;
    while i < limits.len() {
        let (l, k) = (&limits[i], kind(ty));
        if same(l.id, "range") && !same(k, "int") && !same(k, "number") {
            stop(&[
                "`",
                rust,
                "` is `",
                k,
                "`, and `limit` is for numbers; `length` is for texts and lists",
            ])
        }
        if (same(l.id, "empty") || same(l.id, "max_bytes")) && !same(k, "text") && !same(k, "secret")
            || same(l.id, "format") && !same(k, "text")
        {
            stop(&["`", rust, "` is `", k, "`, and `", l.id, "` is for texts"])
        }
        if same(l.id, "length") && !same(k, "text") && !same(k, "list") && !same(k, "secret") {
            stop(&[
                "`",
                rust,
                "` is `",
                k,
                "`, and `length` is for texts and lists",
            ])
        }
        if let (Args::MinMax(min, max), Absence::Means(lit, _)) = (l.args, absent) {
            let (min, max) = (real(min, f64::NEG_INFINITY), real(max, f64::INFINITY));
            match lit {
                Lit::Int(n) if (n as f64) < min || n as f64 > max => stop(&[
                    "what `",
                    rust,
                    "` means when it is absent is outside of its own limit",
                ]),
                Lit::Empty if min > 0.0 => stop(&[
                    "`",
                    rust,
                    "` means `[]` when it is absent, and its own limit refuses that: add `must`",
                ]),
                _ => {}
            }
        }
        i += 1
    }
}
