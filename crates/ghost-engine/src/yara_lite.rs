//! YARA-lite: a self-contained compiler & matcher for a practical subset of the YARA rule language.
//!
//! Supported syntax:
//! - `import "..."` lines (accepted & ignored; rules using module functions fail to compile individually)
//! - `private` / `global` rule modifiers, tags (`rule X : tag1 tag2`), `meta:` section
//! - Text strings with `nocase`, `wide`, `ascii`, `fullword`, `xor`, `xor(a-b)`, `base64`, `base64wide`
//! - Hex strings with `??`, nibble wildcards (`4?`), jumps (`[4]`, `[2-8]`, `[3-]`) and alternations (`(AA|BB)`)
//! - Regular expressions `/.../is` with `nocase` / `fullword`
//! - Conditions: `and`/`or`/`not`, parentheses, `true`/`false`, `$a`, `#a`, `@a[n]`, `$a at N`,
//!   `$a in (A..B)`, `all|any|none|N|N% of them|($a, $b*)`, `filesize`, `KB`/`MB` suffixes,
//!   `uint8/16/32(be)` & `int8/16/32(be)` reads, `+`/`-` arithmetic, comparisons, references to earlier rules.
//!
//! Compilation is lenient per rule: a broken rule is reported and skipped without discarding the rest.

use aho_corasick::AhoCorasick;
use regex::bytes::{Regex, RegexBuilder};
use std::collections::HashMap;
use std::path::Path;

const MAX_MATCHES_PER_STRING: usize = 1_000;
const MAX_REGEX_SIZE: usize = 8 * 1024 * 1024;

/// Built-in GHOST DEFENDER rule packs, embedded so detection works without any config on disk.
/// They are XOR-masked by `build.rs` so our own binary carries no plaintext malware indicators.
const BUILTIN_RULE_PACKS: &[(&str, &[u8])] = &[
    ("ghost_core.yar", include_bytes!(concat!(env!("OUT_DIR"), "/ghost_core.yar.bin"))),
    ("ghost_scripts.yar", include_bytes!(concat!(env!("OUT_DIR"), "/ghost_scripts.yar.bin"))),
    ("ghost_hacktools.yar", include_bytes!(concat!(env!("OUT_DIR"), "/ghost_hacktools.yar.bin"))),
];

/// Must stay in sync with `mask_byte` in `build.rs`.
fn mask_byte(i: usize) -> u8 {
    (i.wrapping_mul(131).wrapping_add(0x5D) ^ (i >> 7)) as u8
}

fn unmask_pack(masked: &[u8]) -> String {
    let plain: Vec<u8> = masked.iter().enumerate().map(|(i, b)| b ^ mask_byte(i)).collect();
    String::from_utf8_lossy(&plain).into_owned()
}

// ───────────────────────────── Public API types ─────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleCompileError {
    pub origin: String,
    pub rule: Option<String>,
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for RuleCompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.rule {
            Some(r) => write!(f, "{}:{}: rule '{}': {}", self.origin, self.line, r, self.message),
            None => write!(f, "{}:{}: {}", self.origin, self.line, self.message),
        }
    }
}

#[derive(Debug, Clone)]
pub struct StringHit {
    pub id: String,
    pub offset: usize,
    /// Printable preview of up to 32 matched bytes (non-printables shown as `.`).
    pub preview: String,
}

#[derive(Debug, Clone)]
pub struct PatternMatch {
    pub rule: String,
    pub tags: Vec<String>,
    pub meta: HashMap<String, String>,
    /// First hit of each matched string (bounded), for analyst context.
    pub strings: Vec<StringHit>,
}

impl PatternMatch {
    pub fn meta_str(&self, key: &str) -> Option<&str> {
        self.meta.get(key).map(|s| s.as_str())
    }
}

// ───────────────────────────── Lexer ─────────────────────────────

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    StrId(String),
    CountId(String),
    OffsetId(String),
    Text(Vec<u8>),
    Hex(String),
    Regex(String, String),
    Int(i64),
    Punct(&'static str),
}

#[derive(Debug, Clone)]
struct Token {
    tok: Tok,
    line: usize,
}

fn lex(src: &str) -> Result<Vec<Token>, (usize, String)> {
    let b = src.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out: Vec<Token> = Vec::new();

    let prev_is_assign = |out: &Vec<Token>| matches!(out.last(), Some(Token { tok: Tok::Punct("="), .. }));

    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Comments
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                if b[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            if i + 1 >= b.len() {
                return Err((line, "unterminated block comment".into()));
            }
            i += 2;
            continue;
        }
        // Hex string / regex are only valid right after `=` in the strings section.
        if c == b'{' && prev_is_assign(&out) {
            let start_line = line;
            let start = i + 1;
            i += 1;
            while i < b.len() && b[i] != b'}' {
                if b[i] == b'\n' {
                    line += 1;
                }
                i += 1;
            }
            if i >= b.len() {
                return Err((start_line, "unterminated hex string".into()));
            }
            out.push(Token { tok: Tok::Hex(src[start..i].to_string()), line: start_line });
            i += 1;
            continue;
        }
        if c == b'/' && prev_is_assign(&out) {
            let start_line = line;
            i += 1;
            let mut pat = Vec::new();
            while i < b.len() && b[i] != b'/' {
                if b[i] == b'\n' {
                    return Err((start_line, "unterminated regular expression".into()));
                }
                if b[i] == b'\\' && i + 1 < b.len() {
                    if b[i + 1] == b'/' {
                        pat.push(b'/');
                    } else {
                        pat.push(b'\\');
                        pat.push(b[i + 1]);
                    }
                    i += 2;
                    continue;
                }
                pat.push(b[i]);
                i += 1;
            }
            if i >= b.len() {
                return Err((start_line, "unterminated regular expression".into()));
            }
            i += 1;
            let fstart = i;
            while i < b.len() && b[i].is_ascii_alphabetic() {
                i += 1;
            }
            out.push(Token {
                tok: Tok::Regex(String::from_utf8_lossy(&pat).into_owned(), src[fstart..i].to_string()),
                line: start_line,
            });
            continue;
        }
        if c == b'"' {
            let start_line = line;
            i += 1;
            let mut s = Vec::new();
            loop {
                if i >= b.len() || b[i] == b'\n' {
                    return Err((start_line, "unterminated text string".into()));
                }
                match b[i] {
                    b'"' => {
                        i += 1;
                        break;
                    }
                    b'\\' if i + 1 < b.len() => {
                        let e = b[i + 1];
                        i += 2;
                        match e {
                            b'n' => s.push(b'\n'),
                            b'r' => s.push(b'\r'),
                            b't' => s.push(b'\t'),
                            b'\\' => s.push(b'\\'),
                            b'"' => s.push(b'"'),
                            b'x' if i + 1 < b.len() => {
                                let hx = std::str::from_utf8(&b[i..i + 2]).unwrap_or("");
                                let v = u8::from_str_radix(hx, 16)
                                    .map_err(|_| (line, format!("invalid escape \\x{}", hx)))?;
                                s.push(v);
                                i += 2;
                            }
                            other => return Err((line, format!("invalid escape \\{}", other as char))),
                        }
                    }
                    other => {
                        s.push(other);
                        i += 1;
                    }
                }
            }
            out.push(Token { tok: Tok::Text(s), line: start_line });
            continue;
        }
        if c == b'$' || c == b'#' || c == b'@' {
            i += 1;
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            if c == b'$' && i < b.len() && b[i] == b'*' {
                i += 1;
            }
            let name = format!("${}", &src[start..i]);
            let tok = match c {
                b'$' => Tok::StrId(name),
                b'#' => Tok::CountId(name),
                _ => Tok::OffsetId(name),
            };
            out.push(Token { tok, line });
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            let value = if c == b'0' && i + 1 < b.len() && (b[i + 1] == b'x' || b[i + 1] == b'X') {
                i += 2;
                let hs = i;
                while i < b.len() && b[i].is_ascii_hexdigit() {
                    i += 1;
                }
                i64::from_str_radix(&src[hs..i], 16).map_err(|_| (line, "invalid hex integer".to_string()))?
            } else {
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                src[start..i].parse::<i64>().map_err(|_| (line, "invalid integer".to_string()))?
            };
            let value = if src[i..].starts_with("KB") {
                i += 2;
                value.saturating_mul(1024)
            } else if src[i..].starts_with("MB") {
                i += 2;
                value.saturating_mul(1024 * 1024)
            } else {
                value
            };
            out.push(Token { tok: Tok::Int(value), line });
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') {
                // Stop before a `..` range operator glued to an identifier.
                if b[i] == b'.' && i + 1 < b.len() && b[i + 1] == b'.' {
                    break;
                }
                i += 1;
            }
            out.push(Token { tok: Tok::Ident(src[start..i].to_string()), line });
            continue;
        }
        const PUNCTS: &[&str] = &[
            "==", "!=", "<=", ">=", "..", "{", "}", "(", ")", "[", "]", ":", ",", "=", "<", ">", "+", "-", "%",
        ];
        let rest = &src[i..];
        if let Some(p) = PUNCTS.iter().find(|p| rest.starts_with(**p)) {
            out.push(Token { tok: Tok::Punct(p), line });
            i += p.len();
            continue;
        }
        return Err((line, format!("unexpected character '{}'", c as char)));
    }
    Ok(out)
}

// ───────────────────────────── AST ─────────────────────────────

#[derive(Debug, Clone, Copy)]
enum Quant {
    All,
    Any,
    None,
    N(i64),
    Percent(i64),
}

#[derive(Debug, Clone, Copy)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
enum Expr {
    Const(i64),
    Filesize,
    StrMatch(usize),
    StrAt(usize, Box<Expr>),
    StrIn(usize, Box<Expr>, Box<Expr>),
    StrCount(usize),
    StrOffset(usize, Box<Expr>),
    ReadInt { width: usize, big_endian: bool, signed: bool, at: Box<Expr> },
    Of(Quant, Vec<usize>),
    RuleRef(usize),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Cmp(CmpOp, Box<Expr>, Box<Expr>),
    Add(Box<Expr>, Box<Expr>),
    Sub(Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone)]
struct LiteralVariant {
    bytes: Vec<u8>,
    nocase: bool,
    wide: bool,
}

#[derive(Debug)]
struct CompiledString {
    id: String,
    fullword: bool,
    literals: Vec<LiteralVariant>,
    regex: Option<Regex>,
}

#[derive(Debug)]
struct CompiledRule {
    name: String,
    tags: Vec<String>,
    meta: HashMap<String, String>,
    private: bool,
    global: bool,
    strings: Vec<CompiledString>,
    condition: Expr,
}

// ───────────────────────────── Parser ─────────────────────────────

type PResult<T> = Result<T, (usize, String)>;

struct RuleParser<'a> {
    toks: &'a [Token],
    pos: usize,
    known_rules: &'a HashMap<String, usize>,
    string_ids: Vec<String>,
}

impl<'a> RuleParser<'a> {
    fn line(&self) -> usize {
        self.toks
            .get(self.pos)
            .or_else(|| self.toks.last())
            .map(|t| t.line)
            .unwrap_or(0)
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|t| &t.tok)
    }

    fn next(&mut self) -> PResult<Tok> {
        let t = self
            .toks
            .get(self.pos)
            .map(|t| t.tok.clone())
            .ok_or_else(|| (self.line(), "unexpected end of rule".to_string()))?;
        self.pos += 1;
        Ok(t)
    }

    fn is_kw(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Tok::Ident(s)) if s == kw)
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.is_kw(kw) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn is_punct(&self, p: &str) -> bool {
        matches!(self.peek(), Some(Tok::Punct(x)) if *x == p)
    }

    fn eat_punct(&mut self, p: &str) -> bool {
        if self.is_punct(p) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect_punct(&mut self, p: &str) -> PResult<()> {
        if self.eat_punct(p) {
            Ok(())
        } else {
            Err((self.line(), format!("expected '{}', found {:?}", p, self.peek())))
        }
    }

    fn expect_ident(&mut self) -> PResult<String> {
        match self.next()? {
            Tok::Ident(s) => Ok(s),
            other => Err((self.line(), format!("expected identifier, found {:?}", other))),
        }
    }

    fn string_index(&self, name: &str) -> PResult<usize> {
        if name == "$" {
            return Err((self.line(), "anonymous string '$' is only valid inside for-loops".into()));
        }
        self.string_ids
            .iter()
            .position(|s| s == name)
            .ok_or_else(|| (self.line(), format!("undefined string identifier {}", name)))
    }

    fn parse_rule(&mut self) -> PResult<(CompiledRule, String)> {
        let mut private = false;
        let mut global = false;
        loop {
            if self.eat_kw("private") {
                private = true;
            } else if self.eat_kw("global") {
                global = true;
            } else {
                break;
            }
        }
        if !self.eat_kw("rule") {
            return Err((self.line(), "expected 'rule'".into()));
        }
        let name = self.expect_ident()?;
        let rule_result = self.parse_rule_body(&name, private, global);
        rule_result.map(|r| (r, name.clone())).map_err(|(l, m)| (l, format!("{}\u{0}{}", name, m)))
    }

    fn parse_rule_body(&mut self, name: &str, private: bool, global: bool) -> PResult<CompiledRule> {
        let mut tags = Vec::new();
        if self.eat_punct(":") {
            while let Some(Tok::Ident(t)) = self.peek() {
                tags.push(t.clone());
                self.pos += 1;
            }
        }
        self.expect_punct("{")?;

        let mut meta = HashMap::new();
        let mut strings = Vec::new();

        if self.eat_kw("meta") {
            self.expect_punct(":")?;
            while let Some(Tok::Ident(k)) = self.peek().cloned() {
                if k == "strings" || k == "condition" {
                    break;
                }
                self.pos += 1;
                self.expect_punct("=")?;
                let v = match self.next()? {
                    Tok::Text(t) => String::from_utf8_lossy(&t).into_owned(),
                    Tok::Int(n) => n.to_string(),
                    Tok::Punct("-") => match self.next()? {
                        Tok::Int(n) => (-n).to_string(),
                        other => return Err((self.line(), format!("invalid meta value {:?}", other))),
                    },
                    Tok::Ident(b) if b == "true" || b == "false" => b,
                    other => return Err((self.line(), format!("invalid meta value {:?}", other))),
                };
                meta.insert(k, v);
            }
        }

        if self.eat_kw("strings") {
            self.expect_punct(":")?;
            while let Some(Tok::StrId(id)) = self.peek().cloned() {
                self.pos += 1;
                if id.ends_with('*') {
                    return Err((self.line(), format!("invalid string identifier {}", id)));
                }
                if id != "$" && self.string_ids.contains(&id) {
                    return Err((self.line(), format!("duplicated string identifier {}", id)));
                }
                self.expect_punct("=")?;
                let compiled = self.parse_string_def(&id)?;
                self.string_ids.push(id);
                strings.push(compiled);
            }
        }

        if !self.eat_kw("condition") {
            return Err((self.line(), "missing 'condition' section".into()));
        }
        self.expect_punct(":")?;
        let condition = self.parse_expr()?;
        self.expect_punct("}")?;
        if self.pos != self.toks.len() {
            return Err((self.line(), "unexpected tokens after rule end".into()));
        }

        Ok(CompiledRule {
            name: name.to_string(),
            tags,
            meta,
            private,
            global,
            strings,
            condition,
        })
    }

    fn parse_modifiers(&mut self) -> PResult<Modifiers> {
        let mut m = Modifiers::default();
        loop {
            let Some(Tok::Ident(k)) = self.peek().cloned() else { break };
            match k.as_str() {
                "nocase" => m.nocase = true,
                "wide" => m.wide = true,
                "ascii" => m.ascii = true,
                "fullword" => m.fullword = true,
                "private" => {}
                "base64" => m.base64 = true,
                "base64wide" => m.base64wide = true,
                "xor" => {
                    self.pos += 1;
                    let mut range = (0u8, 255u8);
                    if self.eat_punct("(") {
                        let lo = self.parse_byte_lit()?;
                        let hi = if self.eat_punct("-") { self.parse_byte_lit()? } else { lo };
                        if lo > hi {
                            return Err((self.line(), "invalid xor range".into()));
                        }
                        range = (lo, hi);
                        self.expect_punct(")")?;
                    }
                    m.xor = Some(range);
                    continue;
                }
                _ => break,
            }
            self.pos += 1;
        }
        Ok(m)
    }

    fn parse_byte_lit(&mut self) -> PResult<u8> {
        match self.next()? {
            Tok::Int(n) if (0..=255).contains(&n) => Ok(n as u8),
            other => Err((self.line(), format!("expected byte value 0-255, found {:?}", other))),
        }
    }

    fn parse_string_def(&mut self, id: &str) -> PResult<CompiledString> {
        let line = self.line();
        match self.next()? {
            Tok::Text(text) => {
                if text.is_empty() {
                    return Err((line, format!("empty string {}", id)));
                }
                let m = self.parse_modifiers()?;
                if m.nocase && m.xor.is_some() {
                    return Err((line, "'nocase' cannot be combined with 'xor'".into()));
                }
                if (m.base64 || m.base64wide) && (m.nocase || m.xor.is_some() || m.fullword) {
                    return Err((line, "'base64' cannot be combined with nocase/xor/fullword".into()));
                }
                Ok(CompiledString {
                    id: id.to_string(),
                    fullword: m.fullword,
                    literals: text_variants(&text, &m),
                    regex: None,
                })
            }
            Tok::Hex(body) => {
                let (literal, pattern) = compile_hex(&body).map_err(|e| (line, format!("{}: {}", id, e)))?;
                if let Some(Tok::Ident(k)) = self.peek() {
                    if matches!(k.as_str(), "nocase" | "wide" | "ascii" | "fullword" | "xor" | "base64" | "base64wide") {
                        return Err((line, format!("modifier '{}' is not valid for hex strings", k)));
                    }
                }
                match literal {
                    Some(bytes) => Ok(CompiledString {
                        id: id.to_string(),
                        fullword: false,
                        literals: vec![LiteralVariant { bytes, nocase: false, wide: false }],
                        regex: None,
                    }),
                    None => Ok(CompiledString {
                        id: id.to_string(),
                        fullword: false,
                        literals: Vec::new(),
                        regex: Some(build_regex(&pattern, false, true).map_err(|e| (line, e))?),
                    }),
                }
            }
            Tok::Regex(pat, flags) => {
                let m = self.parse_modifiers()?;
                if m.wide || m.xor.is_some() || m.base64 || m.base64wide {
                    return Err((line, "only 'nocase', 'ascii' and 'fullword' are supported on regexes".into()));
                }
                let nocase = m.nocase || flags.contains('i');
                let dotall = flags.contains('s');
                let pattern = if m.fullword { format!(r"\b(?:{})\b", pat) } else { pat };
                Ok(CompiledString {
                    id: id.to_string(),
                    fullword: false,
                    literals: Vec::new(),
                    regex: Some(build_regex(&pattern, nocase, dotall).map_err(|e| (line, e))?),
                })
            }
            other => Err((line, format!("expected text, hex or regex string for {}, found {:?}", id, other))),
        }
    }

    // expr := and ("or" and)*
    fn parse_expr(&mut self) -> PResult<Expr> {
        let mut l = self.parse_and()?;
        while self.eat_kw("or") {
            let r = self.parse_and()?;
            l = Expr::Or(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn parse_and(&mut self) -> PResult<Expr> {
        let mut l = self.parse_not()?;
        while self.eat_kw("and") {
            let r = self.parse_not()?;
            l = Expr::And(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn parse_not(&mut self) -> PResult<Expr> {
        if self.eat_kw("not") {
            return Ok(Expr::Not(Box::new(self.parse_not()?)));
        }
        self.parse_cmp()
    }

    fn parse_cmp(&mut self) -> PResult<Expr> {
        let l = self.parse_add()?;
        let op = match self.peek() {
            Some(Tok::Punct("==")) => CmpOp::Eq,
            Some(Tok::Punct("!=")) => CmpOp::Ne,
            Some(Tok::Punct("<")) => CmpOp::Lt,
            Some(Tok::Punct("<=")) => CmpOp::Le,
            Some(Tok::Punct(">")) => CmpOp::Gt,
            Some(Tok::Punct(">=")) => CmpOp::Ge,
            _ => return Ok(l),
        };
        self.pos += 1;
        let r = self.parse_add()?;
        Ok(Expr::Cmp(op, Box::new(l), Box::new(r)))
    }

    fn parse_add(&mut self) -> PResult<Expr> {
        let mut l = self.parse_primary()?;
        loop {
            if self.eat_punct("+") {
                l = Expr::Add(Box::new(l), Box::new(self.parse_primary()?));
            } else if self.eat_punct("-") {
                l = Expr::Sub(Box::new(l), Box::new(self.parse_primary()?));
            } else {
                return Ok(l);
            }
        }
    }

    fn parse_set(&mut self) -> PResult<Vec<usize>> {
        if self.eat_kw("them") {
            if self.string_ids.is_empty() {
                return Err((self.line(), "'them' used in a rule without strings".into()));
            }
            return Ok((0..self.string_ids.len()).collect());
        }
        self.expect_punct("(")?;
        let mut set = Vec::new();
        loop {
            match self.next()? {
                Tok::StrId(id) => {
                    if let Some(prefix) = id.strip_suffix('*') {
                        let before = set.len();
                        for (i, s) in self.string_ids.iter().enumerate() {
                            if s.starts_with(prefix) && !set.contains(&i) {
                                set.push(i);
                            }
                        }
                        if set.len() == before {
                            return Err((self.line(), format!("no strings match {}", id)));
                        }
                    } else {
                        let idx = self.string_index(&id)?;
                        if !set.contains(&idx) {
                            set.push(idx);
                        }
                    }
                }
                other => return Err((self.line(), format!("expected string identifier in set, found {:?}", other))),
            }
            if self.eat_punct(",") {
                continue;
            }
            self.expect_punct(")")?;
            return Ok(set);
        }
    }

    fn parse_primary(&mut self) -> PResult<Expr> {
        let line = self.line();
        match self.next()? {
            Tok::Punct("(") => {
                let e = self.parse_expr()?;
                self.expect_punct(")")?;
                Ok(e)
            }
            Tok::Punct("-") => match self.next()? {
                Tok::Int(n) => Ok(Expr::Const(-n)),
                other => Err((line, format!("expected integer after '-', found {:?}", other))),
            },
            Tok::Int(n) => {
                if self.eat_punct("%") {
                    if !self.eat_kw("of") {
                        return Err((line, "expected 'of' after percentage".into()));
                    }
                    return Ok(Expr::Of(Quant::Percent(n), self.parse_set()?));
                }
                if self.eat_kw("of") {
                    return Ok(Expr::Of(Quant::N(n), self.parse_set()?));
                }
                Ok(Expr::Const(n))
            }
            Tok::StrId(id) => {
                let idx = self.string_index(&id)?;
                if self.eat_kw("at") {
                    return Ok(Expr::StrAt(idx, Box::new(self.parse_add()?)));
                }
                if self.eat_kw("in") {
                    self.expect_punct("(")?;
                    let lo = self.parse_add()?;
                    self.expect_punct("..")?;
                    let hi = self.parse_add()?;
                    self.expect_punct(")")?;
                    return Ok(Expr::StrIn(idx, Box::new(lo), Box::new(hi)));
                }
                Ok(Expr::StrMatch(idx))
            }
            Tok::CountId(id) => Ok(Expr::StrCount(self.string_index(&id)?)),
            Tok::OffsetId(id) => {
                let idx = self.string_index(&id)?;
                let nth = if self.eat_punct("[") {
                    let e = self.parse_expr()?;
                    self.expect_punct("]")?;
                    e
                } else {
                    Expr::Const(1)
                };
                Ok(Expr::StrOffset(idx, Box::new(nth)))
            }
            Tok::Ident(word) => match word.as_str() {
                "true" => Ok(Expr::Const(1)),
                "false" => Ok(Expr::Const(0)),
                "filesize" => Ok(Expr::Filesize),
                "all" | "any" | "none" => {
                    if !self.eat_kw("of") {
                        return Err((line, format!("expected 'of' after '{}'", word)));
                    }
                    let q = match word.as_str() {
                        "all" => Quant::All,
                        "any" => Quant::Any,
                        _ => Quant::None,
                    };
                    Ok(Expr::Of(q, self.parse_set()?))
                }
                w if parse_int_reader(w).is_some() => {
                    let (width, signed, big_endian) = parse_int_reader(w).unwrap_or((1, false, false));
                    self.expect_punct("(")?;
                    let at = self.parse_add()?;
                    self.expect_punct(")")?;
                    Ok(Expr::ReadInt { width, big_endian, signed, at: Box::new(at) })
                }
                other => {
                    if let Some(&idx) = self.known_rules.get(other) {
                        Ok(Expr::RuleRef(idx))
                    } else if other.contains('.') {
                        Err((line, format!("module identifier '{}' is not supported", other)))
                    } else {
                        Err((line, format!("unknown identifier '{}'", other)))
                    }
                }
            },
            other => Err((line, format!("unexpected token {:?} in condition", other))),
        }
    }
}

fn parse_int_reader(word: &str) -> Option<(usize, bool, bool)> {
    let (signed, rest) = if let Some(r) = word.strip_prefix("uint") {
        (false, r)
    } else if let Some(r) = word.strip_prefix("int") {
        (true, r)
    } else {
        return None;
    };
    let (bits, be) = match rest.strip_suffix("be") {
        Some(b) => (b, true),
        None => (rest, false),
    };
    let width = match bits {
        "8" => 1,
        "16" => 2,
        "32" => 4,
        _ => return None,
    };
    Some((width, signed, be))
}

#[derive(Default)]
struct Modifiers {
    nocase: bool,
    wide: bool,
    ascii: bool,
    fullword: bool,
    xor: Option<(u8, u8)>,
    base64: bool,
    base64wide: bool,
}

fn widen(b: &[u8]) -> Vec<u8> {
    b.iter().flat_map(|&c| [c, 0u8]).collect()
}

fn text_variants(text: &[u8], m: &Modifiers) -> Vec<LiteralVariant> {
    let mut out = Vec::new();
    if m.base64 || m.base64wide {
        for v in base64_variants(text) {
            if m.base64 {
                out.push(LiteralVariant { bytes: v.clone(), nocase: false, wide: false });
            }
            if m.base64wide {
                out.push(LiteralVariant { bytes: widen(&v), nocase: false, wide: true });
            }
        }
        return out;
    }
    let want_ascii = m.ascii || !m.wide;
    let mut bases: Vec<(Vec<u8>, bool)> = Vec::new();
    if want_ascii {
        bases.push((text.to_vec(), false));
    }
    if m.wide {
        bases.push((widen(text), true));
    }
    for (base, wide) in bases {
        match m.xor {
            Some((lo, hi)) => {
                for key in lo..=hi {
                    let x: Vec<u8> = base.iter().map(|b| b ^ key).collect();
                    out.push(LiteralVariant { bytes: x, nocase: false, wide });
                }
            }
            None => out.push(LiteralVariant { bytes: base, nocase: m.nocase, wide }),
        }
    }
    out
}

/// Generates the three alignment-stable Base64 encodings of `s` (identical to YARA's `base64` modifier).
fn base64_variants(s: &[u8]) -> Vec<Vec<u8>> {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let encode = |data: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len().div_ceil(3) * 4);
        for chunk in data.chunks(3) {
            let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            let chars = chunk.len() + 1;
            for i in 0..chars {
                out.push(ALPHA[((n >> (18 - 6 * i)) & 63) as usize]);
            }
        }
        out
    };
    let mut variants = Vec::new();
    for offset in 0..3usize {
        let mut buf = vec![0u8; offset];
        buf.extend_from_slice(s);
        let enc = encode(&buf);
        let lead = [0usize, 2, 3][offset];
        let trail = if buf.len() % 3 == 0 { 0 } else { 1 };
        if enc.len() > lead + trail {
            let v = enc[lead..enc.len() - trail].to_vec();
            if !v.is_empty() && !variants.contains(&v) {
                variants.push(v);
            }
        }
    }
    variants
}

/// Compiles a YARA hex string body. Returns `(Some(bytes), _)` for plain literals,
/// otherwise a byte-regex pattern.
fn compile_hex(body: &str) -> Result<(Option<Vec<u8>>, String), String> {
    let chars: Vec<char> = body.chars().filter(|c| !c.is_whitespace()).collect();
    let mut i = 0usize;
    let mut literal: Vec<u8> = Vec::new();
    let mut is_literal = true;
    let mut pattern = String::new();
    let mut depth = 0i32;
    let mut atoms = 0usize;

    let nib = |c: char| c.to_digit(16).map(|d| d as u8);

    while i < chars.len() {
        let c = chars[i];
        match c {
            '[' => {
                let end = chars[i..].iter().position(|&x| x == ']').ok_or("unterminated jump")? + i;
                let spec: String = chars[i + 1..end].iter().collect();
                let (lo, hi) = match spec.split_once('-') {
                    Some((a, b)) => (
                        if a.is_empty() { 0 } else { a.parse::<usize>().map_err(|_| "invalid jump")? },
                        if b.is_empty() { None } else { Some(b.parse::<usize>().map_err(|_| "invalid jump")?) },
                    ),
                    None => {
                        let n = spec.parse::<usize>().map_err(|_| "invalid jump")?;
                        (n, Some(n))
                    }
                };
                if let Some(h) = hi {
                    if h < lo {
                        return Err("invalid jump range".into());
                    }
                    pattern.push_str(&format!(".{{{},{}}}", lo, h));
                } else {
                    pattern.push_str(&format!(".{{{},}}", lo));
                }
                is_literal = false;
                i = end + 1;
            }
            '(' => {
                depth += 1;
                pattern.push_str("(?:");
                is_literal = false;
                i += 1;
            }
            '|' => {
                if depth == 0 {
                    return Err("alternation outside parentheses".into());
                }
                pattern.push('|');
                i += 1;
            }
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return Err("unbalanced ')'".into());
                }
                pattern.push(')');
                i += 1;
            }
            _ => {
                let hi = c;
                let lo = *chars.get(i + 1).ok_or("odd number of hex digits")?;
                atoms += 1;
                match (hi, lo) {
                    ('?', '?') => {
                        pattern.push('.');
                        is_literal = false;
                    }
                    ('?', l) => {
                        let lv = nib(l).ok_or("invalid hex digit")?;
                        let alts: Vec<String> = (0..16u8).map(|h| format!(r"\x{:02X}", (h << 4) | lv)).collect();
                        pattern.push_str(&format!("[{}]", alts.join("")));
                        is_literal = false;
                    }
                    (h, '?') => {
                        let hv = nib(h).ok_or("invalid hex digit")?;
                        pattern.push_str(&format!(r"[\x{:02X}-\x{:02X}]", hv << 4, (hv << 4) | 0x0F));
                        is_literal = false;
                    }
                    (h, l) => {
                        let v = (nib(h).ok_or("invalid hex digit")? << 4) | nib(l).ok_or("invalid hex digit")?;
                        literal.push(v);
                        pattern.push_str(&format!(r"\x{:02X}", v));
                    }
                }
                i += 2;
            }
        }
    }
    if depth != 0 {
        return Err("unbalanced '('".into());
    }
    if atoms == 0 {
        return Err("empty hex string".into());
    }
    if is_literal {
        Ok((Some(literal), pattern))
    } else {
        Ok((None, pattern))
    }
}

fn build_regex(pattern: &str, nocase: bool, dotall: bool) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .unicode(false)
        .case_insensitive(nocase)
        .dot_matches_new_line(dotall)
        .size_limit(MAX_REGEX_SIZE)
        .build()
        .map_err(|e| format!("invalid regex: {}", e))
}

// ───────────────────────────── Compiler ─────────────────────────────

/// Incrementally compiles rule sources (files, embedded packs) into a [`PatternRuleSet`].
#[derive(Default)]
pub struct PatternRuleCompiler {
    rules: Vec<CompiledRule>,
    names: HashMap<String, usize>,
    errors: Vec<RuleCompileError>,
}

impl PatternRuleCompiler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Compiles every rule in `src`. Broken rules are recorded in `errors()` and skipped.
    pub fn add_source(&mut self, src: &str, origin: &str) -> &mut Self {
        let tokens = match lex(src) {
            Ok(t) => t,
            Err((line, message)) => {
                self.errors.push(RuleCompileError { origin: origin.to_string(), rule: None, line, message });
                return self;
            }
        };

        let mut i = 0usize;
        while i < tokens.len() {
            // `import "module"` statements are accepted and ignored.
            if matches!(&tokens[i].tok, Tok::Ident(s) if s == "import" || s == "include") {
                i += 2;
                continue;
            }
            let start = i;
            while i < tokens.len() && matches!(&tokens[i].tok, Tok::Ident(s) if s == "private" || s == "global") {
                i += 1;
            }
            if !matches!(tokens.get(i).map(|t| &t.tok), Some(Tok::Ident(s)) if s == "rule") {
                self.errors.push(RuleCompileError {
                    origin: origin.to_string(),
                    rule: None,
                    line: tokens.get(i).map(|t| t.line).unwrap_or(0),
                    message: "expected 'rule' declaration".into(),
                });
                // Resync on the next `rule` keyword.
                i += 1;
                while i < tokens.len() && !matches!(&tokens[i].tok, Tok::Ident(s) if s == "rule" || s == "private" || s == "global") {
                    i += 1;
                }
                continue;
            }
            // Find the end of the rule body by brace depth (hex strings are single tokens).
            let mut depth = 0i32;
            let mut end = i;
            let mut opened = false;
            while end < tokens.len() {
                match tokens[end].tok {
                    Tok::Punct("{") => {
                        depth += 1;
                        opened = true;
                    }
                    Tok::Punct("}") => {
                        depth -= 1;
                        if opened && depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                end += 1;
            }
            let chunk_end = (end + 1).min(tokens.len());
            let chunk = &tokens[start..chunk_end];
            i = chunk_end;

            let mut parser = RuleParser { toks: chunk, pos: 0, known_rules: &self.names, string_ids: Vec::new() };
            match parser.parse_rule() {
                Ok((rule, name)) => {
                    if self.names.contains_key(&name) {
                        self.errors.push(RuleCompileError {
                            origin: origin.to_string(),
                            rule: Some(name),
                            line: chunk.first().map(|t| t.line).unwrap_or(0),
                            message: "duplicated rule name".into(),
                        });
                        continue;
                    }
                    self.names.insert(name, self.rules.len());
                    self.rules.push(rule);
                }
                Err((line, msg)) => {
                    let (rule, message) = match msg.split_once('\u{0}') {
                        Some((r, m)) => (Some(r.to_string()), m.to_string()),
                        None => (None, msg),
                    };
                    self.errors.push(RuleCompileError { origin: origin.to_string(), rule, line, message });
                }
            }
        }
        self
    }

    pub fn errors(&self) -> &[RuleCompileError] {
        &self.errors
    }

    pub fn build(self) -> (PatternRuleSet, Vec<RuleCompileError>) {
        (PatternRuleSet::from_rules(self.rules), self.errors)
    }
}

// ───────────────────────────── Matcher ─────────────────────────────

#[derive(Debug, Clone, Copy)]
struct LitRef {
    rule: usize,
    string: usize,
    wide: bool,
    fullword: bool,
}

/// A compiled, immutable, thread-safe set of pattern rules.
pub struct PatternRuleSet {
    rules: Vec<CompiledRule>,
    ac_exact: Option<AhoCorasick>,
    ac_nocase: Option<AhoCorasick>,
    refs_exact: Vec<LitRef>,
    refs_nocase: Vec<LitRef>,
}

impl std::fmt::Debug for PatternRuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PatternRuleSet").field("rules", &self.rules.len()).finish()
    }
}

impl Default for PatternRuleSet {
    fn default() -> Self {
        Self::from_rules(Vec::new())
    }
}

impl PatternRuleSet {
    fn from_rules(rules: Vec<CompiledRule>) -> Self {
        let mut pats_exact: Vec<Vec<u8>> = Vec::new();
        let mut pats_nocase: Vec<Vec<u8>> = Vec::new();
        let mut refs_exact = Vec::new();
        let mut refs_nocase = Vec::new();
        for (ri, rule) in rules.iter().enumerate() {
            for (si, s) in rule.strings.iter().enumerate() {
                for lit in &s.literals {
                    let r = LitRef { rule: ri, string: si, wide: lit.wide, fullword: s.fullword };
                    if lit.nocase {
                        pats_nocase.push(lit.bytes.clone());
                        refs_nocase.push(r);
                    } else {
                        pats_exact.push(lit.bytes.clone());
                        refs_exact.push(r);
                    }
                }
            }
        }
        let ac_exact = (!pats_exact.is_empty()).then(|| AhoCorasick::new(&pats_exact).ok()).flatten();
        let ac_nocase = (!pats_nocase.is_empty())
            .then(|| AhoCorasick::builder().ascii_case_insensitive(true).build(&pats_nocase).ok())
            .flatten();
        Self { rules, ac_exact, ac_nocase, refs_exact, refs_nocase }
    }

    /// Compiles a single source strictly: any broken rule fails the whole compilation.
    pub fn compile(src: &str) -> Result<Self, Vec<RuleCompileError>> {
        let mut c = PatternRuleCompiler::new();
        c.add_source(src, "<inline>");
        let (set, errors) = c.build();
        if errors.is_empty() {
            Ok(set)
        } else {
            Err(errors)
        }
    }

    /// The embedded GHOST DEFENDER rule packs.
    pub fn builtin() -> Self {
        Self::builtin_with_dir(None).0
    }

    /// Process-wide shared, lazily compiled copy of the embedded packs.
    pub fn shared_builtin() -> std::sync::Arc<Self> {
        static SHARED: std::sync::OnceLock<std::sync::Arc<PatternRuleSet>> = std::sync::OnceLock::new();
        SHARED.get_or_init(|| std::sync::Arc::new(Self::builtin())).clone()
    }

    /// Embedded rule packs plus every `*.yar` / `*.yara` file found (non-recursively) in `dir`.
    /// Rule files on disk with the same name as a built-in pack replace it.
    pub fn builtin_with_dir(dir: Option<&Path>) -> (Self, Vec<RuleCompileError>) {
        Self::load(dir, &[])
    }

    /// Like [`Self::builtin_with_dir`], additionally compiling each file in `extra_files` last.
    pub fn load(dir: Option<&Path>, extra_files: &[std::path::PathBuf]) -> (Self, Vec<RuleCompileError>) {
        let mut disk: Vec<(String, String)> = Vec::new();
        if let Some(dir) = dir {
            if let Ok(rd) = std::fs::read_dir(dir) {
                let mut paths: Vec<_> = rd
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| {
                        p.is_file()
                            && matches!(
                                p.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()).as_deref(),
                                Some("yar") | Some("yara")
                            )
                    })
                    .collect();
                paths.sort();
                for p in paths {
                    if let Ok(src) = std::fs::read_to_string(&p) {
                        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        disk.push((name, src));
                    }
                }
            }
        }
        let mut c = PatternRuleCompiler::new();
        for (name, masked) in BUILTIN_RULE_PACKS {
            if !disk.iter().any(|(d, _)| d == name) {
                c.add_source(&unmask_pack(masked), name);
            }
        }
        for (name, src) in &disk {
            c.add_source(src, name);
        }
        for p in extra_files {
            let origin = p.display().to_string();
            match std::fs::read_to_string(p) {
                Ok(src) => {
                    c.add_source(&src, &origin);
                }
                Err(e) => c.errors.push(RuleCompileError { origin, rule: None, line: 0, message: e.to_string() }),
            }
        }
        c.build()
    }

    /// Number of public (reportable) rules.
    pub fn rule_count(&self) -> usize {
        self.rules.iter().filter(|r| !r.private).count()
    }

    pub fn rule_names(&self) -> Vec<&str> {
        self.rules.iter().filter(|r| !r.private).map(|r| r.name.as_str()).collect()
    }

    pub fn scan(&self, data: &[u8]) -> Vec<PatternMatch> {
        self.scan_with_filesize(data, data.len() as u64)
    }

    /// Scans `data` (which may be a capped prefix of a larger file whose real size is `filesize`).
    pub fn scan_with_filesize(&self, data: &[u8], filesize: u64) -> Vec<PatternMatch> {
        if self.rules.is_empty() {
            return Vec::new();
        }
        let mut offsets: Vec<Vec<Vec<usize>>> =
            self.rules.iter().map(|r| vec![Vec::new(); r.strings.len()]).collect();

        let mut record = |r: &LitRef, start: usize, end: usize| {
            if r.fullword && !is_fullword(data, start, end, r.wide) {
                return;
            }
            let slot = &mut offsets[r.rule][r.string];
            if slot.len() < MAX_MATCHES_PER_STRING {
                slot.push(start);
            }
        };
        if let Some(ac) = &self.ac_exact {
            for m in ac.find_overlapping_iter(data) {
                record(&self.refs_exact[m.pattern().as_usize()], m.start(), m.end());
            }
        }
        if let Some(ac) = &self.ac_nocase {
            for m in ac.find_overlapping_iter(data) {
                record(&self.refs_nocase[m.pattern().as_usize()], m.start(), m.end());
            }
        }
        for (ri, rule) in self.rules.iter().enumerate() {
            for (si, s) in rule.strings.iter().enumerate() {
                if let Some(re) = &s.regex {
                    let slot = &mut offsets[ri][si];
                    for m in re.find_iter(data) {
                        if slot.len() >= MAX_MATCHES_PER_STRING {
                            break;
                        }
                        slot.push(m.start());
                    }
                }
            }
        }
        for rule_offsets in offsets.iter_mut() {
            for o in rule_offsets.iter_mut() {
                o.sort_unstable();
                o.dedup();
            }
        }

        let mut results = vec![false; self.rules.len()];
        let mut ctx = EvalCtx { data, filesize, offsets: &offsets, results: &results, rule: 0 };
        let mut globals_ok = true;
        // Global rules gate every other rule.
        for (ri, rule) in self.rules.iter().enumerate() {
            if rule.global {
                ctx.rule = ri;
                if !truthy(ctx.eval(&rule.condition)) {
                    globals_ok = false;
                }
            }
        }
        for (ri, rule) in self.rules.iter().enumerate() {
            let ctx = EvalCtx { data, filesize, offsets: &offsets, results: &results, rule: ri };
            let ok = globals_ok && truthy(ctx.eval(&rule.condition));
            results[ri] = ok;
        }

        self.rules
            .iter()
            .enumerate()
            .filter(|(ri, r)| results[*ri] && !r.private)
            .map(|(ri, r)| PatternMatch {
                rule: r.name.clone(),
                tags: r.tags.clone(),
                meta: r.meta.clone(),
                strings: r
                    .strings
                    .iter()
                    .enumerate()
                    .filter_map(|(si, s)| {
                        offsets[ri][si].first().map(|&off| StringHit {
                            id: s.id.clone(),
                            offset: off,
                            preview: preview(data, off),
                        })
                    })
                    .take(16)
                    .collect(),
            })
            .collect()
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn is_fullword(data: &[u8], start: usize, end: usize, wide: bool) -> bool {
    let step = if wide { 2 } else { 1 };
    let before_ok = start < step || !is_word_byte(data[start - step]);
    let after_ok = end >= data.len() || !is_word_byte(data[end]);
    before_ok && after_ok
}

fn preview(data: &[u8], off: usize) -> String {
    data[off..data.len().min(off + 32)]
        .iter()
        .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' })
        .collect()
}

fn truthy(v: Option<i64>) -> bool {
    matches!(v, Some(x) if x != 0)
}

struct EvalCtx<'a> {
    data: &'a [u8],
    filesize: u64,
    offsets: &'a [Vec<Vec<usize>>],
    results: &'a [bool],
    rule: usize,
}

impl EvalCtx<'_> {
    fn hits(&self, s: usize) -> &[usize] {
        &self.offsets[self.rule][s]
    }

    fn eval(&self, e: &Expr) -> Option<i64> {
        Some(match e {
            Expr::Const(n) => *n,
            Expr::Filesize => self.filesize as i64,
            Expr::StrMatch(s) => !self.hits(*s).is_empty() as i64,
            Expr::StrAt(s, at) => {
                let at = self.eval(at)?;
                (at >= 0 && self.hits(*s).binary_search(&(at as usize)).is_ok()) as i64
            }
            Expr::StrIn(s, lo, hi) => {
                let (lo, hi) = (self.eval(lo)?, self.eval(hi)?);
                self.hits(*s).iter().any(|&o| (o as i64) >= lo && (o as i64) <= hi) as i64
            }
            Expr::StrCount(s) => self.hits(*s).len() as i64,
            Expr::StrOffset(s, n) => {
                let n = self.eval(n)?;
                if n < 1 {
                    return None;
                }
                *self.hits(*s).get((n - 1) as usize)? as i64
            }
            Expr::ReadInt { width, big_endian, signed, at } => {
                let at = self.eval(at)?;
                if at < 0 {
                    return None;
                }
                let at = at as usize;
                let bytes = self.data.get(at..at.checked_add(*width)?)?;
                let mut v: u64 = 0;
                if *big_endian {
                    for &b in bytes {
                        v = (v << 8) | b as u64;
                    }
                } else {
                    for &b in bytes.iter().rev() {
                        v = (v << 8) | b as u64;
                    }
                }
                if *signed {
                    let shift = 64 - 8 * *width as u32;
                    ((v << shift) as i64) >> shift
                } else {
                    v as i64
                }
            }
            Expr::Of(q, set) => {
                let matched = set.iter().filter(|&&s| !self.hits(s).is_empty()).count() as i64;
                let total = set.len() as i64;
                (match q {
                    Quant::All => matched == total,
                    Quant::Any => matched >= 1,
                    Quant::None => matched == 0,
                    Quant::N(n) => matched >= *n,
                    Quant::Percent(p) => matched * 100 >= p * total,
                }) as i64
            }
            Expr::RuleRef(r) => self.results[*r] as i64,
            Expr::Not(x) => (self.eval(x)? == 0) as i64,
            Expr::And(a, b) => (truthy(self.eval(a)) && truthy(self.eval(b))) as i64,
            Expr::Or(a, b) => (truthy(self.eval(a)) || truthy(self.eval(b))) as i64,
            Expr::Cmp(op, a, b) => {
                let (a, b) = (self.eval(a)?, self.eval(b)?);
                (match op {
                    CmpOp::Eq => a == b,
                    CmpOp::Ne => a != b,
                    CmpOp::Lt => a < b,
                    CmpOp::Le => a <= b,
                    CmpOp::Gt => a > b,
                    CmpOp::Ge => a >= b,
                }) as i64
            }
            Expr::Add(a, b) => self.eval(a)?.checked_add(self.eval(b)?)?,
            Expr::Sub(a, b) => self.eval(a)?.checked_sub(self.eval(b)?)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(src: &str, data: &[u8]) -> Vec<String> {
        PatternRuleSet::compile(src)
            .unwrap_or_else(|e| panic!("compile failed: {:?}", e))
            .scan(data)
            .into_iter()
            .map(|m| m.rule)
            .collect()
    }

    #[test]
    fn text_modifiers() {
        let src = r#"
            rule nocase_r { strings: $a = "MiMiKaTz" nocase condition: $a }
            rule wide_r { strings: $a = "evil" wide condition: $a }
            rule full_r { strings: $a = "cat" fullword condition: $a }
        "#;
        assert_eq!(matches(src, b"xx mimikatz xx"), vec!["nocase_r"]);
        assert_eq!(matches(src, b"e\0v\0i\0l\0"), vec!["wide_r"]);
        assert!(matches(src, b"concatenate").is_empty());
        assert_eq!(matches(src, b"the cat sat"), vec!["full_r"]);
    }

    #[test]
    fn hex_wildcards_jumps_alternations() {
        let src = r#"rule h { strings: $a = { 4D 5A ?? 00 [2-4] (AA | BB) 4? } condition: $a at 0 }"#;
        assert_eq!(matches(src, b"MZ\x90\x00\x01\x02\x03\xBB\x41"), vec!["h"]);
        assert!(matches(src, b"MZ\x90\x00\x01\x02\x03\xCC\x41").is_empty());
        assert!(matches(src, b"xMZ\x90\x00\x01\x02\x03\xBB\x41").is_empty(), "must be anchored at 0");
    }

    #[test]
    fn regex_and_counts() {
        let src = r#"
            rule r { strings: $ip = /\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/ condition: #ip >= 2 }
        "#;
        assert_eq!(matches(src, b"1.2.3.4 and 5.6.7.8"), vec!["r"]);
        assert!(matches(src, b"only 1.2.3.4").is_empty());
    }

    #[test]
    fn quantifiers_sets_and_rule_refs() {
        let src = r#"
            private rule is_pe { condition: uint16(0) == 0x5A4D }
            rule combo {
                meta: severity = "high"
                strings:
                    $api1 = "VirtualAlloc"
                    $api2 = "WriteProcessMemory"
                    $api3 = "CreateRemoteThread"
                    $x = "unrelated"
                condition: is_pe and 2 of ($api*) and not $x and filesize < 1MB
            }
        "#;
        assert_eq!(matches(src, b"MZ....VirtualAlloc....CreateRemoteThread"), vec!["combo"]);
        assert!(matches(src, b"ZZ....VirtualAlloc....CreateRemoteThread").is_empty());
        assert!(matches(src, b"MZ....VirtualAlloc....unrelated....CreateRemoteThread").is_empty());
        let pct = r#"rule p { strings: $a="aa" $b="bb" $c="cc" $d="dd" condition: 50% of them }"#;
        assert_eq!(matches(pct, b"aa cc"), vec!["p"]);
        assert!(matches(pct, b"aa").is_empty());
    }

    #[test]
    fn xor_and_base64_modifiers() {
        let src = r#"
            rule x { strings: $a = "This program" xor(1-255) condition: $a }
            rule b { strings: $a = "Invoke-Mimikatz" base64 condition: $a }
        "#;
        let enc: Vec<u8> = b"..This program cannot..".iter().map(|b| b ^ 0x5A).collect();
        assert_eq!(matches(src, &enc), vec!["x"]);
        // base64("xInvoke-Mimikatz") at alignment 1
        assert_eq!(matches(src, b"eEludm9rZS1NaW1pa2F0eg=="), vec!["b"]);
        assert_eq!(matches(src, b"SW52b2tlLU1pbWlrYXR6"), vec!["b"]);
    }

    #[test]
    fn offsets_and_int_reads() {
        let src = r#"rule o { strings: $a = "PE" condition: @a[1] == uint32(0x3C) and int8(0) == -1 }"#;
        let mut data = vec![0u8; 0x48];
        data[0] = 0xFF;
        data[0x3C] = 0x40;
        data[0x40] = b'P';
        data[0x41] = b'E';
        assert_eq!(matches(src, &data), vec!["o"]);
    }

    #[test]
    fn lenient_compilation_keeps_good_rules() {
        let mut c = PatternRuleCompiler::new();
        c.add_source(
            r#"
            import "pe"
            rule bad1 { condition: pe.number_of_sections > 2 }
            rule good { strings: $a = "ok" condition: $a }
            rule bad2 { strings: $a = "x" condition: $b }
            rule good { condition: true }
            "#,
            "t.yar",
        );
        let (set, errors) = c.build();
        assert_eq!(set.rule_count(), 1);
        assert_eq!(errors.len(), 3, "{:?}", errors);
        assert_eq!(errors[0].rule.as_deref(), Some("bad1"));
        assert_eq!(set.scan(b"ok").len(), 1);
    }

    #[test]
    fn builtin_packs_compile_cleanly() {
        let (set, errors) = PatternRuleSet::builtin_with_dir(None);
        assert!(errors.is_empty(), "built-in rule errors: {:#?}", errors);
        assert!(set.rule_count() >= 30, "expected a substantial built-in pack, got {}", set.rule_count());
    }
}
