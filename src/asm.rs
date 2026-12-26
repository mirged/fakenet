//! Two-pass assembler for the FN-16.
use crate::vm::{OPS, ORG};
use std::collections::BTreeMap;

pub const SYS: &[&str] = &[
    "EXIT", "RECV", "SEND", "SENDTO", "SLEEP", "RAND", "MYIP", "HOSTS", "SHELL", "LOCK", "PSLOCK",
    "KILL", "FINGER", "DELIVER", "AUTH", "NEWS", "LOG", "TIME", "PEER", "WRITE", "READ",
];

type Syms = BTreeMap<String, i64>;

fn regno(s: &str) -> Option<u8> {
    match s {
        "fp" => Some(6),
        "sp" => Some(7),
        _ => {
            let n: u8 = s.strip_prefix('r')?.parse().ok()?;
            (n < 8).then_some(n)
        }
    }
}

fn atom(s: &str, sy: &Syms) -> Result<i64, String> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x") { return i64::from_str_radix(h, 16).map_err(|e| format!("{s}: {e}")); }
    if s.starts_with('\'') && s.ends_with('\'') && s.len() >= 3 {
        return unescape(&s[1..s.len() - 1])?.first().map(|b| *b as i64).ok_or("empty char".into());
    }
    if s.starts_with(|c: char| c.is_ascii_digit()) { return s.parse().map_err(|e| format!("{s}: {e}")); }
    sy.get(s).copied().ok_or_else(|| format!("unknown symbol '{s}'"))
}

/// Terms joined by + and -.
fn expr(s: &str, sy: &Syms) -> Result<i64, String> {
    let (mut tot, mut sign, mut cur, mut quote) = (0, 1, String::new(), false);
    for c in s.trim().chars() {
        if c == '\'' { quote = !quote }
        if !quote && (c == '+' || c == '-') {
            if !cur.trim().is_empty() { tot += sign * atom(&cur, sy)?; }
            sign = if c == '-' { -1 } else { 1 };
            cur.clear();
        } else { cur.push(c) }
    }
    Ok(tot + sign * atom(&cur, sy)?)
}

fn unescape(s: &str) -> Result<Vec<u8>, String> {
    let mut o = vec![];
    let mut it = s.bytes();
    while let Some(c) = it.next() {
        if c != b'\\' { o.push(c); continue }
        o.push(match it.next() {
            Some(b'n') => b'\n', Some(b'0') => 0, Some(b'\\') => b'\\', Some(b'"') => b'"', Some(b'\'') => b'\'',
            _ => return Err("bad escape".into()),
        });
    }
    Ok(o)
}

fn outside_quotes(s: &str, want: char) -> Vec<usize> {
    let (mut q, mut esc, mut v) = (None, false, vec![]);
    for (i, c) in s.char_indices() {
        if esc { esc = false; continue }
        match q {
            Some(_) if c == '\\' => esc = true,
            Some(x) if x == c => q = None,
            Some(_) => {}
            None if c == want => v.push(i),
            None if c == '"' || c == '\'' => q = Some(c),
            None => {}
        }
    }
    v
}

fn split_args(s: &str) -> Vec<String> {
    let (mut v, mut last) = (vec![], 0);
    for i in outside_quotes(s, ',') { v.push(s[last..i].trim().to_string()); last = i + 1; }
    if !s.trim().is_empty() { v.push(s[last..].trim().to_string()); }
    v
}

fn mem_arg(s: &str, sy: &Syms) -> Result<(u8, u16), String> {
    let t = s.strip_prefix('[').and_then(|s| s.strip_suffix(']')).ok_or_else(|| format!("expected [reg+n], got '{s}'"))?;
    let cut = t.find(['+', '-']).unwrap_or(t.len());
    let r = regno(t[..cut].trim()).ok_or_else(|| format!("bad register in '{s}'"))?;
    Ok((r, if cut == t.len() { 0 } else { expr(&t[cut..], sy)? as u16 }))
}

/// Returns the bytes and the symbol table.
pub fn assemble(src: &str) -> Result<(Vec<u8>, Syms), String> {
    let mut sy: Syms = SYS.iter().enumerate().map(|(i, s)| (s.to_string(), i as i64)).collect();
    let mut out = vec![];
    for pass in 0..2 {
        out.clear();
        let mut org = ORG as i64;
        for (n, line) in src.lines().enumerate() {
            let line = match outside_quotes(line, ';').first() { Some(i) => &line[..*i], None => line };
            one(line.trim(), pass, &mut org, &mut out, &mut sy).map_err(|e| format!("line {}: {e}", n + 1))?;
        }
    }
    Ok((out, sy))
}

fn one(mut l: &str, pass: i32, org: &mut i64, out: &mut Vec<u8>, sy: &mut Syms) -> Result<(), String> {
    if let Some(&i) = outside_quotes(l, ':').first() {
        sy.insert(l[..i].trim().to_string(), *org + out.len() as i64);
        l = l[i + 1..].trim();
    }
    if l.is_empty() { return Ok(()) }
    let (op, rest) = l.split_once(char::is_whitespace).unwrap_or((l, ""));
    let a = split_args(rest);
    let need = |n: usize| if a.len() == n { Ok(()) } else { Err(format!("{op} takes {n} operand(s)")) };
    // Symbols may be undefined on the first pass; only sizes matter there.
    let ev = |s: &str, sy: &Syms| match expr(s, sy) { Err(_) if pass == 0 => Ok(0), r => r };
    match op {
        ".org" => { need(1)?; if !out.is_empty() { return Err(".org must come first".into()) } *org = expr(&a[0], sy)?; return Ok(()) }
        ".equ" => { need(2)?; let v = ev(&a[1], sy)?; sy.insert(a[0].clone(), v); return Ok(()) }
        ".byte" => { for x in &a { out.push(ev(x, sy)? as u8) } return Ok(()) }
        ".word" => { for x in &a { out.extend((ev(x, sy)? as u16).to_le_bytes()) } return Ok(()) }
        ".ascii" => {
            let r = rest.trim();
            if r.len() < 2 || !r.starts_with('"') || !r.ends_with('"') { return Err(".ascii needs a quoted string".into()) }
            out.extend(unescape(&r[1..r.len() - 1])?);
            return Ok(());
        }
        ".space" => {
            // Sizes must be known on pass 0, so no forward references here.
            let n = expr(a.first().ok_or("missing size")?, sy)?;
            if !(0..=4096).contains(&n) { return Err(format!("bad .space size {n}")) }
            let f = match a.get(1) { Some(x) => ev(x, sy)? as u8, None => 0 };
            out.resize(out.len() + n as usize, f);
            return Ok(());
        }
        _ => {}
    }
    let (mut name, mut x, mut y, mut imm) = (op.to_string(), 0, 0, 0u16);
    let r = |s: &str| regno(s).ok_or_else(|| format!("expected a register, got '{s}'"));
    match op {
        "nop" | "halt" | "ret" => need(0)?,
        "mov" | "add" | "cmp" => {
            need(2)?;
            x = r(&a[0])?;
            match regno(&a[1]) { Some(b) => y = b, None => { name.push('i'); imm = ev(&a[1], sy)? as u16 } }
        }
        "sub" | "mul" | "and" | "or" | "xor" | "shl" | "shr" => {
            need(2)?;
            x = r(&a[0])?;
            match regno(&a[1]) {
                Some(b) => y = b,
                None if op == "sub" => { name = "addi".into(); imm = (ev(&a[1], sy)? as u16).wrapping_neg() }
                None => return Err(format!("{op} needs two registers")),
            }
        }
        "ldb" | "ldw" => { need(2)?; x = r(&a[0])?; (y, imm) = mem_arg(&a[1], sy)?; }
        "stb" | "stw" => { need(2)?; y = r(&a[1])?; (x, imm) = mem_arg(&a[0], sy)?; }
        "push" | "pop" | "callr" | "jmpr" => { need(1)?; x = r(&a[0])?; }
        "jmp" | "jz" | "jnz" | "jb" | "jae" | "jl" | "jge" | "call" | "sys" => { need(1)?; imm = ev(&a[0], sy)? as u16; }
        _ => return Err(format!("unknown instruction '{op}'")),
    }
    let code = OPS.iter().position(|o| *o == name).ok_or("internal: opcode")? as u8;
    out.extend([code, x << 4 | y, imm as u8, (imm >> 8) as u8]);
    Ok(())
}
