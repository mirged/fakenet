//! The FN-16: a 16-bit CPU. 8 registers (r6 = fp, r7 = sp), 4 KiB of memory,
//! fixed 4-byte instructions: opcode, (a<<4 | b), imm lo, imm hi.
pub const MEM: usize = 4096;
pub const STACK_TOP: u16 = 0x0E00;
pub const ORG: u16 = 0x0100;

pub const OPS: &[&str] = &[
    "nop", "halt", "movi", "mov", "addi", "add", "sub", "mul", "and", "or", "xor", "shl", "shr",
    "ldb", "ldw", "stb", "stw", "push", "pop", "cmpi", "cmp", "jmp", "jz", "jnz", "jb", "jae",
    "jl", "jge", "call", "callr", "ret", "sys", "jmpr",
];

#[derive(Clone, Debug, PartialEq)]
pub enum Step { Ok, Halt, Sys(u16), Fault(String) }

#[derive(Clone)]
pub struct Cpu {
    pub r: [u16; 8],
    pub pc: u16,
    pub z: bool,
    pub b: bool,
    pub l: bool,
    pub mem: Vec<u8>,
    /// If set, only addresses below this may execute (no-exec stack and data).
    pub exec_end: u16,
}

impl Cpu {
    pub fn new(code: &[u8], nx: bool) -> Cpu {
        let mut mem = vec![0; MEM];
        let n = code.len().min(MEM - ORG as usize);
        mem[ORG as usize..ORG as usize + n].copy_from_slice(&code[..n]);
        let mut r = [0; 8];
        r[7] = STACK_TOP;
        let exec_end = if nx { ORG + n as u16 } else { MEM as u16 };
        Cpu { r, pc: ORG, z: false, b: false, l: false, mem, exec_end }
    }
    pub fn rb(&self, a: u16) -> Result<u8, String> {
        self.mem.get(a as usize).copied().ok_or_else(|| format!("bad read at {a:04x}"))
    }
    pub fn rw(&self, a: u16) -> Result<u16, String> {
        Ok(self.rb(a)? as u16 | (self.rb(a.wrapping_add(1))? as u16) << 8)
    }
    pub fn wb(&mut self, a: u16, v: u8) -> Result<(), String> {
        match self.mem.get_mut(a as usize) {
            Some(m) => { *m = v; Ok(()) }
            None => Err(format!("bad write at {a:04x}")),
        }
    }
    pub fn ww(&mut self, a: u16, v: u16) -> Result<(), String> {
        self.wb(a, v as u8)?;
        self.wb(a.wrapping_add(1), (v >> 8) as u8)
    }
    pub fn slice(&self, p: u16, n: u16) -> Vec<u8> {
        let s = (p as usize).min(MEM);
        let e = (s + n as usize).min(MEM);
        self.mem[s..e].to_vec()
    }
    /// Copies as much as fits; returns the byte count.
    pub fn put(&mut self, p: u16, d: &[u8]) -> u16 {
        let s = (p as usize).min(MEM);
        let n = d.len().min(MEM - s);
        self.mem[s..s + n].copy_from_slice(&d[..n]);
        n as u16
    }
    fn push(&mut self, v: u16) -> Result<(), String> {
        self.r[7] = self.r[7].wrapping_sub(2);
        self.ww(self.r[7], v)
    }
    fn pop(&mut self) -> Result<u16, String> {
        let v = self.rw(self.r[7])?;
        self.r[7] = self.r[7].wrapping_add(2);
        Ok(v)
    }
    pub fn step(&mut self) -> Step {
        match self.exec() { Ok(s) => s, Err(e) => Step::Fault(e) }
    }
    fn flags(&mut self, x: u16, y: u16) {
        self.z = x == y;
        self.b = x < y;
        self.l = (x as i16) < (y as i16);
    }
    fn exec(&mut self) -> Result<Step, String> {
        let pc = self.pc as usize;
        if pc + 4 > MEM { return Err(format!("bad pc {pc:04x}")); }
        if self.pc >= self.exec_end { return Err(format!("no-exec violation at pc {pc:04x}")); }
        let op = self.mem[pc];
        let (a, b) = ((self.mem[pc + 1] >> 4 & 7) as usize, (self.mem[pc + 1] & 7) as usize);
        let i = u16::from_le_bytes([self.mem[pc + 2], self.mem[pc + 3]]);
        self.pc += 4;
        let (ra, rb) = (self.r[a], self.r[b]);
        match op {
            0 => {}
            1 => return Ok(Step::Halt),
            2 => self.r[a] = i,
            3 => self.r[a] = rb,
            4 => self.r[a] = ra.wrapping_add(i),
            5 => self.r[a] = ra.wrapping_add(rb),
            6 => self.r[a] = ra.wrapping_sub(rb),
            7 => self.r[a] = ra.wrapping_mul(rb),
            8 => self.r[a] = ra & rb,
            9 => self.r[a] = ra | rb,
            10 => self.r[a] = ra ^ rb,
            11 => self.r[a] = ra.checked_shl(rb as u32).unwrap_or(0),
            12 => self.r[a] = ra.checked_shr(rb as u32).unwrap_or(0),
            13 => self.r[a] = self.rb(rb.wrapping_add(i))? as u16,
            14 => self.r[a] = self.rw(rb.wrapping_add(i))?,
            15 => self.wb(ra.wrapping_add(i), rb as u8)?,
            16 => self.ww(ra.wrapping_add(i), rb)?,
            17 => self.push(ra)?,
            18 => self.r[a] = self.pop()?,
            19 => self.flags(ra, i),
            20 => self.flags(ra, rb),
            21 => self.pc = i,
            22 => if self.z { self.pc = i },
            23 => if !self.z { self.pc = i },
            24 => if self.b { self.pc = i },
            25 => if !self.b { self.pc = i },
            26 => if self.l { self.pc = i },
            27 => if !self.l { self.pc = i },
            28 => { self.push(self.pc)?; self.pc = i }
            29 => { self.push(self.pc)?; self.pc = ra }
            30 => self.pc = self.pop()?,
            31 => return Ok(Step::Sys(i)),
            32 => self.pc = ra,
            _ => return Err(format!("illegal instruction {op:02x} at pc {pc:04x}")),
        }
        Ok(Step::Ok)
    }
}

pub fn reg(r: usize) -> &'static str { ["r0", "r1", "r2", "r3", "r4", "r5", "fp", "sp"][r & 7] }

pub fn dis1(m: &[u8]) -> String {
    let (a, b) = (reg((m[1] >> 4) as usize), reg(m[1] as usize));
    let i = u16::from_le_bytes([m[2], m[3]]);
    let Some(op) = OPS.get(m[0] as usize) else { return format!(".byte {:02x} {:02x} {:02x} {:02x}", m[0], m[1], m[2], m[3]) };
    match m[0] {
        0 | 1 | 30 => op.to_string(),
        2 => format!("mov {a}, 0x{i:x}"),
        4 => format!("add {a}, {}", i as i16),
        19 => format!("cmp {a}, 0x{i:x}"),
        3 | 5..=12 | 20 => format!("{op} {a}, {b}"),
        13 | 14 => format!("{op} {a}, [{b}+0x{i:x}]"),
        15 | 16 => format!("{op} [{a}+0x{i:x}], {b}"),
        17 | 18 | 29 | 32 => format!("{op} {a}"),
        31 => format!("sys {}", crate::asm::SYS.get(i as usize).copied().unwrap_or("?")),
        _ => format!("{op} 0x{i:x}"),
    }
}
