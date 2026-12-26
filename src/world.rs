//! The network: hosts, sites, packets, processes and the event queue.
//! Everything is deterministic, so a save file is a seed plus your inputs.
use crate::daemons::{image, SERVICES};
use crate::vm::{Cpu, Step};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque};
use std::rc::Rc;

pub const DAY: u64 = 1440; // one tick is one minute
const SLICE: u32 = 2000;
const CPU_LIMIT: u32 = 60_000;
pub const MAX_PROCS: usize = 16;

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545F4914F6CDD1D) >> 16
    }
    pub fn below(&mut self, n: usize) -> usize { if n == 0 { 0 } else { (self.next() % n as u64) as usize } }
    pub fn chance(&mut self, num: usize, den: usize) -> bool { self.below(den) < num }
    pub fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T { &v[self.below(v.len())] }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind { Data, Ping, Pong, Refused, Expired }

#[derive(Clone, Debug)]
pub struct Packet { pub src: u16, pub sport: u16, pub dst: u16, pub dport: u16, pub ttl: u8, pub kind: Kind, pub data: Rc<[u8]> }

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Wait { Run, Recv(u16, u16), Sleep, Shell }

pub struct Proc {
    pub pid: u32,
    pub cpu: Cpu,
    pub uid: u16,
    pub name: String,
    /// (peer ip, peer port, local port)
    pub conn: Option<(u16, u16, u16)>,
    pub inbox: VecDeque<Rc<[u8]>>,
    pub wait: Wait,
    pub lock: u16,
    pub budget: u32,
    pub gen: u32,
    /// Shell relaying to another machine: (ip, port, our port)
    pub proxy: Option<(u16, u16, u16)>,
}

#[derive(Clone)]
pub struct User { pub name: String, pub uid: u16, pub pw: String }
#[derive(Clone)]
pub struct File { pub uid: u16, pub data: Vec<u8> }
pub struct LogE { pub tick: u64, pub src: u16, pub msg: String, pub sus: bool }
#[derive(Clone, Copy)]
pub struct Svc { pub svc: usize, pub ver: u8 }

pub struct Host {
    pub ip: u16,
    pub name: String,
    pub procs: Vec<Proc>,
    pub svcs: Vec<Svc>,
    pub files: BTreeMap<String, File>,
    pub users: Vec<User>,
    pub log: Vec<LogE>,
    pub known: Vec<u16>,
    pub down_until: u64,
    pub nx: bool,
    pub suspicion: u32,
}

pub struct Site {
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub links: Vec<usize>,
    pub up: bool,
    pub down_since: u64,
    pub blocked: BTreeSet<u16>,
    pub hosts: Vec<usize>,
    pub admin: String,
    pub skill: usize,
    pub incidents: u32,
    pub hired: u64,
}

pub enum Ev { Deliver(Packet), Run(usize, u32, u32), Mail(u16, u16, Rc<[u8]>), Day }
struct Item(u64, u64, Ev);
impl PartialEq for Item { fn eq(&self, o: &Self) -> bool { (self.0, self.1) == (o.0, o.1) } }
impl Eq for Item {}
impl PartialOrd for Item { fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(o)) } }
impl Ord for Item { fn cmp(&self, o: &Self) -> std::cmp::Ordering { (self.0, self.1).cmp(&(o.0, o.1)) } }

#[derive(Default)]
pub struct Stats { pub packets: u64, pub crashes: u64, pub mails: u64, pub shells: u64, pub worms: u64, pub fired: u64 }

pub struct World {
    pub now: u64,
    pub rng: Rng,
    pub hosts: Vec<Host>,
    pub sites: Vec<Site>,
    pub by_ip: BTreeMap<u16, usize>,
    next: Vec<Vec<u8>>, // next[from][to] = neighbouring site, 255 = unreachable
    queue: BinaryHeap<Reverse<Item>>,
    seq: u64,
    pid: u32,
    port: u16,
    pub me: usize,
    pub inbox: Vec<Packet>,
    pub news: Vec<(u64, String, String)>,
    pub history: Vec<(u64, String)>,
    pub flags: BTreeSet<&'static str>,
    pub released: [u8; 4],
    pub reports: [u32; 4],
    pub fix_day: [u64; 4],
    pub release_day: [u64; 4],
    pub heat: u32,
    pub panic: f64,
    pub growth: f64,
    pub worm_id: u16,
    pub worm_names: BTreeMap<u16, String>,
    pub people: Vec<(String, String, usize)>, // name, password, host
    pub stats: Stats,
    pub job: Option<crate::jobs::Job>,
    pub jobs_done: u32,
}

pub fn ip_s(ip: u16) -> String { format!("{}.{}", ip >> 8, ip & 255) }
pub fn parse_ip(s: &str) -> Option<u16> {
    let (a, b) = s.split_once('.')?;
    Some((a.parse::<u8>().ok()? as u16) << 8 | b.parse::<u8>().ok()? as u16)
}
pub fn date(t: u64) -> String {
    let d = t / DAY;
    let (y, mut d) = (1983 + d / 365, d % 365);
    for (m, n) in [("Jan", 31), ("Feb", 28), ("Mar", 31), ("Apr", 30), ("May", 31), ("Jun", 30), ("Jul", 31), ("Aug", 31), ("Sep", 30), ("Oct", 31), ("Nov", 30), ("Dec", 31)] {
        if d < n { return format!("{} {m} {y}", d + 1) }
        d -= n;
    }
    unreachable!()
}
pub fn hash(pw: &str) -> u32 {
    pw.bytes().fold(0x811c9dc5u32, |h, b| (h ^ b as u32).wrapping_mul(0x01000193).rotate_left(5))
}

impl World {
    pub fn new(seed: u64) -> World {
        let mut w = World {
            now: 0, rng: Rng(seed | 1 << 40), hosts: vec![], sites: vec![], by_ip: BTreeMap::new(), next: vec![],
            queue: BinaryHeap::new(), seq: 0, pid: 100, port: 1024, me: 0, inbox: vec![], news: vec![], history: vec![],
            flags: BTreeSet::new(), released: [1; 4], reports: [0; 4], fix_day: [0; 4], release_day: [0; 4], heat: 0, panic: 0.0,
            growth: 0.0, worm_id: 100, worm_names: BTreeMap::new(), people: vec![], stats: Stats::default(), job: None, jobs_done: 0,
        };
        w.genesis();
        w.at(DAY, Ev::Day);
        w
    }
    pub fn at(&mut self, t: u64, e: Ev) {
        self.seq += 1;
        self.queue.push(Reverse(Item(t, self.seq, e)));
    }
    pub fn day(&self) -> u64 { self.now / DAY }
    pub fn note(&mut self, s: String) { self.history.push((self.now, s)); }
    pub fn post(&mut self, who: &str, s: String) {
        self.news.push((self.now, who.into(), s));
    }
    pub fn my_ip(&self) -> u16 { self.hosts[self.me].ip }
    pub fn infected(&self) -> BTreeMap<u16, usize> {
        let mut m = BTreeMap::new();
        for h in &self.hosts { for p in &h.procs { if p.lock != 0 { *m.entry(p.lock).or_insert(0) += 1; } } }
        m
    }

    /// Runs until tick `t`, or until a packet arrives for the player if `stop` is set.
    pub fn run_until(&mut self, t: u64, stop: bool) {
        while let Some(Reverse(i)) = self.queue.peek() {
            if i.0 > t { break }
            // Finish the whole tick before handing over, or replays would order events differently.
            if stop && !self.inbox.is_empty() && i.0 > self.now { return }
            let Some(Reverse(Item(at, _, ev))) = self.queue.pop() else { break };
            self.now = at;
            match ev {
                Ev::Deliver(p) => self.deliver(p),
                Ev::Run(h, pid, gen) => self.run(h, pid, gen),
                Ev::Mail(a, b, d) => { let sp = self.new_port(); self.send(Packet { src: a, sport: sp, dst: b, dport: 25, ttl: 32, kind: Kind::Data, data: d }) }
                Ev::Day => { self.daily(); self.at(at + DAY, Ev::Day); }
            }
        }
        if stop && !self.inbox.is_empty() { return }
        self.now = t;
    }

    // ---- routing ----

    pub fn reroute(&mut self) {
        let n = self.sites.len();
        self.next = vec![vec![255; n]; n];
        for dst in 0..n {
            if !self.sites[dst].up { continue }
            let mut q = VecDeque::from([dst]);
            self.next[dst][dst] = dst as u8;
            while let Some(s) = q.pop_front() {
                for &l in &self.sites[s].links {
                    if self.sites[l].up && self.next[l][dst] == 255 { self.next[l][dst] = s as u8; q.push_back(l); }
                }
            }
        }
    }
    pub fn site_of(ip: u16) -> usize { (ip >> 8) as usize }
    pub fn reachable(&self, a: usize, b: usize) -> bool {
        self.next.get(a).and_then(|r| r.get(b)).is_some_and(|n| *n != 255)
    }

    /// Walks the packet through the routers, then schedules its arrival.
    pub fn send(&mut self, mut p: Packet) {
        self.stats.packets += 1;
        let (mut s, d) = (Self::site_of(p.src), Self::site_of(p.dst));
        let mut t = self.now + 1;
        if s != d {
            loop {
                if s >= self.sites.len() || d >= self.sites.len() || !self.sites[s].up { return }
                p.ttl = p.ttl.saturating_sub(1);
                if p.ttl == 0 {
                    if p.kind == Kind::Ping {
                        let r = Packet { src: (s as u16) << 8 | 1, sport: 0, dst: p.src, dport: p.sport, ttl: 32, kind: Kind::Expired, data: p.data };
                        self.at(t, Ev::Deliver(r));
                    }
                    return;
                }
                if s == d { break }
                let n = self.next[s][d];
                if n == 255 { return }
                s = n as usize;
                t += 1;
            }
        }
        if self.sites.get(d).is_some_and(|x| x.blocked.contains(&p.src)) { return }
        self.at(t, Ev::Deliver(p));
    }
    pub fn new_port(&mut self) -> u16 {
        self.port = if self.port >= 65000 { 1024 } else { self.port + 1 };
        self.port
    }

    fn deliver(&mut self, p: Packet) {
        let Some(&hi) = self.by_ip.get(&p.dst) else { return };
        if self.hosts[hi].down_until > self.now { return }
        let back = |kind, data| Packet { src: p.dst, sport: p.dport, dst: p.src, dport: p.sport, ttl: 32, kind, data };
        if p.kind == Kind::Ping { let r = back(Kind::Pong, p.data.clone()); return self.send(r) }
        if p.dport >= 1024 {
            // A client socket: a relaying shell, or the player's terminal.
            let hit = self.hosts[hi].procs.iter().position(|q| q.proxy.is_some_and(|x| x == (p.src, p.sport, p.dport)));
            if let Some(i) = hit {
                let q = &self.hosts[hi].procs[i];
                let (Some(c), pid) = (q.conn, q.pid) else { return };
                let data = if p.kind == Kind::Refused {
                    self.hosts[hi].procs[i].proxy = None;
                    Rc::from(&b"connection refused\n$ "[..])
                } else { p.data };
                let _ = pid;
                self.send(Packet { src: p.dst, sport: c.2, dst: c.0, dport: c.1, ttl: 32, kind: Kind::Data, data });
            } else if hi == self.me { self.inbox.push(p) }
            return;
        }
        if p.kind != Kind::Data { return }
        let conn = (p.src, p.sport, p.dport);
        if let Some(q) = self.hosts[hi].procs.iter_mut().find(|q| q.conn == Some(conn)) {
            q.inbox.push_back(p.data);
            if matches!(q.wait, Wait::Recv(..) | Wait::Shell) {
                q.gen += 1;
                let (pid, gen) = (q.pid, q.gen);
                self.at(self.now, Ev::Run(hi, pid, gen));
            }
            return;
        }
        let Some(v) = self.hosts[hi].svcs.iter().find(|s| SERVICES[s.svc].1 == p.dport).copied() else {
            let r = back(Kind::Refused, Rc::from(&b""[..]));
            return self.send(r);
        };
        if self.hosts[hi].procs.len() >= MAX_PROCS { return } // too loaded to answer
        // fingerd dropped root privileges in version 2.
        let uid = if v.svc == 0 && v.ver >= 2 { 99 } else { 0 };
        let cpu = Cpu::new(image(v.svc, v.ver), self.hosts[hi].nx);
        self.spawn(hi, cpu, uid, SERVICES[v.svc].0.into(), Some(conn), Some(p.data));
    }

    pub fn spawn(&mut self, hi: usize, cpu: Cpu, uid: u16, name: String, conn: Option<(u16, u16, u16)>, first: Option<Rc<[u8]>>) -> u32 {
        self.pid += 1;
        let pid = self.pid;
        self.hosts[hi].procs.push(Proc {
            pid, cpu, uid, name, conn, inbox: first.into_iter().collect(), wait: Wait::Run, lock: 0, budget: CPU_LIMIT, gen: 0, proxy: None,
        });
        self.at(self.now, Ev::Run(hi, pid, 0));
        pid
    }

    pub fn log(&mut self, hi: usize, src: u16, msg: String, sus: bool) {
        let tick = self.now;
        let l = &mut self.hosts[hi].log;
        if l.len() >= 40 { l.remove(0); }
        l.push(LogE { tick, src, msg, sus });
    }

    // ---- processes ----

    fn run(&mut self, hi: usize, pid: u32, gen: u32) {
        let Some(i) = self.hosts[hi].procs.iter().position(|p| p.pid == pid) else { return };
        if self.hosts[hi].procs[i].gen != gen { return }
        let mut p = self.hosts[hi].procs.remove(i);
        let alive = self.slice(hi, &mut p);
        if alive {
            let i = i.min(self.hosts[hi].procs.len());
            self.hosts[hi].procs.insert(i, p);
        }
    }
    fn block(&mut self, hi: usize, p: &mut Proc, w: Wait, ticks: u64) -> bool {
        p.wait = w;
        p.gen += 1;
        self.at(self.now + ticks, Ev::Run(hi, p.pid, p.gen));
        true
    }
    fn reply(&mut self, hi: usize, p: &Proc, d: Vec<u8>) {
        if let Some((ip, port, lport)) = p.conn {
            let src = self.hosts[hi].ip;
            self.send(Packet { src, sport: lport, dst: ip, dport: port, ttl: 32, kind: Kind::Data, data: d.into() });
        }
    }
    fn peer(p: &Proc) -> u16 { p.conn.map_or(0, |c| c.0) }

    /// Runs one time slice. Returns false when the process is gone.
    fn slice(&mut self, hi: usize, p: &mut Proc) -> bool {
        match p.wait {
            Wait::Shell => {
                let Some(d) = p.inbox.pop_front() else { return false }; // idle timeout
                if !self.shell_input(hi, p, &d) { return false }
                let t = if p.inbox.is_empty() { 3 * DAY } else { 0 };
                return self.block(hi, p, Wait::Shell, t);
            }
            Wait::Recv(ptr, max) => {
                p.cpu.r[0] = match p.inbox.pop_front() {
                    Some(d) => p.cpu.put(ptr, &d[..d.len().min(max as usize)]),
                    None => 0xffff,
                };
            }
            _ => {}
        }
        let was = std::mem::replace(&mut p.wait, Wait::Run);
        if was != Wait::Run { p.budget = CPU_LIMIT }
        for _ in 0..SLICE {
            match p.cpu.step() {
                Step::Ok => {}
                Step::Halt => return false,
                Step::Fault(e) => {
                    self.stats.crashes += 1;
                    self.log(hi, Self::peer(p), format!("{} crashed: {e}", p.name), true);
                    self.hosts[hi].suspicion += 1;
                    return false;
                }
                Step::Sys(n) => match self.syscall(hi, p, n) { Some(alive) => return alive, None => {} },
            }
        }
        if p.budget <= SLICE {
            self.log(hi, Self::peer(p), format!("{} killed: cpu limit", p.name), true);
            return false;
        }
        p.budget -= SLICE;
        self.block(hi, p, Wait::Run, 1)
    }

    /// None: carry on. Some(alive): the slice is over.
    fn syscall(&mut self, hi: usize, p: &mut Proc, n: u16) -> Option<bool> {
        let r = p.cpu.r;
        match n {
            0 => return Some(false),
            1 => {
                if let Some(d) = p.inbox.pop_front() {
                    p.cpu.r[0] = p.cpu.put(r[0], &d[..d.len().min(r[1] as usize)]);
                } else if p.conn.is_none() { p.cpu.r[0] = 0xffff }
                else { return Some(self.block(hi, p, Wait::Recv(r[0], r[1]), 2 * DAY / 24)) }
            }
            2 => { let d = p.cpu.slice(r[0], r[1]); self.reply(hi, p, d) }
            3 => {
                let (src, sport, data) = (self.hosts[hi].ip, self.new_port(), p.cpu.slice(r[2], r[3]).into());
                self.send(Packet { src, sport, dst: r[0], dport: r[1], ttl: 32, kind: Kind::Data, data });
                return Some(self.block(hi, p, Wait::Sleep, 1)); // the wire takes time
            }
            4 => return Some(self.block(hi, p, Wait::Sleep, r[0].max(1) as u64)),
            5 => p.cpu.r[0] = self.rng.next() as u16,
            6 => p.cpu.r[0] = self.hosts[hi].ip,
            7 => p.cpu.r[0] = self.hosts[hi].known.get(r[0] as usize).copied().unwrap_or(0),
            8 => {
                self.stats.shells += 1;
                let from = Self::peer(p);
                let sus = p.name != "telnetd";
                self.log(hi, from, format!("{} started a shell, uid {}", p.name, p.uid), sus);
                if sus { self.hosts[hi].suspicion += 1 }
                if from == self.my_ip() && hi != self.me {
                    self.flags.insert("shell");
                    if p.uid == 0 { self.flags.insert("root"); }
                    if sus { self.flags.insert("exploit"); }
                }
                p.name = "sh".into();
                let b = format!("{} (FN-OS)\n$ ", self.hosts[hi].name);
                self.reply(hi, p, b.into_bytes());
                return Some(self.block(hi, p, Wait::Shell, if p.inbox.is_empty() { 3 * DAY } else { 0 }));
            }
            9 => {
                let taken = r[0] != 0 && self.hosts[hi].procs.iter().any(|q| q.lock == r[0]);
                if !taken {
                    if r[0] != 0 && p.lock == 0 { self.stats.worms += 1; p.conn = None; }
                    p.lock = r[0];
                }
                p.cpu.r[0] = taken as u16;
            }
            10 => p.cpu.r[0] = self.hosts[hi].procs.get(r[0] as usize).map_or(0xffff, |q| q.lock),
            11 => {
                let before = self.hosts[hi].procs.len();
                let uid = p.uid;
                self.hosts[hi].procs.retain(|q| r[0] == 0 || q.lock != r[0] || (uid != 0 && q.uid != uid));
                p.cpu.r[0] = (before - self.hosts[hi].procs.len()) as u16;
            }
            12 => {
                let q = String::from_utf8_lossy(&p.cpu.slice(r[0], r[1])).trim().to_string();
                let d = self.finger(hi, &q);
                self.reply(hi, p, d.into_bytes());
            }
            13 => { let d = p.cpu.slice(r[0], r[1]); self.mail_in(hi, p, &d) }
            14 => {
                let l = String::from_utf8_lossy(&p.cpu.slice(r[0], r[1])).to_string();
                let (u, pw) = l.trim().split_once(' ').unwrap_or((l.trim(), ""));
                let hit = self.hosts[hi].users.iter().find(|x| x.name == u && x.pw == pw).map(|x| x.uid);
                if let Some(uid) = hit { p.uid = uid }
                let u: String = u.chars().take(16).collect();
                self.log(hi, Self::peer(p), format!("login {} for {u}", if hit.is_some() { "ok" } else { "FAILED" }), hit.is_none());
                if hit.is_none() { self.hosts[hi].suspicion += 1 }
                p.cpu.r[0] = hit.is_none() as u16;
            }
            15 => {
                let d = self.news_page(&String::from_utf8_lossy(&p.cpu.slice(r[0], r[1])));
                self.reply(hi, p, d.into_bytes());
            }
            16 => {
                let m: String = String::from_utf8_lossy(&p.cpu.slice(r[0], r[1].min(60))).chars().filter(|c| !c.is_control()).collect();
                self.log(hi, Self::peer(p), format!("{}: {m}", p.name), true);
                self.hosts[hi].suspicion += 1;
            }
            17 => p.cpu.r[0] = self.now as u16,
            18 => p.cpu.r[0] = Self::peer(p),
            19 => {
                let name = String::from_utf8_lossy(&p.cpu.slice(r[0], r[1].min(40))).to_string();
                let data = p.cpu.slice(r[2], r[3]);
                p.cpu.r[0] = !self.write_file(hi, p.uid, &name, data) as u16;
            }
            20 => {
                let name = String::from_utf8_lossy(&p.cpu.slice(r[0], r[1].min(40))).to_string();
                p.cpu.r[0] = match self.read_file(hi, p.uid, &name) {
                    Ok(d) => p.cpu.put(r[2], &d[..d.len().min(r[3] as usize)]),
                    Err(_) => 0xffff,
                };
            }
            _ => p.cpu.r[0] = 0xffff,
        }
        None
    }

    // ---- services the kernel provides ----

    pub fn write_file(&mut self, hi: usize, uid: u16, name: &str, data: Vec<u8>) -> bool {
        let h = &mut self.hosts[hi];
        let ok = match h.files.get(name) {
            Some(f) => uid == 0 || f.uid == uid,
            None => uid == 0 || name.starts_with("/tmp/"),
        };
        if !ok || name.is_empty() || (h.files.len() >= 64 && !h.files.contains_key(name)) { return false }
        h.files.insert(name.into(), File { uid, data });
        true
    }
    pub fn read_file(&self, hi: usize, uid: u16, name: &str) -> Result<Vec<u8>, &'static str> {
        let h = &self.hosts[hi];
        if name == "/etc/passwd" {
            return Ok(h.users.iter().map(|u| format!("{}:{:08x}:{}\n", u.name, hash(&u.pw), u.uid)).collect::<String>().into_bytes());
        }
        let f = h.files.get(name).ok_or("no such file")?;
        if name.starts_with("/mail/") && uid != 0 && uid != f.uid { return Err("permission denied") }
        Ok(f.data.clone())
    }
    fn finger(&self, hi: usize, q: &str) -> String {
        let h = &self.hosts[hi];
        if q.is_empty() {
            return format!("[{}]\n{}", h.name, h.users.iter().map(|u| format!("{}\n", u.name)).collect::<String>());
        }
        match h.users.iter().find(|u| u.name == q) {
            Some(u) => {
                let plan = h.files.get(&format!("/home/{}/.plan", u.name)).map(|f| String::from_utf8_lossy(&f.data).to_string());
                format!("login: {} (uid {})\nplan: {}\n", u.name, u.uid, plan.unwrap_or("no plan.".into()))
            }
            None => format!("{}: no such user\n", q.chars().take(32).collect::<String>()),
        }
    }
    /// Mail format: "user\n" then the text.
    fn mail_in(&mut self, hi: usize, p: &Proc, d: &[u8]) {
        let s = String::from_utf8_lossy(d).to_string();
        let (to, body) = s.split_once('\n').unwrap_or((s.trim(), ""));
        let Some(uid) = self.hosts[hi].users.iter().find(|u| u.name == to.trim()).map(|u| u.uid) else {
            return self.reply(hi, p, b"550 no such user\n".to_vec());
        };
        self.stats.mails += 1;
        let entry = format!("--- {} from {}\n{}\n", date(self.now), ip_s(Self::peer(p)), body.trim());
        let f = self.hosts[hi].files.entry(format!("/mail/{}", to.trim())).or_insert(File { uid, data: vec![] });
        f.data.extend(entry.into_bytes());
        if f.data.len() > 1800 {
            // Keep the newest messages, cutting at a message boundary.
            let from = f.data.len() - 1400;
            let cut = f.data[from..].windows(4).position(|w| w == b"--- ").map_or(from, |i| from + i);
            f.data.drain(..cut);
        }
        self.reply(hi, p, b"250 delivered\n".to_vec());
        self.job_mail(hi, to.trim(), body);
    }
    fn news_page(&self, q: &str) -> String {
        let n: usize = q.trim().parse().unwrap_or(8).clamp(1, 30);
        let s = self.news.len().saturating_sub(n);
        self.news[s..].iter().map(|(t, who, m)| format!("{} <{who}> {m}\n", date(*t))).collect()
    }
}
