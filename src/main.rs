mod asm;
mod daemons;
mod jobs;
mod npc;
mod shell;
#[cfg(test)]
mod tests;
mod vm;
mod world;

use daemons::{image, SERVICES};
use shell::{hex, unhex};
use std::io::{BufRead, Write};
use std::rc::Rc;
use vm::{dis1, reg, Cpu, Step, ORG};
use world::*;

const SAVE: &str = "save.txt";
const HELP: &str = "\
LOOK    hosts  finger [USER@]IP  ping IP  trace IP
        news  map  stats  history  goals
        mail              read your mail
        mail USER@IP TEXT  send some
CONNECT call IP PORT      talk to a service (~. hangs up)
        send IP PORT F    send a file's bytes, then talk
        upload F IP USER PW   store F as /tmp/F there
BUILD   (files live in ./work)
        asm F.s           assemble to F.bin
        dis SERVICE VER | dis F.bin
        src SERVICE VER   read a daemon's source
        dbg SERVICE VER F feed F to a private copy
        run F.bin         run it on your own machine
        crack HASH        dictionary attack
TIME    wait [N][m|h|d]   e.g. wait 3h
        save  quit
Ports: 23 telnet, 25 mail, 79 finger, 119 news. See MANUAL.md";

pub enum Act { Send(Packet), Run(Vec<u8>) }

pub struct Game { pub w: World, seed: u64, journal: Vec<String> }

impl Game {
    pub fn new(seed: u64) -> Game { Game { w: World::new(seed), seed, journal: vec![] } }
    pub fn act(&mut self, a: Act) {
        let t = self.w.now;
        match a {
            Act::Send(p) => {
                self.journal.push(format!("send {t} {} {} {} {} {} {}", p.sport, p.dst, p.dport, p.ttl, (p.kind == Kind::Ping) as u8, hex(&p.data)));
                self.w.send(p);
            }
            Act::Run(code) => {
                self.journal.push(format!("run {t} {}", hex(&code)));
                let me = self.w.me;
                self.w.spawn(me, Cpu::new(&code, false), 0, "local".into(), None, None);
            }
        }
    }
    pub fn dump(&self) -> String { format!("fakenet2 {}\n{}\nend {}\n", self.seed, self.journal.join("\n"), self.w.now) }
    pub fn load(s: &str) -> Option<Game> {
        let mut l = s.lines();
        let mut g = Game::new(l.next()?.strip_prefix("fakenet2 ")?.parse().ok()?);
        for line in l.filter(|l| !l.is_empty()) {
            let f: Vec<&str> = line.split(' ').collect();
            let n = |i: usize| f.get(i).and_then(|x| x.parse::<u64>().ok());
            g.w.run_until(n(1)?, false);
            match f[0] {
                "send" => {
                    let kind = if n(6)? == 1 { Kind::Ping } else { Kind::Data };
                    let p = Packet { src: g.w.my_ip(), sport: n(2)? as u16, dst: n(3)? as u16, dport: n(4)? as u16, ttl: n(5)? as u8, kind, data: unhex(f.get(7)?)?.into() };
                    g.act(Act::Send(p));
                }
                "run" => g.act(Act::Run(unhex(f.get(2)?)?)),
                "end" => {}
                _ => return None,
            }
        }
        g.w.inbox.clear();
        Some(g)
    }

    /// Sends one packet and collects what comes back on that port.
    pub fn talk(&mut self, dst: u16, dport: u16, sport: u16, data: &[u8]) -> Vec<Packet> {
        self.w.inbox.clear();
        let src = self.w.my_ip();
        self.act(Act::Send(Packet { src, sport, dst, dport, ttl: 32, kind: Kind::Data, data: Rc::from(data) }));
        self.listen(sport, 90)
    }
    fn listen(&mut self, sport: u16, patience: u64) -> Vec<Packet> {
        let (mut got, mut end) = (vec![], self.w.now + patience);
        while self.w.now < end {
            self.w.run_until(end, true);
            for p in std::mem::take(&mut self.w.inbox) {
                if p.dport == sport { got.push(p); end = self.w.now + 12; } // linger for stragglers
            }
        }
        got
    }
    fn probe(&mut self, dst: u16, ttl: u8) -> Option<(Packet, u64)> {
        let (src, t) = (self.w.my_ip(), self.w.now);
        let sport = self.port();
        self.w.inbox.clear();
        self.act(Act::Send(Packet { src, sport, dst, dport: 0, ttl, kind: Kind::Ping, data: Rc::from(&b""[..]) }));
        let end = t + 80;
        while self.w.now < end {
            self.w.run_until(end, true);
            for p in std::mem::take(&mut self.w.inbox) { if p.dport == sport { return Some((p, self.w.now - t)) } }
        }
        None
    }
    fn port(&self) -> u16 { 20000 + (self.journal.len() % 40000) as u16 }
}

pub fn crack(h: u32) -> Option<String> {
    for w in npc::WORDS.iter().chain(&["toor", "me", ""]) {
        if hash(w) == h { return Some(w.to_string()) }
        for d in 0..100 { let c = format!("{w}{d}"); if hash(&c) == h { return Some(c) } }
    }
    None
}

/// Runs a daemon privately on one packet and reports how it ended.
pub fn debug(svc: usize, ver: u8, input: &[u8]) -> String {
    let mut c = Cpu::new(image(svc, ver), false);
    let (mut o, mut trail, mut fed) = (String::new(), std::collections::VecDeque::new(), false);
    let end = loop {
        if trail.len() == 8 { trail.pop_front(); }
        let pc = c.pc as usize;
        trail.push_back(format!("  {pc:04x}  {}", c.mem.get(pc..pc + 4).map_or("??".into(), dis1)));
        if trail.len() > 200_000 { break "ran too long".to_string() }
        match c.step() {
            Step::Ok => {}
            Step::Halt => break "halted".into(),
            Step::Fault(e) => break format!("CRASH: {e}"),
            Step::Sys(0) => break "clean exit".into(),
            Step::Sys(1) if !fed => {
                fed = true;
                let n = input.len().min(c.r[1] as usize);
                c.r[0] = c.put(c.r[0], &input[..n]);
            }
            Step::Sys(1) => break "waiting for more input".into(),
            Step::Sys(8) => break "SHELL. it handed you a shell.".into(),
            Step::Sys(n) => {
                o += &format!("  syscall {} r0={:04x} r1={:04x}\n", asm::SYS.get(n as usize).unwrap_or(&"?"), c.r[0], c.r[1]);
                if n == 4 { break "sleeping (your code is running)".into() }
                c.r[0] = if n == 14 { 1 } else { 0 };
            }
        }
    };
    o += "last instructions:\n";
    for t in &trail { o += &format!("{t}\n") }
    for i in 0..8 { o += &format!("{}={:04x}{}", reg(i), c.r[i], if i == 3 { "\n" } else { " " }) }
    o += &format!("pc={:04x}\nstack:", c.pc);
    for i in 0..8u16 { o += &format!(" {:04x}", c.rw(c.r[7].wrapping_add(i * 2)).unwrap_or(0)) }
    format!("{o}\n=> {end}")
}

fn work(name: &str) -> Result<std::path::PathBuf, String> {
    if name.is_empty() || name.contains('/') || name.starts_with('.') { return Err("use a plain file name; files live in ./work".into()) }
    Ok(std::path::Path::new("work").join(name))
}
fn read(name: &str) -> Result<Vec<u8>, String> { std::fs::read(work(name)?).map_err(|e| format!("work/{name}: {e}")) }
/// Remote text can contain anything, so strip terminal control codes.
fn show(d: &[u8]) {
    let s: String = String::from_utf8_lossy(d).chars().filter(|c| *c == '\n' || !c.is_control()).collect();
    print!("{s}");
    let _ = std::io::stdout().flush();
}
fn svc_arg(name: &str, ver: &str) -> Result<(usize, u8), String> {
    let k = SERVICES.iter().position(|s| s.0 == name).ok_or("services: fingerd maild telnetd newsd")?;
    Ok((k, ver.parse().ok().filter(|v| (1..=daemons::MAXVER[k]).contains(v)).ok_or(format!("versions: 1 to {}", daemons::MAXVER[k]))?))
}
fn line(prompt: &str) -> Option<String> {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut b = vec![];
    let n = std::io::stdin().lock().read_until(b'\n', &mut b).ok()?;
    if n == 0 { return None }
    Some(String::from_utf8_lossy(&b).trim_end_matches(['\n', '\r']).to_string())
}

fn session(g: &mut Game, ip: u16, port: u16, first: Option<Vec<u8>>) {
    let sport = g.port();
    let mut next = first;
    if next.is_none() { println!("connected to {} port {port}. ~. hangs up.", ip_s(ip)); }
    loop {
        let data = match next.take() {
            Some(d) => d,
            None => match line("") {
                None => return,
                Some(l) if l == "~~." => b"~.\n".to_vec(), // passes a hangup to a relay
                Some(l) if l == "~." => { println!("hung up"); return }
                Some(l) => (l + "\n").into_bytes(),
            },
        };
        let got = g.talk(ip, port, sport, &data);
        if got.is_empty() { println!("(silence)") }
        for p in &got {
            if p.kind == Kind::Refused { println!("connection refused"); return }
            show(&p.data);
        }
    }
}

const GOALS: &[(&str, &str)] = &[
    ("shell", "get a shell on somebody else's machine"),
    ("exploit", "get one through a bug, not a password"),
    ("root", "become root"),
    ("snoop", "read somebody's mail"),
    ("relay", "connect onward through a machine you broke into"),
    ("clean", "clear a log before the admin reads it"),
    ("patch", "patch somebody's server for them"),
    ("router", "take a whole site off the network"),
    ("worm10", "have your own worm on 10 machines (lock id below 100)"),
    ("worm100", "have it on 100"),
    ("job", "do a job for a stranger (check your mail)"),
    ("job5", "do five"),
    ("raid", "get raided"),
];

fn map(w: &World) -> String {
    let mut grid = vec![vec![' '; 42]; 14];
    for s in &w.sites[1..] {
        let sick = s.hosts.iter().filter(|h| w.hosts[**h].procs.iter().any(|p| p.lock != 0)).count();
        let c = if !s.up { 'x' } else if sick * 2 > s.hosts.len() { '#' } else if sick > 0 { '*' } else if s.hosts.len() > 20 { 'O' } else { 'o' };
        grid[s.y as usize][s.x as usize] = c;
    }
    let me = &w.sites[World::site_of(w.my_ip())];
    grid[me.y as usize][me.x as usize] = '@';
    let mut o: String = grid.iter().map(|r| r.iter().collect::<String>().trim_end().to_string() + "\n").collect();
    o += "@ you  o site  O big site  x down\n* worms  # mostly worms";
    o
}

fn command(g: &mut Game, l: &str) -> Result<(), String> {
    let f: Vec<&str> = l.split_whitespace().collect();
    let a = |i: usize| f.get(i).copied().unwrap_or("");
    let ip = |i: usize| if a(i) == "me" { Ok(g.w.my_ip()) } else { parse_ip(a(i)).ok_or("expected an address like 3.1".to_string()) };
    match a(0) {
        "" => {}
        "help" => println!("{HELP}"),
        "hosts" => for k in &g.w.hosts[g.w.me].known { println!("{:8} {}", ip_s(*k), g.w.by_ip.get(k).map_or("?", |h| &g.w.hosts[*h].name)) },
        "finger" => {
            let (u, h) = a(1).split_once('@').unwrap_or(("", a(1)));
            let ip = parse_ip(h).ok_or("usage: finger [user@]3.1")?;
            let s = g.port();
            let got = g.talk(ip, 79, s, format!("{u}\n").as_bytes());
            if got.is_empty() { println!("(silence)") }
            for p in got { if p.kind == Kind::Refused { println!("connection refused") } else { show(&p.data) } }
        }
        "ping" => match g.probe(ip(1)?, 32) { Some((_, t)) => println!("{} is alive, {t} ticks", a(1)), None => println!("no answer") },
        "trace" => {
            let dst = ip(1)?;
            for ttl in 1..32 {
                match g.probe(dst, ttl) {
                    None => { println!("{ttl:2}  *  no answer"); break }
                    Some((p, t)) => {
                        println!("{ttl:2}  {:8} {t} ticks  {}", ip_s(p.src), g.w.by_ip.get(&p.src).map_or("?", |h| &g.w.hosts[*h].name));
                        if p.kind == Kind::Pong || p.src == dst { break }
                    }
                }
            }
        }
        "news" => {
            // The nearest news server is your own site's gateway.
            let (gw, s) = (g.w.my_ip() & 0xff00 | 1, g.port());
            let got = g.talk(gw, 119, s, b"10\n");
            if got.is_empty() { println!("the news server is not answering") }
            for p in got { show(&p.data) }
        }
        "mail" if a(1).is_empty() => match g.w.read_file(g.w.me, 0, "/mail/you") { Ok(d) => show(&d), Err(_) => println!("no mail yet") },
        "mail" => {
            let (u, h) = a(1).split_once('@').ok_or("usage: mail USER@IP TEXT")?;
            let (ip, s) = (parse_ip(h).ok_or("usage: mail USER@IP TEXT")?, g.port());
            let got = g.talk(ip, 25, s, format!("{u}\nyou: {}", f[2..].join(" ")).as_bytes());
            if got.is_empty() { println!("(silence)") }
            for p in got { if p.kind == Kind::Refused { println!("connection refused") } else { show(&p.data) } }
        }
        "call" => { let ip = ip(1)?; let port = a(2).parse().map_err(|_| "usage: call IP PORT")?; session(g, ip, port, None) }
        "send" => { let ip = ip(1)?; let port = a(2).parse().map_err(|_| "usage: send IP PORT FILE")?; let d = read(a(3))?; session(g, ip, port, Some(d)) }
        "upload" => {
            let (d, ip, s) = (read(a(1))?, ip(2)?, g.port());
            for p in g.talk(ip, 23, s, format!("{} {}\n", a(3), a(4)).as_bytes()) { show(&p.data) }
            for p in g.talk(ip, 23, s, format!("put /tmp/{} {}\n", a(1), hex(&d)).as_bytes()) { show(&p.data) }
            for p in g.talk(ip, 23, s, b"exit\n") { show(&p.data) }
        }
        "asm" => {
            let src = String::from_utf8_lossy(&read(a(1))?).to_string();
            let (code, _) = asm::assemble(&src)?;
            let out = format!("{}.bin", a(1).trim_end_matches(".s"));
            std::fs::write(work(&out)?, &code).map_err(|e| e.to_string())?;
            println!("work/{out}: {} bytes", code.len());
        }
        "dis" => {
            let code = if a(1).ends_with(".bin") { read(a(1))? } else { let (k, v) = svc_arg(a(1), a(2))?; image(k, v).to_vec() };
            for (i, c) in code.chunks_exact(4).enumerate() { println!("{:04x}  {}", ORG as usize + i * 4, dis1(c)) }
        }
        "src" => { let (k, v) = svc_arg(a(1), a(2))?; println!("{}", daemons::source(k, v).trim()) }
        "dbg" => { let (k, v) = svc_arg(a(1), a(2))?; println!("{}", debug(k, v, &read(a(3))?)) }
        "run" => { let d = read(a(1))?; g.act(Act::Run(d)); println!("started on your machine") }
        "crack" => match u32::from_str_radix(a(1), 16).ok().and_then(crack) { Some(p) => println!("password: {p}"), None => println!("not in the dictionary") },
        "map" => println!("{}", map(&g.w)),
        "stats" => {
            let w = &g.w;
            let s = &w.stats;
            println!("{}: {} hosts, {} sites, {:.0}% reachable", date(w.now), w.hosts.len(), w.sites.len() - 1, w.health() * 100.0);
            println!("you are {}, heat {}/100", ip_s(w.my_ip()), w.heat);
            println!("{} packets, {} mails, {} crashes, {} shells\n{} infections ever, {} admins fired", s.packets, s.mails, s.crashes, s.shells, s.worms, s.fired);
            for (id, n) in w.infected() { println!("  {} on {n} machines", w.worm_names.get(&id).cloned().unwrap_or(format!("lock {id}"))) }
        }
        "history" => for (t, m) in &g.w.history { println!("{:12} {m}", date(*t)) },
        "goals" => for (k, m) in GOALS { println!("[{}] {m}", if g.w.flags.contains(k) { 'x' } else { ' ' }) },
        "wait" => {
            let s = if f.len() > 1 { a(1) } else { "1d" };
            let (n, u) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
            let mul = match u { "m" => 1, "h" => 60, "" | "d" => DAY, "y" => 365 * DAY, _ => return Err("wait 30m, 3h, 10d or 1y".into()) };
            let n: u64 = n.parse().map_err(|_| "wait how long?")?;
            let unread = g.w.read_file(g.w.me, 0, "/mail/you").unwrap_or_default();
            let (end, seen, home) = (g.w.now.saturating_add(n.saturating_mul(mul)).min(g.w.now + 3650 * DAY), g.w.history.len(), g.w.my_ip());
            g.w.run_until(end, false);
            g.w.inbox.clear();
            for (t, m) in &g.w.history[seen..] { println!("{:12} {m}", date(*t)) }
            if g.w.read_file(g.w.me, 0, "/mail/you").unwrap_or_default() != unread { println!("you have new mail") }
            if home != g.w.my_ip() { println!("you have been raided. new address: {}", ip_s(g.w.my_ip())) }
        }
        "save" => { save(g)?; println!("saved") }
        c => return Err(format!("{c}? try help")),
    }
    Ok(())
}
fn save(g: &Game) -> Result<(), String> {
    std::fs::write("save.tmp", g.dump()).and_then(|_| std::fs::rename("save.tmp", SAVE)).map_err(|e| format!("save failed: {e}"))
}

fn main() {
    let arg = std::env::args().nth(1);
    let _ = std::fs::create_dir_all("work");
    let mut g = match std::fs::read_to_string(SAVE) {
        Ok(s) if arg.is_none() => {
            println!("replaying your save...");
            match Game::load(&s) { Some(g) => g, None => { eprintln!("{SAVE} is damaged or from another version of the game; move it away to start over"); return } }
        }
        Ok(_) => { eprintln!("{SAVE} exists; move it away to start a new world"); return }
        Err(_) => {
            let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(1, |d| d.as_nanos() as u64 >> 10);
            Game::new(arg.and_then(|a| a.parse().ok()).unwrap_or(t % 1_000_000))
        }
    };
    println!("\nFAKENET   {}   {} hosts\nyou are {}. type help, or goals.", date(g.w.now), g.w.hosts.len(), ip_s(g.w.my_ip()));
    loop {
        let Some(l) = line(&format!("\n{}> ", date(g.w.now))) else { break };
        if matches!(l.trim(), "quit" | "exit") { break }
        if let Err(e) = command(&mut g, l.trim()) { println!("{e}") }
        if let Err(e) = save(&g) { println!("{e}") }
    }
    if let Err(e) = save(&g) { println!("{e}") }
}
