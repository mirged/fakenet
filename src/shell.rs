//! The remote shell. It only ever sees packets; so does the player.
use crate::daemons::{MAXVER, SERVICES};
use crate::vm::Cpu;
use crate::world::*;
use std::rc::Rc;

pub fn hex(d: &[u8]) -> String { d.iter().map(|b| format!("{b:02x}")).collect() }
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() { return None }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

const HELP: &str = "id ls cat FILE rm FILE write FILE TEXT ps kill PID
hosts who log uname exit  connect IP PORT (~. to hang up)
put FILE HEX, run FILE
root only: clearlog, passwd USER NEW, patch SERVICE,
 halt, and on a gateway (x.1): ifdown, ifup\n";

impl World {
    /// Handles one packet of shell input. Returns false when the shell exits.
    pub fn shell_input(&mut self, hi: usize, p: &mut Proc, d: &[u8]) -> bool {
        let line = String::from_utf8_lossy(d).trim_end_matches(['\n', '\0']).to_string();
        if let Some((ip, port, lport)) = p.proxy {
            if line.trim() == "~." {
                p.proxy = None;
                self.out(hi, p, "hung up\n$ ");
            } else {
                let src = self.hosts[hi].ip;
                self.send(Packet { src, sport: lport, dst: ip, dport: port, ttl: 32, kind: Kind::Data, data: Rc::from(d) });
            }
            return true;
        }
        let mut exit = false;
        let mut o = self.shell_cmd(hi, p, line.trim(), &mut exit);
        if exit { o.push_str("bye\n") } else if p.proxy.is_none() { o.push_str("$ ") }
        self.out(hi, p, &o);
        !exit
    }
    fn out(&mut self, hi: usize, p: &Proc, s: &str) {
        let Some((ip, port, lport)) = p.conn else { return };
        let src = self.hosts[hi].ip;
        self.send(Packet { src, sport: lport, dst: ip, dport: port, ttl: 32, kind: Kind::Data, data: Rc::from(s.as_bytes()) });
    }
    fn shell_cmd(&mut self, hi: usize, p: &mut Proc, line: &str, exit: &mut bool) -> String {
        let (c, rest) = line.split_once(' ').unwrap_or((line, ""));
        let rest = rest.trim();
        let (a, b) = rest.split_once(' ').unwrap_or((rest, ""));
        let root = p.uid == 0;
        let from = p.conn.map_or(0, |c| c.0);
        let by_me = from == self.my_ip() && hi != self.me;
        const NO: &str = "permission denied\n";
        match c {
            "" => String::new(),
            "help" => HELP.into(),
            "exit" => { *exit = true; String::new() }
            "id" => format!("uid={} {}\n", p.uid, self.hosts[hi].users.iter().find(|u| u.uid == p.uid).map_or("nobody", |u| &u.name)),
            "uname" => {
                let h = &self.hosts[hi];
                let v: String = h.svcs.iter().map(|s| format!(" {}/{}", SERVICES[s.svc].0, s.ver)).collect();
                format!("FN-OS {} {}{}{v}\n", h.name, ip_s(h.ip), if h.nx { " noexec-stack" } else { "" })
            }
            "ls" => {
                let mut s = String::from("/etc/passwd\n");
                for (n, f) in &self.hosts[hi].files { if n.starts_with(a) { s += &format!("{n}  {}b uid {}\n", f.data.len(), f.uid) } }
                s
            }
            "cat" => match self.read_file(hi, p.uid, a) {
                Ok(d) => {
                    if by_me && a.starts_with("/mail/") { self.flags.insert("snoop"); }
                    String::from_utf8_lossy(&d).trim_end().to_string() + "\n"
                }
                Err(e) => format!("{a}: {e}\n"),
            },
            "write" => if self.write_file(hi, p.uid, a, b.as_bytes().to_vec()) { String::new() } else { NO.into() },
            "put" => match unhex(b) {
                None => "bad hex\n".into(),
                Some(d) => if self.write_file(hi, p.uid, a, d) { "stored\n".into() } else { NO.into() },
            },
            "run" => match self.read_file(hi, p.uid, a) {
                Err(e) => format!("{a}: {e}\n"),
                Ok(_) if self.hosts[hi].procs.len() + 1 >= MAX_PROCS => "too many processes\n".into(),
                Ok(d) => format!("pid {}\n", self.spawn(hi, Cpu::new(&d, false), p.uid, a.into(), None, None)),
            },
            "rm" => {
                let ok = self.hosts[hi].files.get(a).is_some_and(|f| root || f.uid == p.uid);
                if ok { self.hosts[hi].files.remove(a); String::new() } else { NO.into() }
            }
            "ps" => {
                let me = (p.pid, p.uid, p.name.clone(), p.lock);
                let mut v: Vec<_> = self.hosts[hi].procs.iter().map(|q| (q.pid, q.uid, q.name.clone(), q.lock)).collect();
                v.push(me);
                v.iter().map(|(pid, uid, n, l)| {
                    let tag = if *l != 0 { format!("  [worm? lock {l}]") } else { String::new() };
                    format!("{pid:6} uid {uid:3} {n}{tag}\n")
                }).collect()
            }
            "kill" => {
                let pid: u32 = a.parse().unwrap_or(0);
                let n = self.hosts[hi].procs.len();
                self.hosts[hi].procs.retain(|q| q.pid != pid || (!root && q.uid != p.uid));
                if self.hosts[hi].procs.len() < n { "killed\n".into() } else { "no such process, or not yours\n".into() }
            }
            "hosts" => self.hosts[hi].known.iter().map(|ip| {
                format!("{:8} {}\n", ip_s(*ip), self.by_ip.get(ip).map_or("?", |h| &self.hosts[*h].name))
            }).collect(),
            "who" => {
                let mut s = format!("uid {} from {}\n", p.uid, ip_s(from));
                for q in &self.hosts[hi].procs {
                    if let (Wait::Shell, Some(c)) = (q.wait, q.conn) { s += &format!("uid {} from {}\n", q.uid, ip_s(c.0)) }
                }
                s
            }
            "log" => self.hosts[hi].log.iter().rev().take(15).rev().map(|l| format!("{} {} {}\n", date(l.tick), ip_s(l.src), l.msg)).collect(),
            "connect" => {
                let (Some(ip), Ok(port)) = (parse_ip(a), b.trim().parse::<u16>()) else { return "usage: connect IP PORT\n".into() };
                let lport = self.new_port();
                p.proxy = Some((ip, port, lport));
                if by_me { self.flags.insert("relay"); }
                format!("relaying to {a} port {port}, ~. hangs up\n")
            }
            "clearlog" | "passwd" | "patch" | "halt" | "ifdown" | "ifup" if !root => NO.into(),
            "clearlog" => {
                self.hosts[hi].log.clear();
                self.hosts[hi].suspicion = 0;
                if by_me { self.flags.insert("clean"); }
                "log is empty\n".into()
            }
            "passwd" => match self.hosts[hi].users.iter_mut().find(|u| u.name == a) {
                Some(u) if !b.is_empty() => { u.pw = b.trim().into(); "changed\n".into() }
                _ => "usage: passwd USER NEW\n".into(),
            },
            "patch" => {
                let Some(k) = SERVICES.iter().position(|s| s.0 == a) else { return "which service?\n".into() };
                let new = self.released[k].min(MAXVER[k]);
                match self.hosts[hi].svcs.iter_mut().find(|s| s.svc == k) {
                    Some(s) if s.ver < new => {
                        s.ver = new;
                        if by_me { self.flags.insert("patch"); }
                        format!("{a} is now version {new}\n")
                    }
                    Some(_) => "no newer version has been released\n".into(),
                    None => "not installed here\n".into(),
                }
            }
            "halt" => {
                *exit = true;
                self.hosts[hi].procs.clear();
                self.hosts[hi].down_until = self.now + DAY;
                "going down for a day\n".into()
            }
            "ifdown" | "ifup" => {
                let ip = self.hosts[hi].ip;
                if ip & 255 != 1 { return "this machine is not a gateway\n".into() }
                let s = Self::site_of(ip);
                let up = c == "ifup";
                if self.sites[s].up == up { return "no change\n".into() }
                if !up && by_me { self.flags.insert("router"); }
                // Let the reply leave before the router dies.
                self.out(hi, p, if up { "router up\n" } else { "router going down. so is this session.\n" });
                self.set_router(s, up);
                String::new()
            }
            _ => format!("{c}: not found (try help)\n"),
        }
    }
}
