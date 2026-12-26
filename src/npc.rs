//! Everyone else: growth, sysadmins, mail, forums, vendors and rival worm writers.
use crate::daemons::{rival_worm, MAXVER, SERVICES};
use crate::world::*;
use std::rc::Rc;

const FIRST: &[&str] = &["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi", "ivan", "judy", "ken", "linda", "mike", "nancy", "oscar", "peggy", "quinn", "rose", "sam", "tina", "ursula", "victor", "wendy", "xavier", "yuri", "zoe", "doug", "marge", "phil", "ruth"];
const SITES: &[&str] = &["mit", "ucb", "bbn", "sri", "ucla", "cmu", "utah", "harvard", "nasa", "rand", "isi", "purdue", "cornell", "rutgers", "wisc", "uiuc", "ucl", "cwi", "kth", "decwrl", "bell", "xerox", "sun", "ibm", "nrl", "brl", "lanl", "llnl", "cern", "mcvax"];
const HOSTN: &[&str] = &["vax", "zeus", "apollo", "gandalf", "frodo", "ernie", "bert", "kermit", "snoopy", "calvin", "hobbes", "athena", "hera", "orion", "vega", "pluto", "mars", "titan", "io", "moose", "yoda", "spock", "marvin", "zaphod", "trillian", "eeyore", "piglet", "hal", "deep", "gumby"];
pub const WORDS: &[&str] = &["password", "secret", "wizard", "dragon", "guest", "love", "computer", "unix", "gandalf", "enterprise", "coffee", "banana", "summer", "tiger", "hello", "sesame", "monkey", "pizza", "beatles", "starwars", "money", "jazz", "falcon", "merlin", "pepper", "cookie", "system", "manager", "field", "service"];
const WORMN: &[&str] = &["tapeworm", "gossip", "greedy", "lampr3y", "hydra", "sandworm", "wendigo", "crawler", "noodle", "mothra"];
const CODERS: &[&str] = &["phiber", "acidtrip", "mendax", "kingblotto", "taran", "nightstalker", "erikb"];
const CHAT: &[&str] = &[
    "lunch at noon?", "the printer is on fire again. actual fire this time.", "did you see the game?",
    "please stop running rogue on the vax during the day.", "my terminal only shows capital letters. HELP",
    "who ate my yogurt. it had my name on it.", "the tape backup is a tape of someone whistling.",
    "grant proposal is due friday and i have written the title.", "is the network down or is it just me",
    "i think the moose picture on the 3rd floor is watching us", "can you reboot it? i am in the basement and it is dark",
    "new coffee machine speaks TCP. it does not make coffee.", "the ftp site is slow today",
];
const FORUM: &[&str] = &[
    "vi or emacs? be civil this time", "selling: one (1) modem, slightly haunted", "anyone else hear the machine room humming in B flat?",
    "is it legal to read your own mail", "my finger daemon says rude things when i type a LOT of letters",
    "PSA: 'DEBUG' is not a password. some mailers disagree", "i do not believe this network will ever have 1000 hosts",
    "looking for people to play a text adventure by email", "first post", "why does every site have a machine called gandalf",
    "our admin reads the logs. all of them. clear yours", "gateways are always number 1. think about it",
];

impl World {
    fn weak_pw(&mut self) -> String {
        let w = *self.rng.pick(WORDS);
        if self.rng.chance(1, 3) { format!("{w}{}", self.rng.below(10)) } else { w.into() }
    }
    fn strong_pw(&mut self) -> String { (0..10).map(|_| (b'!' + self.rng.below(90) as u8) as char).filter(|c| *c != ' ').collect() }

    fn add_site(&mut self) -> usize {
        let i = self.sites.len();
        let base = SITES[(i - 1) % SITES.len()];
        let name = if i > SITES.len() { format!("{base}{}", (i - 1) / SITES.len() + 1) } else { base.to_string() };
        // New sites prefer well-connected routers that are up, so outages reshape the net.
        let mut links = vec![];
        for _ in 0..if i > 3 { 2 } else { 1 } {
            let pool: Vec<usize> = (1..i).filter(|s| self.sites[*s].up).flat_map(|s| vec![s; self.sites[s].links.len() + 1]).collect();
            if !pool.is_empty() {
                let l = *self.rng.pick(&pool);
                if !links.contains(&l) { links.push(l) }
            }
        }
        for &l in &links { self.sites[l].links.push(i) }
        let s = Site {
            name, x: self.rng.below(42) as i32, y: self.rng.below(14) as i32, links, up: true, down_since: 0, blocked: Default::default(),
            hosts: vec![], admin: self.rng.pick(FIRST).to_string(), skill: 5 + self.rng.below(90), incidents: 0, hired: self.day(),
        };
        self.sites.push(s);
        self.reroute();
        self.add_host(i);
        i
    }

    pub fn add_host(&mut self, s: usize) -> usize {
        let (hi, n) = (self.hosts.len(), self.sites[s].hosts.len());
        let ip = (s as u16) << 8 | (n as u16 + 1);
        let name = if n == 0 { format!("{}-gw", self.sites[s].name) } else {
            let k = self.rng.below(HOSTN.len());
            format!("{}{}.{}", HOSTN[k], n, self.sites[s].name)
        };
        // Admins who care install the current release; others use an old tape.
        let skill = self.sites[s].skill;
        let mut svcs = vec![];
        for k in 0..4 {
            if k == 3 && n != 0 { continue }
            let new = self.released[k];
            svcs.push(Svc { svc: k, ver: if new > 1 && !self.rng.chance(skill + 20, 120) { new - 1 } else { new } });
        }
        let pw = if self.rng.chance(skill, 100) { self.strong_pw() } else { self.weak_pw() };
        let mut users = vec![User { name: "root".into(), uid: 0, pw }];
        let mut files = std::collections::BTreeMap::new();
        for u in 0..2 + self.rng.below(3) {
            // A quarter of accounts belong to people who already exist elsewhere, and reuse their password.
            let (name, pw) = if !self.people.is_empty() && self.rng.chance(1, 4) {
                let p = self.rng.below(self.people.len());
                (self.people[p].0.clone(), self.people[p].1.clone())
            } else {
                let base = *self.rng.pick(FIRST);
                let k = self.people.iter().filter(|p| p.0.trim_end_matches(|c: char| c.is_ascii_digit()) == base).count();
                let pw = if self.rng.chance(6, 10) { self.weak_pw() } else { self.strong_pw() };
                (if k == 0 { base.into() } else { format!("{base}{k}") }, pw)
            };
            if users.iter().any(|x| x.name == name) { continue }
            let uid = 200 + u as u16;
            if self.rng.chance(1, 3) {
                let plan = self.rng.pick(CHAT).to_string();
                files.insert(format!("/home/{name}/.plan"), File { uid, data: plan.into_bytes() });
            }
            self.people.push((name.clone(), pw.clone(), hi));
            users.push(User { name, uid, pw });
        }
        let mut known = vec![];
        for _ in 0..12 {
            // Mostly neighbours, some far away.
            let k = if self.rng.chance(1, 3) && n > 0 { *self.rng.pick(&self.sites[s].hosts) } else { self.rng.below(hi.max(1)) };
            if k < hi {
                let kip = self.hosts[k].ip;
                if !known.contains(&kip) { known.push(kip) }
                let back = &mut self.hosts[k].known;
                if !back.contains(&ip) { if back.len() < 16 { back.push(ip) } else { let j = self.rng.below(16); back[j] = ip } }
            }
        }
        let nx = self.day() > 7 * 365 && self.rng.chance(1, 2);
        self.hosts.push(Host { ip, name, procs: vec![], svcs, files, users, log: vec![], known, down_until: 0, nx, suspicion: 0 });
        self.by_ip.insert(ip, hi);
        self.sites[s].hosts.push(hi);
        hi
    }

    pub fn genesis(&mut self) {
        // Site 0 is reserved so that no address is ever zero.
        self.sites.push(Site { name: "void".into(), x: 0, y: 0, links: vec![], up: false, down_since: 0, blocked: Default::default(), hosts: vec![], admin: "nobody".into(), skill: 0, incidents: 0, hired: 0 });
        for _ in 0..12 { self.add_site(); }
        for _ in 0..36 { let s = 1 + self.rng.below(12); self.add_host(s); }
        self.new_home();
        self.note(format!("{} hosts. Somebody lends you a terminal and a phone line.", self.hosts.len()));
        self.post("postmaster", "welcome to the network. be nice.".into());
        self.post("doug", "my finger daemon says rude things when i type a LOT of letters".into());
        self.post("wendy", "PSA: 'DEBUG' is not a password. some mailers disagree".into());
    }
    /// Gives the player a machine at a random live site.
    fn new_home(&mut self) {
        let live: Vec<usize> = (1..self.sites.len()).filter(|s| self.sites[*s].up && self.sites[*s].hosts.len() < 250).collect();
        let s = *self.rng.pick(&live);
        let h = self.add_host(s);
        self.hosts[h].name = format!("dialup.{}", self.sites[s].name);
        self.hosts[h].users = vec![User { name: "root".into(), uid: 0, pw: "toor".into() }, User { name: "you".into(), uid: 200, pw: "me".into() }];
        self.hosts[h].files.clear();
        self.hosts[h].svcs = vec![Svc { svc: 1, ver: 3 }, Svc { svc: 2, ver: 1 }];
        self.me = h;
    }

    pub fn set_router(&mut self, s: usize, up: bool) {
        self.sites[s].up = up;
        self.sites[s].down_since = self.now;
        self.reroute();
        let n = &self.sites[s].name;
        let msg = format!("{n} ({s}.x) {}", if up { "is back on the net" } else { "has dropped off the net" });
        self.note(msg.clone());
        self.post("noc", msg);
    }
    pub fn health(&self) -> f64 {
        // Share of sites the best-connected site can see.
        let n = self.sites.len();
        let best = (1..n).map(|a| (1..n).filter(|b| self.reachable(a, *b)).count()).max().unwrap_or(0);
        best as f64 / (n - 1) as f64
    }

    pub fn daily(&mut self) {
        let day = self.day();
        self.heat = self.heat.saturating_sub(1);
        self.panic *= 0.99;
        self.grow();
        self.vendors(day);
        self.admins();
        self.chatter();
        self.jobs();
        if day > 365 * 3 / 2 && self.rng.chance(1, 260) { self.release_worm(); }
        self.watch();
        if self.heat >= 100 { self.raid(); }
        if self.news.len() > 400 { self.news.drain(..200); }
    }

    fn grow(&mut self) {
        // About 60 hosts to 4000 in ten years if all goes well. Outages and worms scare people off.
        let n = self.hosts.len() as f64;
        self.growth += n * 0.0014 * self.health() * (1.0 - self.panic.min(0.9)) * (1.0 - n / 9000.0).max(0.0);
        while self.growth >= 1.0 {
            self.growth -= 1.0;
            if self.sites.len() < 160 && self.rng.chance(1, 22) { self.add_site(); continue }
            let live: Vec<usize> = (1..self.sites.len()).filter(|s| self.sites[*s].up && self.sites[*s].hosts.len() < 250).collect();
            if live.is_empty() { return }
            let s = *self.rng.pick(&live);
            self.add_host(s);
        }
    }

    fn vendors(&mut self, day: u64) {
        for k in 0..2 {
            let v = self.released[k];
            if v >= MAXVER[k] { continue }
            if self.fix_day[k] == 0 && self.reports[k] >= 3 && (v == 1 || day > self.release_day[k] + 700) {
                let d = 5 + self.rng.below(20) as u64;
                self.fix_day[k] = day + d;
                let m = format!("advisory: {} version {v} can be broken into. a fix is coming.", SERVICES[k].0);
                self.post("cert", m.clone());
                self.note(m);
            }
            let planned = day == [[0, 900, 2300], [0, 1100, 2700]][k][v as usize];
            if planned || (self.fix_day[k] != 0 && day >= self.fix_day[k]) {
                self.released[k] = v + 1;
                self.fix_day[k] = 0;
                self.release_day[k] = day;
                self.reports[k] = 0;
                let m = format!("{} version {} released", SERVICES[k].0, v + 1);
                self.post("vendor", format!("{m}. all known problems are solved, again."));
                self.note(m);
            }
        }
    }

    fn admins(&mut self) {
        for s in 1..self.sites.len() {
            let skill = self.sites[s].skill;
            if !self.sites[s].up {
                // Someone eventually walks over and turns it back on.
                if self.now - self.sites[s].down_since > 5 * DAY && self.rng.chance(skill + 10, 1500) { self.set_router(s, true); }
            }
            for i in 0..self.sites[s].hosts.len() {
                let hi = self.sites[s].hosts[i];
                if hi == self.me { continue }
                for k in 0..self.hosts[hi].svcs.len() {
                    let v = self.hosts[hi].svcs[k];
                    if v.ver < self.released[v.svc] && self.rng.chance(skill, 40000) { self.hosts[hi].svcs[k].ver += 1; }
                }
                let load = self.hosts[hi].procs.iter().filter(|p| p.lock != 0).count() as u32;
                let sus = self.hosts[hi].suspicion + load * 2;
                if sus > 0 && self.rng.chance(skill * (sus.min(10) as usize), 1600) { self.investigate(s, hi); }
            }
            // Management loses patience at most once a year.
            if self.sites[s].incidents > 12 && self.day() > self.sites[s].hired + 365 {
                self.sites[s].incidents = 0;
                self.sites[s].hired = self.day();
                self.stats.fired += 1;
                let new = self.rng.pick(FIRST).to_string();
                let old = std::mem::replace(&mut self.sites[s].admin, new.clone());
                self.sites[s].skill = (skill + 10 + self.rng.below(30)).min(95);
                let m = format!("{old} is no longer running {}. {new} is.", self.sites[s].name);
                self.post(&old, "so. does anyone have a job going?".into());
                self.note(m);
                for i in 0..self.sites[s].hosts.len() {
                    let hi = self.sites[s].hosts[i];
                    if hi != self.me { let pw = self.strong_pw(); self.hosts[hi].users[0].pw = pw; }
                }
            }
        }
    }

    /// An admin sits down at a machine and reads its log.
    fn investigate(&mut self, s: usize, hi: usize) {
        let skill = self.sites[s].skill;
        self.sites[s].incidents += 1;
        self.hosts[hi].suspicion = 0;
        let wormy: Vec<String> = self.hosts[hi].procs.iter().filter(|p| p.lock != 0).map(|p| p.name.clone()).collect();
        self.hosts[hi].procs.clear(); // reboot
        self.hosts[hi].down_until = self.now + 60;
        self.hosts[hi].files.remove("/tmp/worm");
        let log = std::mem::take(&mut self.hosts[hi].log);
        for k in 0..2 {
            let hit = wormy.iter().any(|n| n == SERVICES[k].0) || log.iter().any(|l| l.sus && l.msg.contains(SERVICES[k].0));
            let Some(j) = self.hosts[hi].svcs.iter().position(|x| x.svc == k) else { continue };
            if hit && self.hosts[hi].svcs[j].ver == self.released[k] { self.reports[k] += 1; }
            if hit && self.rng.chance(skill, 100) { self.hosts[hi].svcs[j].ver = self.released[k]; }
        }
        let mut srcs: Vec<u16> = log.iter().filter(|l| l.sus && l.src != 0).map(|l| l.src).collect();
        srcs.sort();
        srcs.dedup();
        for src in srcs {
            if Self::site_of(src) == s || !self.rng.chance(skill, 100) { continue }
            if src == self.my_ip() {
                self.sites[s].blocked.insert(src);
                self.heat += 8 + skill as u32 / 6;
                let m = format!("{} at {}: someone at {} is poking our machines. blocked.", self.sites[s].admin, self.sites[s].name, ip_s(src));
                self.post("security", m);
            } else if let Some(&o) = self.by_ip.get(&src) {
                // Phones the admin of the machine the trail leads to. Trails get followed, hop by hop.
                self.hosts[o].suspicion += 3;
            }
        }
    }

    fn chatter(&mut self) {
        let n = (self.hosts.len() / 12).clamp(4, 120);
        for _ in 0..n {
            let (a, b) = (self.rng.below(self.people.len()), self.rng.below(self.people.len()));
            let ((from, pw, fh), (to, _, th)) = (self.people[a].clone(), self.people[b].clone());
            let body = match self.rng.below(24) {
                0 => format!("can you check my files on {}? password is still {pw}", self.hosts[fh].name),
                1 if !self.news.is_empty() => format!("did you see this? \"{}\"", self.rng.pick(&self.news).2),
                2 => { let s = Self::site_of(self.hosts[fh].ip); format!("{} is {} the logs again", self.sites[s].admin, if self.sites[s].skill > 50 { "reading" } else { "ignoring" }) }
                _ => self.rng.pick(CHAT).to_string(),
            };
            let data: Rc<[u8]> = format!("{to}\n{from}: {body}").into_bytes().into();
            let t = self.now + self.rng.below(DAY as usize) as u64;
            let (src, dst) = (self.hosts[fh].ip, self.hosts[th].ip);
            self.at(t, Ev::Mail(src, dst, data));
        }
        if self.rng.chance(1, 4) {
            let (who, m) = (self.rng.pick(FIRST).to_string(), self.rng.pick(FORUM).to_string());
            self.post(&who, m);
        }
    }

    pub fn release_worm(&mut self) {
        // Rivals use whichever hole still has the most machines behind it.
        let count = |w: &World, k: usize, v: u8| w.hosts.iter().filter(|h| !h.nx && h.svcs.iter().any(|s| s.svc == k && s.ver == v)).count();
        let (a, b) = (count(self, 0, 1), count(self, 1, 2));
        if a.max(b) < 20 { return }
        self.worm_id += 1;
        let (id, nap) = (self.worm_id, 120 + self.rng.below(600) as u16);
        let name = format!("{}{}", self.rng.pick(WORMN), id - 100);
        let (coder, hunter) = (self.rng.pick(CODERS).to_string(), self.rng.chance(1, 2));
        let kind = (b > a) as u8;
        let (port, code) = rival_worm(kind, id, nap, hunter, &format!("{name} was here. greetz {coder}"));
        let h = self.rng.below(self.hosts.len());
        let src = self.hosts[h].ip;
        for _ in 0..12 {
            let d = self.rng.below(self.hosts.len());
            let (sport, dst) = (self.new_port(), self.hosts[d].ip);
            self.send(Packet { src, sport, dst, dport: port, ttl: 32, kind: Kind::Data, data: code.clone().into() });
        }
        self.worm_names.insert(id, name.clone());
        self.post(&coder, format!("say hello to {name}.{}", if hunter { " it eats other worms." } else { "" }));
        self.note(format!("{coder} releases {name}"));
    }

    fn watch(&mut self) {
        let inf = self.infected();
        let total: usize = inf.values().sum();
        self.panic = (self.panic + total as f64 / self.hosts.len() as f64 * 0.02).min(0.9);
        if inf.iter().any(|(id, n)| *id < 100 && *n >= 10) { self.flags.insert("worm10"); }
        if inf.iter().any(|(id, n)| *id < 100 && *n >= 100) { self.flags.insert("worm100"); }
        let n = self.hosts.len();
        let first: [(&'static str, bool, String); 6] = [
            ("h.worm", total > n / 10, format!("a tenth of the network ({total} machines) is running somebody's worm")),
            ("h.half", total > n / 2, format!("half the network ({total} machines) is infected. it makes the evening news")),
            ("h.500", n >= 500, "500 hosts. the forum says it will never reach 1000".into()),
            ("h.1000", n >= 1000, "1000 hosts. the forum says it was obvious all along".into()),
            ("h.2500", n >= 2500, "2500 hosts. a company buys the word 'cyber'".into()),
            ("h.split", self.health() < 0.7, "the network splits into pieces".into()),
        ];
        for (f, hit, msg) in first {
            if hit && self.flags.insert(f) { self.post("daily bugle", msg.clone()); self.note(msg); }
        }
    }

    /// Too much heat: the player loses the machine and starts again from a new address.
    fn raid(&mut self) {
        let (old, ip) = (self.me, self.my_ip());
        for h in &mut self.hosts { h.procs.retain(|p| p.conn.is_none_or(|c| c.0 != ip)); }
        self.hosts[old].procs.clear();
        self.hosts[old].down_until = u64::MAX;
        self.new_home();
        self.job = None;
        self.heat = 0;
        self.flags.insert("raid");
        self.post("security", format!("the line behind {} has been cut. sleep well.", ip_s(ip)));
        self.note(format!("Men in suits take your terminal. You find another one, at {}.", ip_s(self.my_ip())));
    }
}
