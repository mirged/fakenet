//! Strangers with jobs. Offers and answers are ordinary mail on the simulated network.
use crate::daemons::SERVICES;
use crate::world::*;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum What { Steal, Plant, Outage, Fix }
pub struct Job { pub what: What, pub target: usize, pub svc: usize, pub code: String, pub user: String, pub drop: usize, pub due: u64 }

impl World {
    fn mail_me(&mut self, from: usize, who: &str, body: String) {
        let (a, b) = (self.hosts[from].ip, self.my_ip());
        self.at(self.now + 5, Ev::Mail(a, b, format!("you\n{who}: {body}").into_bytes().into()));
    }

    pub fn jobs(&mut self) {
        if let Some(j) = &self.job {
            if self.day() <= j.due { return }
            let (d, u) = (j.drop, j.user.clone());
            self.job = None;
            self.mail_me(d, &u, "too slow. forget we spoke.".into());
            return;
        }
        if self.day() > 1 && !self.rng.chance(1, 4) { return }
        let my = Self::site_of(self.my_ip());
        let ok: Vec<usize> = (0..self.hosts.len()).filter(|h| {
            let x = &self.hosts[*h];
            let s = Self::site_of(x.ip);
            *h != self.me && s != my && x.down_until <= self.now && self.reachable(my, s) && !self.sites[s].blocked.contains(&self.my_ip())
        }).collect();
        if ok.len() < 2 { return }
        let drop = *self.rng.pick(&ok);
        // Targets have at least one known hole, so every job can be done.
        let holes: Vec<usize> = ok.iter().copied().filter(|h| *h != drop && self.hosts[*h].svcs.iter().any(|s| s.svc < 2 && s.ver < 3)).collect();
        if holes.is_empty() { return }
        let mut target = *self.rng.pick(&holes);
        let mut what = [What::Steal, What::Steal, What::Plant, What::Outage, What::Fix][self.rng.below(if self.jobs_done == 0 { 2 } else { 5 })];
        let (mut svc, code) = (0, format!("{:06x}", self.rng.next() & 0xffffff));
        if what == What::Outage {
            let s = Self::site_of(self.hosts[target].ip);
            let gw = self.sites[s].hosts[0];
            if s == Self::site_of(self.hosts[drop].ip) || !holes.contains(&gw) { what = What::Plant } else { target = gw }
        }
        if what == What::Fix {
            match self.hosts[target].svcs.iter().find(|s| s.svc < 2 && s.ver < self.released[s.svc]) { Some(s) => svc = s.svc, None => what = What::Steal }
        }
        let ip = ip_s(self.hosts[target].ip);
        let ask = match what {
            What::Steal => {
                let uid = self.hosts[target].users.last().map_or(0, |u| u.uid);
                self.hosts[target].files.insert("/usr/ledger".into(), File { uid, data: format!("private. reference {code}").into_bytes() });
                format!("there is a file /usr/ledger on {ip}. mail me the reference number in it.")
            }
            What::Plant => format!("leave a file /tmp/card on {ip} that says {code}. i want them to know. then mail me 'done'."),
            What::Outage => format!("i need site {}.x off the network. mail me 'done' while it is down.", Self::site_of(self.hosts[target].ip)),
            What::Fix => format!("i run {ip} and lost the root password. embarrassing. break in, patch {}, mail me 'done'.", SERVICES[svc].0),
        };
        let user = self.hosts[drop].users.last().map_or("root".into(), |u| u.name.clone());
        let due = self.day() + 45;
        self.mail_me(drop, &user, format!("{ask} you have 45 days. i am {user}@{}.", ip_s(self.hosts[drop].ip)));
        self.job = Some(Job { what, target, svc, code, user, drop, due });
    }

    /// Called for every delivered mail; `body` is what the recipient sees.
    pub fn job_mail(&mut self, hi: usize, to: &str, body: &str) {
        let Some(j) = &self.job else { return };
        if hi != j.drop || to != j.user { return }
        let h = &self.hosts[j.target];
        let done = match j.what {
            What::Steal => body.contains(&j.code),
            // Chatter from strangers must not count as a report.
            _ if !body.contains("done") => return,
            What::Plant => h.files.get("/tmp/card").is_some_and(|f| String::from_utf8_lossy(&f.data).contains(&j.code)),
            What::Outage => !self.sites[Self::site_of(h.ip)].up,
            What::Fix => h.svcs.iter().any(|s| s.svc == j.svc && s.ver == self.released[j.svc]),
        };
        if !done {
            if j.what != What::Steal { let (d, u) = (j.drop, j.user.clone()); self.mail_me(d, &u, "no it isn't. i checked.".into()); }
            return;
        }
        let Some(j) = self.job.take() else { return };
        self.jobs_done += 1;
        self.heat = self.heat.saturating_sub(25);
        self.flags.insert("job");
        if self.jobs_done >= 5 { self.flags.insert("job5"); }
        let t = loop { let t = self.rng.below(self.hosts.len()); if t != self.me { break t } };
        let tip = format!("good. some people have forgotten your name. a present: root on {} is {}", ip_s(self.hosts[t].ip), self.hosts[t].users[0].pw);
        self.mail_me(j.drop, &j.user, tip);
    }
}
