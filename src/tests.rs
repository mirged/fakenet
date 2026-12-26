//! SPOILERS: these tests contain working exploits for every bug.
use crate::asm::assemble;
use crate::world::*;
use crate::*;

fn target(g: &mut Game, k: usize, ver: u8, nx: bool) -> u16 {
    let me = g.w.me;
    let hi = (0..g.w.hosts.len()).find(|h| *h != me && World::site_of(g.w.hosts[*h].ip) != World::site_of(g.w.my_ip())).unwrap();
    g.w.hosts[hi].nx = nx;
    g.w.hosts[hi].svcs.iter_mut().find(|s| s.svc == k).unwrap().ver = ver;
    g.w.hosts[hi].ip
}
fn text(v: Vec<Packet>) -> String { v.iter().map(|p| String::from_utf8_lossy(&p.data).to_string()).collect() }
fn bin(s: &str) -> Vec<u8> { assemble(s).unwrap().0 }

fn finger1() -> Vec<u8> { bin(".org 0x800\n.space 64,'A'\n.word go\ngo: mov sp, 0xe00\nsys SHELL") }
fn maint() -> u16 { (assemble(&daemons::source(0, 2)).unwrap().1["maint"]) as u16 }
fn finger2() -> Vec<u8> { bin(&format!(".space 96,'A'\n.word 0x5ec5\n.word {}", maint())) }
fn mail2() -> Vec<u8> { bin(".org 0x800\n.byte '#',0,0x80\n.space 48,'A'\n.word go\ngo: mov sp,0xe00\nsys SHELL") }

#[test]
fn honest_use_works() {
    let mut g = Game::new(7);
    let ip = target(&mut g, 0, 1, false);
    assert!(text(g.talk(ip, 79, 30000, b"\n")).contains("root"));
    assert!(text(g.talk(ip, 25, 30001, b"root\nhi")).contains("250"));
    assert!(text(g.talk(ip, 25, 30002, b"nosuch\nhi")).contains("550"));
    assert!(text(g.talk(ip, 23, 30003, b"root wrong\n")).contains("incorrect"));
    assert!(g.probe(ip, 32).is_some());
}

#[test]
fn every_exploit_works_only_where_it_should() {
    // (service, version, payload, noexec, expect shell, uid)
    let cases = [
        (0, 1, finger1(), false, true, 0), (0, 1, finger1(), true, false, 0), (0, 2, finger1(), false, false, 0),
        (0, 2, finger2(), false, true, 99), (0, 2, finger2(), true, true, 99), (0, 3, finger2(), false, false, 0),
        (1, 1, b"DEBUG".to_vec(), true, true, 0), (1, 2, b"DEBUG".to_vec(), false, false, 0),
        (1, 2, mail2(), false, true, 0), (1, 2, mail2(), true, false, 0), (1, 3, mail2(), false, false, 0),
    ];
    for (i, (k, v, pay, nx, want, uid)) in cases.into_iter().enumerate() {
        let mut g = Game::new(7);
        let ip = target(&mut g, k, v, nx);
        let port = SERVICES[k].1;
        let got = text(g.talk(ip, port, 30000, &pay));
        assert_eq!(got.contains("$ "), want, "case {i}: {got}");
        if want { assert!(text(g.talk(ip, port, 30000, b"id\n")).contains(&format!("uid={uid} ")), "case {i}"); }
    }
}

#[test]
fn relay_and_routers() {
    let mut g = Game::new(7);
    let ip = target(&mut g, 1, 1, false);
    let me = g.w.me;
    let far = g.w.hosts.iter().enumerate().find(|(i, h)| *i != me && h.ip >> 8 != ip >> 8 && h.ip & 255 == 1 && h.ip >> 8 != g.w.my_ip() >> 8).unwrap().1.ip;
    let fh = g.w.by_ip[&far];
    g.w.hosts[fh].svcs.iter_mut().find(|s| s.svc == 1).unwrap().ver = 1;
    g.talk(ip, 25, 30000, b"DEBUG");
    g.talk(ip, 25, 30000, format!("connect {} 25\n", ip_s(far)).as_bytes());
    assert!(text(g.talk(ip, 25, 30000, b"DEBUG")).contains("-gw"));
    // The far machine must see the relay, not us.
    let log = &g.w.hosts[fh].log;
    assert!(log.iter().any(|l| l.src == ip) && !log.iter().any(|l| l.src == g.w.my_ip()));
    assert!(g.probe(far, 32).is_some());
    g.talk(ip, 25, 30000, b"ifdown\n");
    assert!(!g.w.sites[(far >> 8) as usize].up);
    assert!(g.probe(far, 32).is_none());
}

#[test]
fn rival_worms_spread() {
    for kind in [0u8, 1] {
        let mut w = World::new(11);
        for h in &mut w.hosts { for s in &mut h.svcs { if s.svc == 0 { s.ver = if kind == 0 { 1 } else { 3 } } if s.svc == 1 { s.ver = if kind == 1 { 2 } else { 3 } } } }
        w.release_worm();
        w.run_until(3 * DAY, false);
        let n: usize = w.infected().values().sum();
        assert!(n > 15, "kind {kind} reached only {n}");
    }
}

#[test]
fn saves_replay_exactly() {
    let mut g = Game::new(5);
    let ip = target_ip(&g);
    g.talk(ip, 79, 30000, b"root\n");
    g.w.run_until(700 * DAY, false);
    g.talk(ip, 25, 30001, b"DEBUG");
    g.act(Act::Run(bin("go: mov r0, 50\nsys SLEEP\njmp go")));
    g.w.run_until(800 * DAY, false);
    let h = Game::load(&g.dump()).unwrap();
    let sig = |g: &Game| (g.w.now, g.w.hosts.len(), g.w.stats.packets, g.w.stats.crashes, g.w.rng.0, g.w.history.clone());
    assert_eq!(sig(&g), sig(&h));
}
#[test]
fn busy_saves_replay_exactly() {
    for seed in 1..=6u64 {
        let mut g = Game::new(seed);
        let mut r = Rng(seed + 99);
        for i in 0..400u16 {
            let ip = g.w.hosts[r.below(45)].ip;
            match r.below(6) {
                0 => { g.probe(ip, 32); }
                1 => { g.talk(ip, 79, 30000 + i, &finger1()); g.talk(ip, 79, 30000 + i, b"ps\n"); }
                2 => { g.talk(ip, 25, 30000 + i, b"DEBUG"); g.talk(ip, 25, 30000 + i, b"clearlog\n"); }
                3 => { let t = g.w.now + r.below(5000) as u64; g.w.run_until(t, false); g.w.inbox.clear(); }
                _ => { g.talk(ip, 119, 30000 + i, b"3\n"); }
            }
        }
        let h = Game::load(&g.dump()).unwrap();
        let sig = |g: &Game| (g.w.now, g.w.rng.0, g.w.stats.packets, g.w.stats.crashes, g.w.stats.shells, g.w.heat, g.w.my_ip(), g.w.history.clone(), g.w.hosts.iter().map(|h| (h.log.len(), h.procs.len(), h.suspicion)).collect::<Vec<_>>());
        assert!(sig(&g) == sig(&h), "seed {seed} diverged");
    }
}
fn target_ip(g: &Game) -> u16 { g.w.hosts[if g.w.me == 0 { 1 } else { 0 }].ip }

#[test]
fn heat_gets_you_raided() {
    let mut g = Game::new(9);
    let old = g.w.my_ip();
    g.w.heat = 150;
    g.w.run_until(DAY * 2, false);
    assert_ne!(old, g.w.my_ip());
    assert!(g.probe(g.w.sites[1].hosts.first().map(|h| g.w.hosts[*h].ip).unwrap(), 32).is_some());
}

#[test]
fn garbage_never_breaks_the_simulator() {
    let mut r = Rng(1234567);
    for k in 0..4 { for v in 1..=daemons::MAXVER[k] { for _ in 0..300 {
        let n = r.below(1500);
        let mut d: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
        if r.chance(1, 2) && n > 3 { d[0] = b'#' }
        debug(k, v, &d);
    } } }
    let mut g = Game::new(3);
    for i in 0..300u16 {
        let d: Vec<u8> = (0..r.below(900)).map(|_| r.next() as u8).collect();
        g.act(Act::Run(d.clone()));
        let ip = g.w.hosts[r.below(40)].ip;
        g.talk(ip, SERVICES[r.below(4)].1, 30000 + i, &d);
    }
}

#[test]
fn every_kind_of_job_can_be_done() {
    use crate::jobs::What;
    let mut seen = vec![];
    for seed in 1..=8u64 {
        let mut g = Game::new(seed);
        g.w.released = [2, 2, 1, 1];
        for _ in 0..60 {
            g.w.run_until(g.w.now + DAY, false);
            let Some(j) = &g.w.job else { continue };
            let (what, t, d, svc, code, user) = (j.what, j.target, j.drop, j.svc, j.code.clone(), j.user.clone());
            // Offer must have arrived as mail. Then break in through whichever hole is there.
            g.w.run_until(g.w.now + 60, false);
            let me = g.w.me;
            assert!(String::from_utf8_lossy(&g.w.read_file(me, 0, "/mail/you").unwrap()).contains(&user));
            let (ip, dip) = (g.w.hosts[t].ip, g.w.hosts[d].ip);
            let ver = |g: &Game, k: usize| g.w.hosts[t].svcs.iter().find(|s| s.svc == k).unwrap().ver;
            let (port, pay) = match (ver(&g, 0), ver(&g, 1)) { (_, 1) => (25, b"DEBUG".to_vec()), (_, 2) => (25, mail2()), (1, _) => (79, finger1()), _ => continue };
            if what != What::Steal {
                g.talk(dip, 25, 41000, format!("{user}\nyou: done").as_bytes());
                assert!(g.w.job.is_some(), "{what:?} paid without work");
            }
            assert!(text(g.talk(ip, port, 40000, &pay)).contains("$ "));
            let cmd = match what { What::Steal => "cat /usr/ledger".into(), What::Plant => format!("write /tmp/card {code}"), What::Outage => "ifdown".into(), What::Fix => format!("patch {}", SERVICES[svc].0) };
            let out = text(g.talk(ip, port, 40000, format!("{cmd}\n").as_bytes()));
            let msg = if what == What::Steal { out } else { "done".into() };
            if !g.w.reachable(World::site_of(g.w.my_ip()), World::site_of(dip)) { g.w.job = None; continue }
            g.talk(dip, 25, 40001, format!("{user}\nyou: {msg}").as_bytes());
            assert!(g.w.job.is_none(), "{what:?} not accepted: {msg}");
            seen.push(format!("{what:?}"));
        }
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 4, "{seen:?}");
}

fn decade(seed: u64) {
    let mut w = World::new(seed);
    let mut o = String::new();
    for y in 1..=10 {
        w.run_until(y * 365 * DAY, false);
        let vuln = |k: usize, v: u8| w.hosts.iter().filter(|h| h.svcs.iter().any(|s| s.svc == k && s.ver == v)).count();
        o += &format!("{} hosts {} infected {:?} f1 {} f2 {} m1 {} m2 {} fired {}\n", 1983 + y, w.hosts.len(), w.infected(), vuln(0, 1), vuln(0, 2), vuln(1, 1), vuln(1, 2), w.stats.fired);
    }
    for (t, m) in w.history.iter().filter(|h| !h.1.contains("no longer")) { o += &format!("  {} {m}\n", date(*t)); }
    println!("seed {seed}\n{o}");
    assert!(w.hosts.len() > 1000);
}
#[test]
#[ignore = "slow: ten simulated years"]
fn a_decade_1() { decade(1) }
#[test]
#[ignore = "slow: ten simulated years"]
fn a_decade_2() { decade(2) }
#[test]
#[ignore = "slow: ten simulated years"]
fn a_decade_3() { decade(3) }
