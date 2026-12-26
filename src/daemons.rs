//! Network daemons, in FN-16 assembly. The bugs are real: nothing in the
//! simulator knows what an "exploit" is.
use crate::asm::assemble;
use std::sync::OnceLock;

/// Reads one packet to NETBUF, then copies a line to r0 with no bounds check.
const GETS: &str = "
gets:   push r0
        mov r0, NETBUF
        mov r1, 1024
        sys RECV
        mov r2, r0          ; bytes received
        pop r1              ; destination
        mov r3, NETBUF
        cmp r2, 0xffff
        jz gdone
gloop:  cmp r2, 0
        jz gdone
        ldb r4, [r3]
        cmp r4, '\\n'
        jz gdone
        stb [r1], r4
        add r1, 1
        add r3, 1
        sub r2, 1
        jmp gloop
gdone:  mov r4, 0
        stb [r1], r4
        ret
strlen: mov r1, 0
sl1:    ldb r2, [r0]
        cmp r2, 0
        jz sl2
        add r0, 1
        add r1, 1
        jmp sl1
sl2:    ret
";

const FINGER1: &str = "
.equ NETBUF, 0x800
start:  call handle
        sys EXIT
handle: sub sp, 64          ; char name[64]
        mov r0, sp
        call gets
        mov r0, sp
        call strlen
        mov r0, sp
        sys FINGER
        add sp, 64
        ret
";

const FINGER2: &str = "
.equ NETBUF, 0x800
.equ COOKIE, 0x5ec5
start:  call handle
        sys EXIT
handle: mov r5, COOKIE      ; new in v2: stack cookie
        push r5
        sub sp, 96          ; char name[96]
        mov r0, sp
        call gets
        mov r0, sp
        call strlen
        mov r0, sp
        sys FINGER
        add sp, 96
        pop r5
        cmp r5, COOKIE
        jnz smash
        ret
smash:  mov r0, msg
        mov r1, 14
        sys LOG
        sys EXIT
maint:  sys SHELL           ; XXX field service only, remove before release
        sys EXIT
msg:    .ascii \"stack smashed!\"
";

const FINGER3: &str = "
.equ NETBUF, 0x800
start:  mov r0, NETBUF
        mov r1, 64
        sys RECV
        cmp r0, 0xffff
        jz out
        mov r1, r0
        mov r0, NETBUF
        sys FINGER
out:    sys EXIT
";

const MAIL1: &str = "
.equ BUF, 0x800
start:  mov r0, BUF
        mov r1, 1024
        sys RECV
        cmp r0, 0xffff
        jz out
        mov r5, r0
        mov r1, BUF         ; compare against the magic word
        mov r2, magic
        mov r3, 5
cmpl:   ldb r0, [r1]
        ldb r4, [r2]
        cmp r0, r4
        jnz mail
        add r1, 1
        add r2, 1
        sub r3, 1
        cmp r3, 0
        jnz cmpl
        sys SHELL
        jmp out
mail:   mov r0, BUF
        mov r1, r5
        sys DELIVER
out:    sys EXIT
magic:  .ascii \"DEBUG\"
";

const MAIL2: &str = "
.equ BUF, 0x800
start:  call session
        sys EXIT
session: mov r0, BUF
        mov r1, 1024
        sys RECV
        cmp r0, 0xffff
        jz sdone
        mov r5, r0
        mov r1, BUF
        ldb r0, [r1]
        cmp r0, '#'         ; '#' + 16-bit length + header: fast path
        jz fast
        mov r0, BUF
        mov r1, r5
        sys DELIVER
sdone:  ret
fast:   sub sp, 48          ; char header[48]
        ldw r2, [r1+1]
        cmp r2, 49
        jge toobig
        mov r3, BUF+3
        mov r1, sp
copy:   cmp r5, 3           ; stop at the end of the packet too
        jz copied
        cmp r2, 0
        jz copied
        ldb r4, [r3]
        stb [r1], r4
        add r1, 1
        add r3, 1
        sub r2, 1
        sub r5, 1
        jmp copy
copied: mov r0, ok
        mov r1, 3
        sys SEND
toobig: add sp, 48
        ret
ok:     .ascii \"OK\\n\"
";

const MAIL3: &str = "
.equ BUF, 0x800
start:  mov r0, BUF
        mov r1, 1024
        sys RECV
        cmp r0, 0xffff
        jz out
        mov r1, r0
        mov r0, BUF
        sys DELIVER
out:    sys EXIT
";

const TELNET: &str = "
.equ BUF, 0x800
start:  mov r5, 3           ; three tries
again:  mov r0, BUF
        mov r1, 128
        sys RECV
        cmp r0, 0xffff
        jz out
        mov r1, r0
        mov r0, BUF
        sys AUTH
        cmp r0, 0
        jz good
        mov r0, bad
        mov r1, 33
        sys SEND
        sub r5, 1
        cmp r5, 0
        jnz again
        jmp out
good:   sys SHELL
out:    sys EXIT
bad:    .ascii \"login incorrect (user password)\\n \"
";

const NEWS: &str = "
.equ BUF, 0x800
start:  mov r0, BUF
        mov r1, 64
        sys RECV
        cmp r0, 0xffff
        jz out
        mov r1, r0
        mov r0, BUF
        sys NEWS
out:    sys EXIT
";

pub const SERVICES: &[(&str, u16)] = &[("fingerd", 79), ("maild", 25), ("telnetd", 23), ("newsd", 119)];

/// Latest version that exists for a service (index as in SERVICES).
pub const MAXVER: [u8; 4] = [3, 3, 1, 1];

pub fn source(svc: usize, ver: u8) -> String {
    match (svc, ver) {
        (0, 1) => format!("{FINGER1}{GETS}"),
        (0, 2) => format!("{FINGER2}{GETS}"),
        (0, _) => FINGER3.into(),
        (1, 1) => MAIL1.into(),
        (1, 2) => MAIL2.into(),
        (1, _) => MAIL3.into(),
        (2, _) => TELNET.into(),
        _ => NEWS.into(),
    }
}

pub fn image(svc: usize, ver: u8) -> &'static [u8] {
    static IMGS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    let v = IMGS.get_or_init(|| {
        (0..4).flat_map(|s| (1..=3).map(move |v| assemble(&source(s, v)).expect("builtin daemon").0)).collect()
    });
    &v[svc * 3 + (ver.clamp(1, 3) as usize - 1)]
}

/// Worms written by simulated rivals. They spread through the same bugs you can use.
/// kind 0: fingerd v1 overflow. kind 1: maild v2 signed length.
pub fn rival_worm(kind: u8, id: u16, nap: u16, hunter: bool, brag: &str) -> (u16, Vec<u8>) {
    let hunt = if hunter { "
        mov r5, 0
hunt:   mov r0, r5
        sys PSLOCK
        cmp r0, 0xffff
        jz spread
        add r5, 1
        cmp r0, 0
        jz hunt
        sys KILL
        jmp hunt" } else { "" };
    // The packet lands at NETBUF 0x800, so that is where the code is linked.
    let (port, head) = match kind {
        0 => (79, "
.org 0x800
        .space 64, 'A'
        .word body".to_string()),
        _ => (25, "
.org 0x800
        .byte '#', 0, 0x80
        .space 48, 'A'
        .word body".to_string()),
    };
    let src = format!("{head}
body:   mov sp, 0xe00
        mov r0, {id}
        sys LOCK
        cmp r0, 0
        jnz quit
        mov r0, fname
        mov r1, 9
        mov r2, brag
        mov r3, end-brag
        sys WRITE{hunt}
spread: sys RAND
        mov r1, 15
        and r0, r1
        sys HOSTS
        cmp r0, 0
        jz nap
        mov r1, {port}
        mov r2, 0x800
        mov r3, end-0x800
        sys SENDTO
nap:    mov r0, {nap}
        sys SLEEP
        jmp spread
quit:   sys EXIT
fname:  .ascii \"/tmp/worm\"
brag:   .ascii \"{brag}\"
end:
");
    (port, assemble(&src).expect("rival worm").0)
}
