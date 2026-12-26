# FAKENET

A simulated internet, 1983 to whenever. Each request to a server runs real
bytecode on a made-up 16-bit CPU. There is no hacking skill check: if your
bytes make the daemon misbehave, they make it misbehave.

Everything is inside this one program. It never touches a real network.

    ./play        (`help` lists commands, `goals` gives you things to aim for)

One tick is one minute. Time passes when you use the network or `wait`.

## A first evening

1. `hosts`, then `finger 3.1` on one of them to see who has accounts there.
2. `news`. People complain about things. Some complaints are clues.
3. `call 3.1 23` and log in as `user password`. Many people pick bad ones.
4. `src fingerd 1` and read it closely. How big is the buffer? Who checks?
5. Put a long line in `work/a.s`, `asm a.s`, `dbg fingerd 1 a.bin`. Did it crash?
   What was `pc`? Could `pc` be something you chose?
6. `send 3.1 79 a.bin` when it works on your private copy.

Any shell can read `/etc/passwd`. `crack` tries a dictionary on the hashes.
People reuse passwords. Shells also have a `help`.

## Work

After a day or so a stranger will `mail` you a job. Do it, then answer with
`mail USER@IP your text`. Finished jobs cool your heat by 25 and earn a root
password somewhere. You get 45 days each. There is one job at a time.

## Not getting caught

Crashes, failed logins and odd shells are logged with the address they came
from. Admins read logs when a machine looks suspicious; good ones block you
and add heat. At 100 heat you are raided and lose your machine. `clearlog`
needs root. `connect` in a shell relays you onward, so the next machine logs
the relay, but admins phone each other and follow trails back.
`~.` hangs up your own call; `~~.` sends a hangup to the relay.

## The FN-16

Registers `r0`-`r5`, `fp` (r6), `sp` (r7). 4096 bytes of memory. Programs load
at 0x100; the stack starts at 0xE00 and grows down. Words are little-endian.
`call` pushes a 2-byte return address. Every instruction is 4 bytes.
Late in the decade some machines refuse to execute the stack or data.

    mov add cmp   reg, reg|number|label
    sub           reg, reg|number
    mul and or xor shl shr    reg, reg
    ldb ldw       r0, [r1+4]
    stb stw       [r1+4], r0
    push pop callr jmpr       reg
    jmp call      label
    jz jnz        equal / not equal
    jb jae        below / not below (unsigned)
    jl jge        less / not less (signed)
    ret nop halt  sys NAME

    .org 0x800   .equ N, 5   .byte 1, 'A'   .word label
    .ascii "text\n"   .space 64, 'A'   label:   ; comment

`.org` only sets the address labels are computed from. Use it when your code
will end up somewhere other than 0x100.

## System calls (arguments in r0-r3, result in r0)

    EXIT
    RECV    buf, max         length, or 0xffff on timeout
    SEND    ptr, len         reply to the caller
    SENDTO  ip, port, ptr, len
    SLEEP   ticks
    RAND    random word
    MYIP    own address      (3.1 is 0x0301)
    HOSTS   n                nth address this machine knows (0-15), or 0
    SHELL                    turn this connection into a shell
    LOCK    id               0, or 1 if that id already runs here
    PSLOCK  n                lock id of nth process, 0xffff at the end
    KILL    id               kill processes holding that lock
    LOG     ptr, len
    TIME    PEER
    WRITE   name, len, ptr, len     0 if it worked
    READ    name, len, buf, max     length, or 0xffff

A program that holds a lock detaches and keeps running until someone reboots
the machine. Use an id from 1 to 99 so the game knows the worm is yours. A
program that never sleeps or waits is killed for hogging the CPU.

## Files

`save.txt` is a seed plus everything you did, replayed on start. Move it away
for a new world, or run `./play 42` to pick the seed.
`src/tests.rs` has working exploits for every bug. Spoilers!
Tests: `cargo test --release` (add `-- --include-ignored` for the slow ones).
