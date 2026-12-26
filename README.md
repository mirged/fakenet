# fakenet

A whole fake internet inside one program, starting in 1983. Every server runs real bytecode on a made-up 16-bit CPU, with real
bugs. There is no hacking skill check: your bytes either break the server or they don't.

It is a game, and it never touches a real network. The exploits only work on its imaginary CPU.

```
./play
```

You need Rust. There are no other dependencies. Type `help`, `news` or `goals` to begin.

- **Break in** by overflowing a buffer, or by guessing a bad password.
- **Write worms** in assembly, release them, and watch rival worms eat yours.
- **Take jobs** from strangers who mail you.
- **Watch the net grow** from 49 hosts to thousands, while admins read their logs and come looking for you.

[MANUAL.md](MANUAL.md) has the instruction set and a first-evening walkthrough.

**Spoilers:** `src/tests.rs` contains a working exploit for every bug.

## License

[MIT](LICENSE)
