# Security

This is research. Nobody has audited it. Only the newest commit of `main` gets fixes, and
releases get them with the next one. Please don't run a validator or keep money with it.

## Report a problem

Please use GitHub's
[private vulnerability reporting](https://github.com/alt-research/eth-rattle/security/advisories/new)
and not a public issue. Say which commit it is about, and add the block, witness or
test that shows it.

Reports are handled as time allows. Problems are fixed on `main`, and you get credit in
the advisory, unless you would rather not be named. If the same block could also split
or stop another client, please tell the Ethereum Foundation's
[bug bounty program](https://ethereum.org/en/bug-bounty/) first.

## What counts

- A block that is called valid although Ethereum's rules refuse it, or the other way
  around.
- A witness that changes the result of a block. It may only lead to "can't be
  checked".
- A block, witness or other input that makes a program panic, run out of stack, or
  take far more time or memory than its gas suggests.
- A call to the client's Engine API that works without its secret, or a user's call that
  stops the client or changes its chain.
- Undefined behavior in a program that was built with proofs, or a proof that passes
  and shouldn't. If the cause is in Rattle or AnTT, please report it
  [there](https://github.com/anthropics/rattle) too.

## What doesn't count

- Side channels of the curves, which don't run in constant time, as the
  [README](README.md#security) says.
- What is listed as [not in the core](README.md#what-is-in-the-core).
- Input that only the person who runs the program can choose, such as a genesis file.
