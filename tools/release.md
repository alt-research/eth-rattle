# eth-rattle v@VERSION@ for x86-64 Linux

An Ethereum execution client and three tools. This is a research project that nobody has
audited. Never use it with a validator that has real money.

| Program | What it does |
|---|---|
| `client` | An execution client: it takes blocks from a consensus client over the Engine API, and answers users over JSON-RPC |
| `stateless` | Checks single blocks that come with a witness, without a database |
| `import` | Runs a chain of blocks from a file, from its first state on |
| `conformance` | Runs Ethereum's official tests |

All four were built with proofs that they have no undefined behavior, whatever they are given.
The proofs don't say that they follow Ethereum's rules. That is tested. They are static, and need
Linux on a processor of the level x86-64-v3, so from about 2013 on.

To run the client beside a consensus client:

```sh
./client --genesis genesis.json --data data
```

It has the Engine API on 127.0.0.1:8551, with the secret in `data/jwt.hex`, and JSON-RPC on
127.0.0.1:8545. Don't put either on a public address.

The source is https://github.com/alt-research/eth-rattle/tree/@COMMIT@. In there,
skills/run-client/SKILL.md has all options, docs/OPERATING.md is for servers, and
docs/RELEASES.md says how to build the same files and check the proofs. The license is in
LICENSE. THIRD_PARTY.md and `licenses` have those of what else is in the programs.
