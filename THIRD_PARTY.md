# Third-party sources

The code and documents here are under the GNU General Public License, version 3 (see
[LICENSE](LICENSE)). No code comes from another client. This page lists what else went
into them.

| What | From | License |
|---|---|---|
| The rules, in all crates | [Execution specs](https://github.com/ethereum/execution-specs) and [EIPs](https://github.com/ethereum/EIPs) | CC0 |
| The constants of hashing to curves, in `crates/curves/src/constants.rs` | [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380), sections 8.8 and E.2 to E.3, read by `tools/gen_curve_constants.py` | The [IETF Trust's terms](https://trustee.ietf.org/license-info/) |
| `[s]G2` in the same file, and in `crates/curves/src/setup.rs` `[s^64]G2` and the first 64 powers of `s` times G1 | The [KZG ceremony](https://github.com/ethereum/kzg-ceremony), as in `trusted_setup_4096.json` of the [consensus specs](https://github.com/ethereum/consensus-specs), read by `tools/gen_curve_constants.py` | CC0 |
| Blobs with commitments and proofs, in `crates/curves/tests/kzg.txt` | The tests of [c-kzg-4844](https://github.com/ethereum/c-kzg-4844/tree/a751e2d92abcd63b01d1400789789f5ea289a8b0/tests), made shorter by `tools/gen_kzg_tests.py` | Apache 2.0 |
| The rules of leanSPHINCS, in `crates/sphincs` | [lean-sphincs](https://github.com/ethereum/lean-sphincs/tree/e03316d), its specification at e03316d for hegota-devnet-0, and at [27c690a4](https://github.com/ethereum/lean-sphincs/tree/27c690a4) for hegota-devnet-1. The code is written anew. | MIT or Apache 2.0 |
| A public key and a signature, in `crates/sphincs/tests/signature144.txt` | A transaction in slot 661 of the public test network hegota-devnet-0 | Public chain data |
| The code of system contracts, in `bin/client/tests/genesis.json` | The [EIPs](https://github.com/ethereum/EIPs) that define them, as in the genesis file of hegota-devnet-0 | CC0 |
| The code of two others, in `bin/client/tests/genesis-1.json` | [EIP-8483](https://github.com/ethereum/EIPs/blob/113fd339/EIPS/eip-8483.md) | CC0 |
| Transactions with their hashes, in `crates/chain/tests/frame-transactions.txt` | The files that belong to [EIP-8141](https://github.com/ethereum/EIPs/tree/c1f411a6/assets/eip-8141) | CC0 |
| A transaction with two signatures, in `crates/chain/tests/both-signatures.txt` with another form of its claims, and one of the signatures, in `crates/sphincs/tests/signature160.txt` | The same files, as in [pull request 12932](https://github.com/ethereum/EIPs/pull/12932) | CC0 |
| Two transactions without their proofs, in `crates/chain/tests/without-proofs.txt` | The files that belong to [EIP-8141](https://github.com/ethereum/EIPs/tree/master/assets/eip-8141) | CC0 |
| A signed list of nodes, in the tests of `crates/p2p/src/lists.rs` | geth's [`p2p/dnsdisc/client_test.go`](https://github.com/ethereum/go-ethereum/blob/07542c4/p2p/dnsdisc/client_test.go) | LGPL 3.0 |
| The accounts of The DAO, in `crates/chain/src/dao.rs` | [EIP-779](https://eips.ethereum.org/EIPS/eip-779) | CC0 |
| The picture `docs/images/devnet.png` | Two pages of [Dora](https://github.com/ethpandaops/dora), the explorer of ethPandaOps, as it showed a private network. Some columns are left out, and rows are marked. | GPL 3.0 |

## Not in this repository

- **Test vectors.** [docs/TESTS.md](docs/TESTS.md) says where each set is from. You
  download them yourself, and they keep their own licenses.
- **Blocks.** [docs/mainnet-blocks.csv](docs/mainnet-blocks.csv) has only numbers and
  hashes of public blocks.
- **leanVM-rattle**, which `crates/aggregate` uses for the experiment with
  [EIP-8288](docs/EIPS.md#an-experiment-eip-8288). It ends up in the programs that you build, and
  is under the
  [GNU General Public License, version 3](https://github.com/jiayaoqijia/leanVM-rattle/blob/b2f385ebb34f43f796b23c2d1138b095499e382c/LICENSE).
- **Rattle**, with its standard library, which ends up in the programs that you build and in
  those of the releases, whose archives have all these licenses. It is under the
  [Apache License 2.0](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/LICENSE).
- [EIP-8141 transaction hash vectors](https://github.com/ethereum/EIPs/blob/master/assets/eip-8141/transaction-hash-vectors.json)
  from ethereum/EIPs, under [CC0](https://creativecommons.org/publicdomain/zero/1.0/), used only in tests.
