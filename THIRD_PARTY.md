# Third-party sources

The code and documents here are under the GNU General Public License, version 3 (see
[LICENSE](LICENSE)). No code comes from another client. This page lists what else went
into them.

| What | From | License |
|---|---|---|
| The rules, in all crates | [Execution specs](https://github.com/ethereum/execution-specs) and [EIPs](https://github.com/ethereum/EIPs) | CC0 |
| The constants of hashing to curves, in `crates/curves/src/constants.rs` | [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380), sections 8.8 and E.2 to E.3, read by `tools/gen_curve_constants.py` | The [IETF Trust's terms](https://trustee.ietf.org/license-info/) |
| `[s]G2` in the same file | The [KZG ceremony](https://github.com/ethereum/kzg-ceremony), as in the [consensus specs](https://github.com/ethereum/consensus-specs) | CC0 |
| The rules of leanSPHINCS, in `crates/sphincs` | [lean-sphincs](https://github.com/ethereum/lean-sphincs/tree/e03316d), its specification at e03316d. The code is written anew. | MIT or Apache 2.0 |
| A public key and a signature, in `crates/sphincs/tests/signature.txt` | A transaction in slot 661 of the public test network hegota-devnet-0 | Public chain data |
| The code of system contracts, in `bin/client/tests/genesis.json` | The [EIPs](https://github.com/ethereum/EIPs) that define them, as in the genesis file of hegota-devnet-0 | CC0 |

## Not in this repository

- **Test vectors.** [docs/TESTS.md](docs/TESTS.md) says where each set is from. You
  download them yourself, and they keep their own licenses.
- **Blocks.** [docs/mainnet-blocks.csv](docs/mainnet-blocks.csv) has only numbers and
  hashes of public blocks.
- **Rattle**, with its standard library, which ends up in the programs that you build.
  It is under the
  [Apache License 2.0](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/LICENSE).
