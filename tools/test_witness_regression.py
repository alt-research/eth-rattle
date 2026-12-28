"""Offline tests of the window protocol. No client or network required."""

import io
import unittest
from types import SimpleNamespace

import witness_regression as w


def word(n):
    return f"0x{n:064x}"


def block(n):
    return dict(number=hex(n), hash=word(n), parentHash=word(max(0, n-1)),
                stateRoot=word(100+n), receiptsRoot=word(200+n), gasUsed="0x40",
                transactions=[])


def rpc(method, params):
    if method == "eth_chainId":
        return "0x539"
    if method == "web3_clientVersion":
        return "fixture"
    if method == "eth_getBlockByNumber":
        n = 3 if params[0] == "finalized" else int(params[0], 16)
        return block(n)
    if method == "debug_getRawBlock":
        return params[0]
    if method.startswith("debug_executionWitness"):
        items = ["0x12", "0x34"]
        if method.endswith("ByBlockHash"):
            items.reverse()
        return dict(headers=["0xc0", "0xc1"], state=items, codes=items, keys=[])
    raise AssertionError(method)


def result(raw, witness):
    n = int(raw, 16)
    answer = w.block_at(rpc, hex(n))
    return dict(answer, status="valid", chainId=1337, genesis=word(0),
                parentNode=None, parentStateRoot=word(99+n))


def capture(source=rpc):
    return list(w.window(source, 2, "finalized", 1337, 0))


def replay(items, run=result, last=None):
    stream = io.BytesIO(b"".join(w.compact(item) + b"\n" for item in items))
    args = SimpleNamespace(count=2, chain=1337, reverse=True, controls=False, last_hash=last)
    report = dict(passed=0, transactions=0, stateNodes=0, blocks=[], reordered=0)
    w.replay_stream(stream, run, args, report)
    return report


class WindowTests(unittest.TestCase):
    def test_round_trip(self):
        report = replay(capture(), last=word(3))
        self.assertEqual((report["passed"], report["reordered"], report["stateNodes"]), (2, 2, 4))

    def test_pin_and_order(self):
        items = capture()
        with self.assertRaisesRegex(w.Failure, "pinned end"):
            replay(items, last=word(4))
        for bad in [items[:-1], items + [items[-1]], [items[0], items[2], items[1], items[3]]]:
            with self.assertRaises(w.Failure):
                replay(bad)
        items[2]["expected"]["parentHash"] = word(1)
        with self.assertRaisesRegex(w.Failure, "disconnected"):
            replay(items)

    def test_rpc_header_order_and_multiplicity(self):
        for field in ["headers", "state", "codes", "keys"]:
            def changed(method, params):
                answer = rpc(method, params)
                if method.endswith("ByBlockHash"):
                    if field == "headers":
                        answer[field].reverse()
                    else:
                        answer[field] = answer[field] + ["0x12"]
                return answer
            with self.assertRaisesRegex(w.Failure, field):
                capture(changed)

    def test_reorg_during_capture(self):
        attempts = 0

        def fork(method, params):
            nonlocal attempts
            answer = rpc(method, params)
            if method == "eth_getBlockByNumber" and params[0] == "0x2":
                attempts += 1
                if attempts == 2:
                    answer["hash"] = word(900)
            return answer

        with self.assertRaisesRegex(w.Failure, "changed during export"):
            capture(fork)

    def test_unavailable_is_not_a_gap_to_skip(self):
        def pruned(method, params):
            if method == "debug_executionWitness" and params[0] == "0x2":
                raise w.Failure("unavailable", "no parent state")
            return rpc(method, params)

        with self.assertRaisesRegex(w.Failure, "block 2") as caught:
            capture(pruned)
        self.assertEqual(caught.exception.kind, "unavailable")

    def test_tampered_native_witness(self):
        items = capture()
        items[1]["witness"]["state"][0] = "0x99"
        with self.assertRaisesRegex(w.Failure, "witness fields differ"):
            replay(items)

    def test_compare_all_results(self):
        for field in (*w.CHECKED, "parentStateRoot", "genesis", "chainId"):
            def bad(raw, witness):
                return dict(result(raw, witness), **{field: "wrong"})
            with self.assertRaises(w.Failure):
                replay(capture(), bad)

    def test_distinct_verdicts(self):
        for status in ("unknown", "invalid", "wrong_parent", "malformed"):
            with self.assertRaises(w.Failure) as caught:
                replay(capture(), lambda raw, witness: {"status": status})
            self.assertEqual(caught.exception.kind, status)


if __name__ == "__main__":
    unittest.main()
