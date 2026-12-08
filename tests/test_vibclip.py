"""vibclip 回归测试：委托内置自检，并补充接口级断言。"""

import unittest

from vibclip import BLOCK_SIZE, FRAGMENT_SIZE, KEY_SIZE, cut, issue, read
from vibclip import selftest
from vibclip.selftest import (
    issue_bytes,
    iter_chunks,
    make_volume,
    reference_range,
)

KEY = bytes(range(KEY_SIZE))
OTHER = bytes((x ^ 0xA5 for x in range(KEY_SIZE)))
SEEDS = [4, 8, 15, 16, 23, 42]


class SelftestCoverage(unittest.TestCase):
    def test_builtin_selftest_passes(self):
        # 单入口覆盖往返、坏卷、合裁、篡改、内存峰值等全部核心契约
        selftest.run_selftest()


class IssueRoundTrip(unittest.TestCase):
    def setUp(self):
        self.vol = make_volume(SEEDS)
        self.cid, self.record, self.pieces = issue_bytes(KEY, self.vol)

    def test_fragment_bounds_and_streaming(self):
        self.assertTrue(all(len(p) <= FRAGMENT_SIZE for p in self.pieces))
        self.assertTrue(all(isinstance(p, bytes) for p in self.pieces))
        for frag in (1, 2, 3, 31, 32768, 32769, 100000):
            cid, rec, pieces = issue_bytes(KEY, self.vol, frag)
            self.assertEqual(cid, self.cid)
            self.assertEqual(rec, self.record)

    def test_content_id_determinism_and_correction(self):
        again, _, _ = issue_bytes(KEY, self.vol)
        self.assertEqual(again, self.cid)
        corrected = make_volume(SEEDS[:-1] + [SEEDS[-1] + 1])
        new_cid, new_rec, _ = issue_bytes(KEY, corrected)
        self.assertNotEqual(new_cid, self.cid)

    def test_bad_volumes_return_none(self):
        for kind in (
            "magic", "count_zero", "count_big", "truncate_tail",
            "truncate_head", "truncate_mid", "crc", "trail",
        ):
            with self.subTest(kind=kind):
                sink = []
                result = issue(KEY,
                               iter_chunks(make_volume(SEEDS, bad=kind), 19),
                               sink.append)
                self.assertIsNone(result)
                if sink:
                    self.assertIsNone(
                        read(KEY, self.cid, list(range(len(SEEDS))),
                             b"".join(sink)))

    def test_good_volume_after_bad_one(self):
        issue(KEY, iter_chunks(make_volume(SEEDS, bad="crc"), 4096),
             lambda p: None)
        cid, rec, _ = issue_bytes(KEY, self.vol)
        self.assertEqual(cid, self.cid)
        self.assertEqual(rec, self.record)

    def test_bad_key_raises(self):
        with self.assertRaises(ValueError):
            issue(b"x", iter_chunks(self.vol, 100), lambda p: None)


class ReadContract(unittest.TestCase):
    def setUp(self):
        self.vol = make_volume(SEEDS)
        self.cid, self.record, _ = issue_bytes(KEY, self.vol)

    def test_full_read_matches_raw_and_range(self):
        blocks = list(range(len(SEEDS)))
        raws, rng = read(KEY, self.cid, blocks, self.record)
        self.assertEqual(raws,
                         tuple(selftest.make_block(s) for s in SEEDS))
        self.assertEqual(rng, reference_range(SEEDS, blocks))
        self.assertTrue(all(len(r) == BLOCK_SIZE for r in raws))

    def test_packet_as_fragment_iterable_and_views(self):
        blocks = [0, 3, 5]
        cut_rec = cut([self.record], blocks)
        frags = list(iter_chunks(cut_rec, 777))
        out_a = read(KEY, self.cid, blocks, iter(frags))
        out_b = read(KEY, self.cid, blocks, bytearray(cut_rec))
        out_c = read(KEY, self.cid, blocks, memoryview(cut_rec))
        self.assertEqual(out_a, out_b)
        self.assertEqual(out_b, out_c)
        self.assertEqual(out_a[1], reference_range(SEEDS, blocks))

    def test_wrong_key_cid_blocks(self):
        n = len(SEEDS)
        self.assertIsNone(read(OTHER, self.cid, list(range(n)), self.record))
        self.assertIsNone(read(KEY, self.cid ^ 1, list(range(n)),
                               self.record))
        self.assertIsNone(read(KEY, self.cid, list(range(n - 1)),
                               self.record))
        self.assertIsNone(read(KEY, self.cid, list(range(n)) + [7],
                               self.record))
        self.assertIsNone(read(KEY, "cid", list(range(n)), self.record))

    def test_invalid_blocks_raise(self):
        for bad in ([], [0, 0], [2, 1], [-1], [512], [True], [1.5], "01"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    read(KEY, self.cid, bad, self.record)

    def test_tampered_record_rejected(self):
        # 改原样、改 m0、改绑定标签、改封印
        positions = (20, 7 + BLOCK_SIZE + 5, len(self.record) - 50,
                     len(self.record) - 1)
        n = len(SEEDS)
        for pos in positions:
            bad = bytearray(self.record)
            bad[pos] ^= 0x55
            self.assertIsNone(read(KEY, self.cid, list(range(n)),
                                   bytes(bad)))

    def test_garbage_packet_returns_none(self):
        self.assertIsNone(read(KEY, self.cid, [0], b"x"))
        self.assertIsNone(read(KEY, self.cid, [0], [b"x", 123]))


class CutContract(unittest.TestCase):
    def setUp(self):
        self.vol = make_volume(SEEDS)
        self.cid, self.record, _ = issue_bytes(KEY, self.vol)

    def test_overlap_merge_chain(self):
        p01 = cut([self.record], [0, 1])
        p12 = cut([self.record], [1, 2])
        merged = cut([p01, p12], [0, 1, 2])
        raws, rng = read(KEY, self.cid, [0, 1, 2], merged)
        self.assertEqual(len(raws), 3)
        self.assertEqual(rng, reference_range(SEEDS, [0, 1, 2]))
        # 合裁件可继续合裁
        again = cut([merged, p01], [0, 2])
        self.assertEqual(read(KEY, self.cid, [0, 2], again)[1],
                         reference_range(SEEDS, [0, 2]))

    def test_ordering_and_missing(self):
        p01 = cut([self.record], [0, 1])
        with self.assertRaises(ValueError):
            cut([p01], [1, 0])
        with self.assertRaises(ValueError):
            cut([p01], [2])
        with self.assertRaises(ValueError):
            cut([], [0])
        with self.assertRaises(ValueError):
            cut([b"garbage"], [0])
        with self.assertRaises(ValueError):
            cut([p01[:-3]], [0])

    def test_different_content_ids_rejected(self):
        other_vol = make_volume(SEEDS[:-1] + [SEEDS[-1] + 100])
        cid2, rec2, _ = issue_bytes(KEY, other_vol)
        self.assertNotEqual(cid2, self.cid)
        with self.assertRaises(ValueError):
            cut([self.record, rec2], [0])

    def test_conflicting_copy_rejected(self):
        p01 = cut([self.record], [0, 1])
        conflict = bytearray(p01)
        conflict[7 + 100] ^= 0x01  # 长度不变、内容冲突
        with self.assertRaises(ValueError):
            cut([p01, bytes(conflict)], [0, 1])


class FullSizeVolume(unittest.TestCase):
    def test_512_blocks_range_and_memory(self):
        import tracemalloc

        from vibclip import core
        seeds = list(range(512))
        vol = make_volume(seeds)
        need = core._record_size(512)
        sink = bytearray(need)
        tracemalloc.start()
        try:
            deltas = []
            for _ in range(2):
                pos = 0

                def emit(b):
                    nonlocal pos
                    sink[pos:pos + len(b)] = b
                    pos += len(b)

                base = tracemalloc.get_traced_memory()[0]
                tracemalloc.reset_peak()
                cid = issue(KEY, iter_chunks(vol, FRAGMENT_SIZE), emit)
                _, peak = tracemalloc.get_traced_memory()
                deltas.append(peak - base)
                self.assertEqual(pos, need)
        finally:
            tracemalloc.stop()
        self.assertTrue(all(d <= 4 * 1024 * 1024 for d in deltas), deltas)
        rec = bytes(sink)
        blocks = [0, 256, 511]
        cut_rec = cut([rec], blocks)
        raws, rng = read(KEY, cid, blocks, cut_rec)
        self.assertEqual(rng, reference_range(seeds, blocks))
        self.assertEqual(len(raws), 3)


if __name__ == "__main__":
    unittest.main()
