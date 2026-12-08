"""vibclip 内置自检：构造卷、发件、合裁、验真与内存峰值检查。

仅依赖标准库与本包。run_selftest() 全部通过时返回 None，失败时抛出
AssertionError。
"""

from __future__ import annotations

import array
import struct
import sys
import tracemalloc
import zlib

from . import core
from .core import BLOCK_SIZE, FRAGMENT_SIZE, KEY_SIZE, MAX_BLOCKS, cut, issue, read


def make_block(seed: int) -> bytes:
    """生成确定性的 32KiB i16 数据块。"""
    vals = array.array(
        "h",
        ((seed * 7919 + i * 31 + ((i * 17) & 0xFFFF)) % 60000 - 30000
         for i in range(BLOCK_SIZE // 2)),
    )
    return _le_bytes(vals)


def _le_bytes(vals: array.array) -> bytes:
    if sys.byteorder != "little":
        vals = array.array("h", vals)
        vals.byteswap()
    return vals.tobytes()


def make_volume(block_seeds, *, bad=None) -> bytes:
    """构造源卷；bad 可指定一种损坏方式。"""
    blocks = [make_block(s) for s in block_seeds]
    n = len(blocks)
    head = b"VB01" + struct.pack("<I", n)
    body = b"".join(blocks)
    crc = zlib.crc32(head + body) & 0xFFFFFFFF
    vol = head + body + struct.pack("<I", crc)

    if bad is None:
        return vol
    if bad == "magic":
        return b"VB02" + vol[4:]
    if bad == "count_zero":
        return vol[:4] + struct.pack("<I", 0) + vol[8:]
    if bad == "count_big":
        return vol[:4] + struct.pack("<I", 513) + vol[8:]
    if bad == "truncate_tail":
        return vol[:-10]
    if bad == "truncate_head":
        return vol[:6]
    if bad == "truncate_mid":
        cut_at = 8 + BLOCK_SIZE + 123
        return vol[:cut_at]
    if bad == "crc":
        b = bytearray(vol)
        b[8 + 7] ^= 0x01
        return bytes(b)
    if bad == "trail":
        return vol + b"\x00"
    raise ValueError("unknown bad case %r" % bad)


def iter_chunks(data: bytes, frag: int):
    for i in range(0, len(data), frag):
        yield data[i : i + frag]


def issue_bytes(key, data, frag=FRAGMENT_SIZE):
    """把整卷按 frag 分片送入 issue，收集全部发出字节。"""
    pieces = []
    cid = issue(key, iter_chunks(data, frag), pieces.append)
    return cid, b"".join(pieces), pieces


def reference_range(seeds, wanted):
    lo, hi = 32767, -32768
    for idx in wanted:
        vals = array.array("h")
        vals.frombytes(make_block(seeds[idx]))
        if sys.byteorder != "little":
            vals.byteswap()
        lo = min(lo, min(vals))
        hi = max(hi, max(vals))
    return hi - lo


def run_selftest() -> None:
    key = bytes(range(32))
    other_key = bytes(reversed(range(32)))
    seeds = [3, 11, 27, 42]

    # 1. 基本往返：不同分片粒度得到相同记录与内容号
    vol = make_volume(seeds)
    cid_a, rec_a, _ = issue_bytes(key, vol, FRAGMENT_SIZE)
    assert isinstance(cid_a, int) and 0 <= cid_a <= 0xFFFFFFFFFFFFFFFF
    for frag in (1, 7, 100, 4096, 32767, 32768, 65535):
        cid_x, rec_x, pieces_x = issue_bytes(key, vol, frag)
        assert cid_x == cid_a
        assert rec_x == rec_a
        assert all(len(p) <= FRAGMENT_SIZE for p in pieces_x)

    # 输入分片混用 bytes / bytearray / memoryview
    mixed = []
    for i, p in enumerate(iter_chunks(vol, 4096)):
        mixed.append((bytearray, memoryview, bytes)[i % 3](p))
    out = []
    assert issue(key, mixed, out.append) == cid_a
    assert b"".join(out) == rec_a

    # 2. 原样更正 -> 异号；完全相同 -> 同号
    seeds2 = list(seeds)
    seeds2[1] = 99
    cid_b, rec_b, _ = issue_bytes(key, make_volume(seeds2))
    assert cid_b != cid_a
    cid_again, _, _ = issue_bytes(key, vol)
    assert cid_again == cid_a

    # 3. read 整件，内容与极差正确
    all_blocks = list(range(len(seeds)))
    raws, rng = read(key, cid_a, all_blocks, rec_a)
    assert raws == tuple(make_block(s) for s in seeds)
    assert rng == reference_range(seeds, all_blocks)
    # 分片形式的 packet 同样可读
    frag_packet = list(iter_chunks(rec_a, 123))
    raws2, rng2 = read(key, cid_a, all_blocks, frag_packet)
    assert (raws2, rng2) == (raws, rng)
    # memoryview / bytearray packet
    assert read(key, cid_a, all_blocks, bytearray(rec_a))[1] == rng
    assert read(key, cid_a, all_blocks, memoryview(rec_a))[1] == rng

    # 4. read 失败场景 -> None
    assert read(key, cid_a + 1, all_blocks, rec_a) is None
    assert read(other_key, cid_a, all_blocks, rec_a) is None
    assert read(key, cid_a, [0, 1], rec_a) is None          # 少于记录块
    assert read(key, cid_a, all_blocks + [99 % MAX_BLOCKS], rec_a) is None
    # 记录被篡改 -> None
    tampered = bytearray(rec_a)
    tampered[20] ^= 0x80
    assert read(key, cid_a, all_blocks, bytes(tampered)) is None
    # 内容号参数类型非法 -> None（不抛异常）
    assert read(key, "123", all_blocks, rec_a) is None
    assert read(key, True, all_blocks, rec_a) is None

    # 5. 非法 blocks / key -> ValueError
    def expect_value_error(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError")

    for bad_blocks in ([], [0, 0], [1, 0], [-1], [512], [True], [1.0], "01"):
        expect_value_error(lambda b=bad_blocks: read(key, cid_a, b, rec_a))
        expect_value_error(lambda b=bad_blocks: cut([rec_a], b))
    expect_value_error(lambda: issue(b"short", iter_chunks(vol, 100), lambda p: None))
    expect_value_error(lambda: read(b"short", cid_a, all_blocks, rec_a))
    expect_value_error(lambda: cut([], [0]))
    expect_value_error(lambda: cut(iter([12345]), [0]))  # packet 元素非 bytes-like
    expect_value_error(lambda: cut("not-a-record", [0]))  # 字符串被逐字符迭代，结构必坏

    # 6. 各类坏卷 -> None
    for bad in (
        "magic", "count_zero", "count_big", "truncate_tail", "truncate_head",
        "truncate_mid", "crc", "trail",
    ):
        bad_vol = make_volume(seeds, bad=bad)
        sink = []
        assert issue(key, iter_chunks(bad_vol, 37), sink.append) is None, bad
        # 即使坏卷过程中发出了字节，也无法通过验真
        if sink:
            emitted = b"".join(sink)
            assert read(key, cid_a, list(range(len(seeds))), emitted) is None, bad
    assert issue(key, iter(b""), lambda p: None) is None

    # 坏卷之后好卷照常发件（独立调用、独立 sink）
    cid_good, rec_good, _ = issue_bytes(key, vol)
    assert cid_good == cid_a and rec_good == rec_a

    # 7. 合裁：[0,1] 与 [1,2] 合裁为 [0,2]
    piece01 = cut([rec_a], [0, 1])
    piece12 = cut([rec_a], [1, 2])
    merged = cut([piece01, piece12], [0, 1, 2])
    r012, rng_m = read(key, cid_a, [0, 1, 2], merged)
    assert r012 == tuple(make_block(seeds[i]) for i in (0, 1, 2))
    assert rng_m == reference_range(seeds, [0, 1, 2])
    # 合裁件可再次合裁，且只含验收资料（无源卷 CRC 之外的冗余）
    re_cut = cut([merged], [0, 2])
    assert read(key, cid_a, [0, 2], re_cut)[1] == reference_range(seeds, [0, 2])
    # 跨记录联合取块
    only0 = cut([rec_a], [0])
    only3 = cut([rec_a], [3])
    assert read(key, cid_a, [0, 3], cut([only0, only3], [0, 3])) is not None
    # 一致的重复块允许合并；冲突副本拒绝
    assert cut([piece01, piece01], [0, 1]) == piece01
    conflict = bytearray(piece12)
    conflict[7 + 32000] ^= 0x01  # 破坏块内原样，长度不变 -> 结构可过 cut、验真失败
    expect_value_error(lambda: cut([piece01, bytes(conflict)], [0, 1, 2]))

    # 8. 合裁的拒绝规则
    expect_value_error(lambda: cut([rec_a, rec_b], [0]))           # 异号
    expect_value_error(lambda: cut([piece01], [2]))                # 缺块
    expect_value_error(lambda: cut([b"garbage"], [0]))             # 结构坏
    # 长度被破坏 -> cut 直接 ValueError；标签被破坏（长度不变）-> read None
    short = piece01[:-5]
    expect_value_error(lambda: cut([short], [0]))
    tag_bad = bytearray(piece01)
    tag_bad[-45] ^= 0x02  # 改绑定标签区（尾部 cid8+seal32 之前），保持长度
    assert read(key, cid_a, [0, 1], bytes(tag_bad)) is None
    # 合裁件的来源封印不参与验真（块级 MAC 与绑定标签已足够）
    seal_tweak = bytearray(merged)
    seal_tweak[-1] ^= 0xFF
    assert read(key, cid_a, [0, 1, 2], bytes(seal_tweak)) is not None

    # 9. 已知极值的极差
    extreme = array.array("h", [-32768] * (BLOCK_SIZE // 2))
    extreme[0] = 32767
    vol_e = b"VB01" + struct.pack("<I", 1) + _le_bytes(extreme)
    vol_e += struct.pack("<I", zlib.crc32(vol_e) & 0xFFFFFFFF)
    cid_e, rec_e, _ = issue_bytes(key, vol_e)
    _, rng_e = read(key, cid_e, [0], rec_e)
    assert rng_e == 65535
    zero_vals = array.array("h", [0] * (BLOCK_SIZE // 2))
    vol_z = b"VB01" + struct.pack("<I", 1) + _le_bytes(zero_vals)
    vol_z += struct.pack("<I", zlib.crc32(vol_z) & 0xFFFFFFFF)
    cid_z, rec_z, _ = issue_bytes(key, vol_z)
    assert read(key, cid_z, [0], rec_z)[1] == 0
    # 10. 512 块满卷：往返、合裁与每次发件的堆峰值增量
    big_seeds = list(range(MAX_BLOCKS))
    big_vol = make_volume(big_seeds)
    need = core._record_size(MAX_BLOCKS)
    tracemalloc.start()
    try:
        deltas = []
        sink = bytearray(need)
        for _round in range(2):
            pos = 0

            def emit(b):
                nonlocal pos
                end = pos + len(b)
                sink[pos:end] = b
                pos = end

            baseline = tracemalloc.get_traced_memory()[0]
            tracemalloc.reset_peak()
            cid_big = issue(key, iter_chunks(big_vol, FRAGMENT_SIZE), emit)
            _, peak = tracemalloc.get_traced_memory()
            deltas.append(peak - baseline)
            assert pos == need
        assert all(d <= 4 * 1024 * 1024 for d in deltas), deltas
    finally:
        tracemalloc.stop()
    record_big = bytes(sink)
    assert read(key, cid_big, list(range(MAX_BLOCKS)), record_big) is not None
    big_cut = cut([record_big], [0, 255, 511])
    raws_big, rng_big = read(key, cid_big, [0, 255, 511], big_cut)
    assert rng_big == reference_range(big_seeds, [0, 255, 511])
    assert all(len(r) == BLOCK_SIZE for r in raws_big)
