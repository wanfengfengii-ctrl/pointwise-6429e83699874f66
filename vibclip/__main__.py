"""vibclip 命令行入口：python3 -m vibclip {verify|demo}。"""

from __future__ import annotations

import sys

from . import selftest


def _verify() -> int:
    print("[verify] vibclip 自检开始")
    try:
        selftest.run_selftest()
    except AssertionError as exc:  # pragma: no cover - 失败路径
        print("[verify] 自检失败: %r" % exc, file=sys.stderr)
        return 1
    except Exception as exc:  # pragma: no cover - 失败路径
        print("[verify] 自检异常: %r" % exc, file=sys.stderr)
        return 1
    print("[verify] 全部检查通过：发件、坏卷拒绝、合裁、验真、极差与堆峰值约束")
    return 0


def _demo() -> int:
    from .core import FRAGMENT_SIZE, cut, issue, read
    from .selftest import iter_chunks, issue_bytes, make_volume

    key = b"vibration-station-shared-secret!"  # 恰为 32 字节
    assert len(key) == 32
    seeds = [7, 20, 55, 91]
    good = make_volume(seeds)

    print("=== vibclip 演示：外勤混用新旧录波块的受控处理 ===")
    print("好卷: 4 个 32KiB i16 块, 共 %d 字节" % len(good))

    # 第一阶段：各类坏卷必须被拒绝，且坏卷发件不可验收
    bad_cases = {
        "坏魔数": "magic",
        "块数为零": "count_zero",
        "块数超限": "count_big",
        "截断": "truncate_mid",
        "CRC 损坏": "crc",
        "尾随字节": "trail",
    }
    accepted_cid = None
    for label, kind in bad_cases.items():
        sink = []
        result = issue(key, iter_chunks(make_volume(seeds, bad=kind), 4096),
                       sink.append)
        verdict = "拒绝(None)" if result is None else "错误地接受!"
        if sink:
            # 损坏在流末才暴露时会有中途发出的字节，这些字节必须验真失败
            verifiable = read(key, 0xDEADBEEF, list(range(len(seeds))),
                              b"".join(sink)) is not None
            emit_note = "已发 %d 字节且不可验收=%s" % (
                sum(len(p) for p in sink), not verifiable)
        else:
            emit_note = "无字节发出"
        print("  - %-8s -> %s，%s" % (label, verdict, emit_note))
        if result is not None:
            print("[demo] 失败：坏卷被接受", file=sys.stderr)
            return 1

    # 第二阶段：坏卷之后好卷照发
    cid, packet, pieces = issue_bytes(key, good, FRAGMENT_SIZE)
    accepted_cid = cid
    print("好卷发件成功: 内容号=%d (0x%016X)，%d 个分片，每片 <= %d 字节"
          % (cid, cid, len(pieces), FRAGMENT_SIZE))

    # 同卷独立发件同号；原样更正异号
    cid2, _, _ = issue_bytes(key, good)
    changed = make_volume([7, 20, 55, 92])
    cid3, packet3, _ = issue_bytes(key, changed)
    print("同卷再次发件内容号相同: %s；更正一块后内容号不同: %s"
          % (cid2 == cid, cid3 != cid))

    # 第三阶段：裁件 [0,1] 与 [1,2] 合裁 [0,2] 并读取极差
    p01 = cut([packet], [0, 1])
    p12 = cut([packet], [1, 2])
    merged = cut([p01, p12], [0, 1, 2])
    raws, rng = read(key, accepted_cid, [0, 1, 2], merged)
    if raws is None:
        print("[demo] 失败：合裁件验真未通过", file=sys.stderr)
        return 1
    print("裁件 [0,1] + [1,2] 合裁为 [0,2]：%d 个原样块，i16 样值极差=%d"
          % (len(raws), rng))

    # 整件读取全四块的极差
    all_raws, full_rng = read(key, accepted_cid, [0, 1, 2, 3], packet)
    print("整件读取块 0..3：%d 个原样块，i16 样值极差=%d"
          % (len(all_raws), full_rng))

    # 异号合裁必须报错
    try:
        cut([packet, packet3], [0])
    except ValueError as exc:
        print("异号合裁被拒绝: ValueError(%s)" % exc)
    else:  # pragma: no cover
        print("[demo] 失败：异号合裁未被拒绝", file=sys.stderr)
        return 1

    print("=== 演示完成：坏卷全部拒绝，好卷实读极差 %d ===" % full_rng)
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in ("verify", "demo"):
        print("用法: python3 -m vibclip {verify|demo}", file=sys.stderr)
        return 2
    if argv[0] == "verify":
        return _verify()
    return _demo()


if __name__ == "__main__":
    raise SystemExit(main())
