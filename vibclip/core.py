"""vibclip - 振动试验站录波块的单遍发件、合裁与验真库。

源卷格式（小端）::

    b"VB01" | u32 块数 N(1..512) | N * 32768 字节原样 i16 数据 | u32 CRC32

CRC32 覆盖其之前的全部字节，卷后不得有尾随字节。

发件记录（流式写入，每次 emit 的 bytes 分片 <= 32KiB）布局::

    b"VC01" | u8 类型(0=整件封印, 1=合裁) | u16 块数 K
    K 个条目: u16 块号(严格升序) | 32768 原样 | 32 字节块级 MAC m0
    K 个绑定标签 t(各 32 字节, 与条目同序)
    u64 内容号 cid | 32 字节整卷封印 seal

块级 MAC 与块号、原样绑定，可脱离整卷独立验真；绑定标签再把每个块级
MAC 绑定到内容号，使异卷块无法混入。整件封印覆盖封印之前的全部记录字节。
"""

from __future__ import annotations

import array
import hmac
import struct
import sys
import zlib
from hashlib import sha256

MAGIC_VOLUME = b"VB01"
MAGIC_RECORD = b"VC01"

BLOCK_SIZE = 32768
MAX_BLOCKS = 512
FRAGMENT_SIZE = 32768
KEY_SIZE = 32
TAG_SIZE = 32

TYPE_SEALED = 0
TYPE_CUT = 1

# 记录固定开销: 头 7 + 尾(cid 8 + seal 32)；每个条目另含块号2+原样32768+
# m0 32+绑定标签32。
_ENTRY_SIZE = 2 + BLOCK_SIZE + TAG_SIZE
_RECORD_FIXED = 7 + 8 + TAG_SIZE  # == 47


def _mac(key: bytes, *parts: bytes) -> bytes:
    h = hmac.new(key, digestmod=sha256)
    for part in parts:
        h.update(part)
    return h.digest()


def _validate_blocks(blocks) -> list:
    """校验 blocks 为非空、严格升序、取值 0..511 的整数序列，返回列表。"""
    if isinstance(blocks, (str, bytes, bytearray, memoryview)) or not hasattr(
        blocks, "__iter__"
    ):
        raise ValueError("blocks 必须是块号整数的非空可迭代对象")
    out: list = []
    prev = -1
    for b in blocks:
        if isinstance(b, bool) or not isinstance(b, int):
            raise ValueError("块号必须是 int 整数")
        if not 0 <= b < MAX_BLOCKS:
            raise ValueError("块号必须落在 0..511 区间")
        if b <= prev:
            raise ValueError("块号必须严格升序且不重复")
        prev = b
        out.append(b)
    if not out:
        raise ValueError("blocks 不能为空")
    return out


class _Reader:
    """从 bytes-like 分片中单遍读取定长字段，缓冲不超过一个输入分片。"""

    def __init__(self, chunks):
        self._it = iter(chunks)
        self._buf = bytearray()
        self._eof = False

    def _pull(self):
        piece = next(self._it)
        if not isinstance(piece, (bytes, bytearray, memoryview)):
            raise TypeError("chunks 的每个元素必须是 bytes-like 分片")
        self._buf.extend(piece)

    def take(self, n: int):
        """恰好读取 n 字节；流提前结束返回 None。"""
        while len(self._buf) < n and not self._eof:
            try:
                self._pull()
            except StopIteration:
                self._eof = True
                break
        if len(self._buf) < n:
            return None
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def has_more(self) -> bool:
        """流中是否还有至少一个字节（自动跳过空分片）。"""
        while not self._buf:
            if self._eof:
                return False
            try:
                self._pull()
            except StopIteration:
                self._eof = True
                return False
        return True


class _Sink:
    """把记录字节切成 <= FRAGMENT_SIZE 的 bytes 分片交给 emit 追加。"""

    def __init__(self, emit, watch=None):
        self._emit = emit
        self._watch = watch  # 可选: 对全部写出字节做增量哈希
        self._buf = bytearray()

    def write(self, data) -> None:
        mv = memoryview(data)
        buf = self._buf
        watch = self._watch
        while mv:
            room = FRAGMENT_SIZE - len(buf)
            if room == 0:
                self._emit(bytes(buf))
                buf.clear()
                room = FRAGMENT_SIZE
            step = min(room, len(mv))
            piece = mv[:step]
            buf.extend(piece)
            if watch is not None:
                watch.update(piece)
            mv = mv[step:]

    def flush(self) -> None:
        if self._buf:
            self._emit(bytes(self._buf))
            self._buf.clear()


def issue(key, chunks, emit):
    """单遍读取一个源卷并流式发出验收记录。

    参数:
        key: 32 字节共享密钥。
        chunks: bytes-like 分片可迭代对象（每片建议 <= 32KiB）。
        emit: 单参数回调，只被追加调用，参数始终是长度 <= 32KiB 的 bytes。

    返回:
        好卷返回 u64 内容号（int）；坏魔数、块数非法、截断、CRC 错或
        存在尾随字节时返回 None。坏卷过程中即使已发出字节也因缺少有效
        封印而无法通过 read 验真。
    """
    if not isinstance(key, (bytes, bytearray, memoryview)) or len(key) != KEY_SIZE:
        raise ValueError("key 必须是 32 字节共享密钥")
    if not callable(emit):
        raise ValueError("emit 必须是可调用对象")
    key = bytes(key)

    reader = _Reader(chunks)
    seal_h = hmac.new(key, b"seal", digestmod=sha256)
    sink = _Sink(emit, watch=seal_h)

    magic = reader.take(4)
    if magic != MAGIC_VOLUME:
        return None
    crc = zlib.crc32(magic)

    count_bytes = reader.take(4)
    if count_bytes is None:
        return None
    (count,) = struct.unpack("<I", count_bytes)
    if not 1 <= count <= MAX_BLOCKS:
        return None
    crc = zlib.crc32(count_bytes, crc)

    sink.write(MAGIC_RECORD)
    sink.write(bytes((TYPE_SEALED,)))
    sink.write(struct.pack("<H", count))

    cid_h = hmac.new(key, b"cid", digestmod=sha256)
    block_tags = []  # (块号, m0)，最多 512 * 32 = 16KiB

    for idx in range(count):
        raw = reader.take(BLOCK_SIZE)
        if raw is None:  # 截断
            return None
        crc = zlib.crc32(raw, crc)
        no = struct.pack("<H", idx)
        cid_h.update(no)
        cid_h.update(raw)
        m0 = _mac(key, b"blk", no, raw)
        block_tags.append((idx, m0))
        sink.write(no)
        sink.write(raw)
        sink.write(m0)

    crc_bytes = reader.take(4)
    if crc_bytes is None:  # 截断
        return None
    (stored_crc,) = struct.unpack("<I", crc_bytes)
    if stored_crc != (crc & 0xFFFFFFFF):
        return None
    if reader.has_more():  # 尾随字节
        return None

    cid = int.from_bytes(cid_h.digest()[:8], "little")
    cid_bytes = struct.pack("<Q", cid)
    for idx, m0 in block_tags:
        sink.write(_mac(key, b"bind", cid_bytes, struct.pack("<H", idx), m0))
    # cid 经 sink 写出时已计入封印哈希，不得再单独 update。
    sink.write(cid_bytes)
    seal = seal_h.digest()
    sink.write(seal)
    sink.flush()
    return cid


def _record_size(count: int) -> int:
    return _RECORD_FIXED + count * (_ENTRY_SIZE + TAG_SIZE)


def _parse_record(data):
    """结构化解析一条记录；任何结构问题抛 ValueError。

    返回 (类型, 内容号, 封印, [(块号, 原样bytes, m0, t), ...])。
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError("packet 必须是 bytes-like 记录")
    mv = memoryview(data)
    if len(mv) < 7 or bytes(mv[:4]) != MAGIC_RECORD:
        raise ValueError("坏记录魔数")
    ptype = mv[4]
    if ptype not in (TYPE_SEALED, TYPE_CUT):
        raise ValueError("未知记录类型")
    (count,) = struct.unpack_from("<H", mv, 5)
    if not 1 <= count <= MAX_BLOCKS:
        raise ValueError("记录块数非法")
    if len(mv) != _record_size(count):
        raise ValueError("记录长度与块数不符（截断或尾随字节）")

    entries = []
    off = 7
    prev = -1
    for _ in range(count):
        (no,) = struct.unpack_from("<H", mv, off)
        if no > MAX_BLOCKS - 1 or no <= prev:
            raise ValueError("记录内块号必须严格升序且落在 0..511")
        prev = no
        raw = bytes(mv[off + 2 : off + 2 + BLOCK_SIZE])
        m0 = bytes(mv[off + 2 + BLOCK_SIZE : off + _ENTRY_SIZE])
        entries.append([no, raw, m0, b""])
        off += _ENTRY_SIZE
    for j in range(count):
        entries[j][3] = bytes(mv[off : off + TAG_SIZE])
        off += TAG_SIZE
    (cid,) = struct.unpack_from("<Q", mv, off)
    seal = bytes(mv[off + 8 : off + 40])
    return ptype, cid, seal, [tuple(e) for e in entries]


def cut(packets, blocks) -> bytes:
    """把一条或多条同内容号记录（整件或已裁件）合裁为新的 bytes 记录。

    合裁只携带所选块的原样与验收资料（块级 MAC、绑定标签、来源封印）。
    异号、缺块、同块冲突或参数非法时抛 ValueError。本函数不持有密钥，
    不做密码学验真，验真由 read 完成。
    """
    wanted = _validate_blocks(blocks)

    chosen = {}  # 块号 -> (原样, m0, t)
    cid = None
    seal = None
    seen = 0
    for packet in packets:
        seen += 1
        ptype, p_cid, p_seal, entries = _parse_record(packet)
        del ptype
        if cid is None:
            cid = p_cid
            seal = p_seal
        elif p_cid != cid:
            raise ValueError("待合裁记录内容号不一致（异号）")
        elif p_seal != seal:
            raise ValueError("同内容号记录的来源封印不一致")
        for no, raw, m0, tag in entries:
            old = chosen.get(no)
            if old is not None:
                if old != (raw, m0, tag):
                    raise ValueError("块 %d 的多份副本内容冲突" % no)
            else:
                chosen[no] = (raw, m0, tag)
    if seen == 0:
        raise ValueError("packets 不能为空")

    missing = [b for b in wanted if b not in chosen]
    if missing:
        raise ValueError("缺少所请求的块: %r" % missing)

    out = bytearray()
    out += MAGIC_RECORD
    out += bytes((TYPE_CUT,))
    out += struct.pack("<H", len(wanted))
    binding = bytearray()
    for no in wanted:  # wanted 已严格升序
        raw, m0, tag = chosen[no]
        out += struct.pack("<H", no)
        out += raw
        out += m0
        binding += tag
    out += binding
    out += struct.pack("<Q", cid)
    out += seal
    return bytes(out)


def _coerce_packet(packet):
    """把 bytes-like 或 bytes-like 分片可迭代对象归并为 bytes；失败返回 None。"""
    if isinstance(packet, (bytes, bytearray, memoryview)):
        return bytes(packet)
    if not hasattr(packet, "__iter__"):
        return None
    buf = bytearray()
    try:
        for piece in packet:
            if not isinstance(piece, (bytes, bytearray, memoryview)):
                return None
            buf.extend(piece)
    except TypeError:
        return None
    return bytes(buf)


def read(key, record, blocks, packet):
    """验真并读取一条记录中恰好指定的块。

    返回 ``(按块号排序的原样 bytes 元组, 样值极差)``；整件验真失败、内容号
    不符、块集合不恰好等于所求集合或结构损坏时返回 None。blocks 非法抛
    ValueError。样值按小端 i16 解释，极差为所选全部样值的 max-min。
    """
    if not isinstance(key, (bytes, bytearray, memoryview)) or len(key) != KEY_SIZE:
        raise ValueError("key 必须是 32 字节共享密钥")
    wanted = _validate_blocks(blocks)
    if isinstance(record, bool) or not isinstance(record, int):
        return None
    if record < 0 or record > 0xFFFFFFFFFFFFFFFF:
        return None

    data = _coerce_packet(packet)
    if data is None:
        return None
    try:
        ptype, cid, seal, entries = _parse_record(data)
    except ValueError:
        return None
    if cid != record:
        return None

    key = bytes(key)
    cid_bytes = struct.pack("<Q", cid)
    for no, raw, m0, tag in entries:
        no_bytes = struct.pack("<H", no)
        if not hmac.compare_digest(m0, _mac(key, b"blk", no_bytes, raw)):
            return None
        if not hmac.compare_digest(
            tag, _mac(key, b"bind", cid_bytes, no_bytes, m0)
        ):
            return None

    if ptype == TYPE_SEALED:
        expect_seal = hmac.new(key, b"seal", digestmod=sha256)
        expect_seal.update(data[:-TAG_SIZE])  # 含末尾 cid，不含 seal 本身
        if not hmac.compare_digest(seal, expect_seal.digest()):
            return None
    elif ptype != TYPE_CUT:
        return None

    if [e[0] for e in entries] != wanted:
        return None

    raws = tuple(e[1] for e in entries)
    lo = 32767
    hi = -32768
    for raw in raws:
        samples = array.array("h")
        samples.frombytes(raw)
        if sys.byteorder != "little":
            samples.byteswap()
        block_lo = min(samples)
        block_hi = max(samples)
        if block_lo < lo:
            lo = block_lo
        if block_hi > hi:
            hi = block_hi
    return raws, hi - lo
