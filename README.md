# vibclip

振动试验站录波块的单遍流式发件、无密钥合裁与共享密钥验真库，仅依赖
Python 标准库（HMAC-SHA256 / CRC32）。

## 源卷格式（小端）

| 字段 | 宽度 | 说明 |
| --- | --- | --- |
| 魔数 | 4 | 固定 `b"VB01"` |
| 块数 N | u32 | 1..512 |
| 原样块 | N × 32768 字节 | 每块 32KiB，小端 i16 样值，原样收发 |
| CRC32 | u32 | 覆盖其之前的全部字节 |

卷末不得有尾随字节。坏魔数、块数非法、截断、CRC 错或尾随字节一律
`issue` 返回 `None`。

## 公共接口

### `issue(key, chunks, emit) -> int | None`

- 单遍读取 `chunks`（bytes-like 分片可迭代，建议每片 ≤ 32KiB），不回卷。
- `emit` 只被追加调用，实参始终是长度 ≤ 32KiB 的 `bytes` 分片。
- 好卷返回 64 位内容号：同一源卷独立多次发件内容号相同；任何一块原样
  被更正后内容号必然不同。
- 坏卷返回 `None`。若损坏在流末才暴露、中途已有分片发出，这些分片缺少
  有效封印与绑定标签，任何 `read` 都会拒绝；下一个好卷的独立发件不受
  影响。
- 内部仅做有界缓冲（出片缓冲 32KiB、块标签表 ≤ 16KiB），512 块满卷
  连续两次发件，每次 `tracemalloc` 峰值增量 ≤ 4MiB，不借助临时文件或
  共享内存，只用进程堆。

### `cut(packets, blocks) -> bytes`

- 无密钥操作。把整件或已裁件记录合裁为一条新的 `bytes` 记录，只携带
  所选块的原样及验收资料（块级 MAC、内容号绑定标签、来源封印）。
- `blocks` 必须是非空、严格升序、取值 0..511 的整数序列，否则
  `ValueError`。
- 记录内容号不一致（异号）、请求块缺失、同块多份副本冲突、记录结构
  损坏、`packets` 为空均抛 `ValueError`。
- 例：同卷裁件 `[0,1]` 与 `[1,2]` 可合裁为 `[0,2]`。

### `read(key, record, blocks, packet) -> tuple[bytes, ...], int) | None`

- `record` 为期望内容号（int）。
- 整件记录：逐块校验块级 MAC、内容号绑定标签，并校验覆盖全记录的
  HMAC 封印；合裁记录：逐块校验块级 MAC 与绑定标签（封印字段仅作
  来源携带，不参与判定）。
- 内容号相符、记录块集合恰好等于 `blocks`（顺序也须一致）时，返回
  `(按块号排序的原样 bytes 元组, 样值极差)`，样值按小端 i16 解释，
  极差为所选全部样值的 `max - min`。
- 任何验真或匹配失败返回 `None`；`blocks` 非法抛 `ValueError`。
- `packet` 可以是 bytes-like，也可以是 bytes-like 分片的可迭代对象。

## 验收资料设计

每个块有上下文无关的块级 MAC `m0 = HMAC(key, "blk", 块号, 原样)`，
可脱离整卷独立验真；卷末再为每个块生成绑定标签
`t = HMAC(key, "bind", cid, 块号, m0)`，把块绑定到本次内容号，异卷的
块无法混入；整件另有封印 `seal = HMAC(key, "seal" || 记录前缀 || cid)`
（`记录前缀` 即封印字段之前的全部记录字节，cid 也在其中）。`cut` 不
需要密钥即可重组这些资料，密码学判定全部集中在 `read`。

## 运行

```sh
python3 -B -m unittest discover -s tests   # 回归（含 512 块内存峰值约束）
python3 -B -m vibclip verify               # 内置自检，失败非零退出
python3 -B -m vibclip demo                 # 演示：拒绝坏卷后实读好卷极差
```

## 布局

```
vibclip/core.py      issue / cut / read 实现
vibclip/selftest.py  可复用的内置自检与卷构造工具
vibclip/__main__.py  CLI 入口（verify / demo）
tests/test_vibclip.py unittest 回归
```
