"""RFC 9162 第 2.1 节的 SHA-256 树结构、包含证明与一致性证明。

叶为 0x00 后接规范 JSON；内节点为 0x01 后接左右两个 32 字节原始散列。
所有证明都只依赖调用方给出的检查点大小与根，不参考资料文件中碰巧出现的叶子。
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Sequence


def canonical(value: Any) -> bytes:
    """交换格式使用的紧凑 JSON：键按字典序，非 ASCII 直接编码，无结尾换行。"""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def leaf_hash(value: Any) -> bytes:
    return hashlib.sha256(b"\x00" + canonical(value)).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    if len(left) != 32 or len(right) != 32:
        raise ValueError("interior hashes must be 32 bytes")
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """小于 n 的最大二次幂。"""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def tree_hash(leaves: Sequence[bytes]) -> bytes:
    """由原始 32 字节叶散列计算树根（RFC 9162 的递归定义）。"""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = _split(n)
    return node_hash(tree_hash(leaves[:k]), tree_hash(leaves[k:]))


def root_from_leaves(values: Sequence[Any]) -> bytes:
    return tree_hash([leaf_hash(value) for value in values])


class ProofError(ValueError):
    """证明材料格式不正确。"""


def _as_bytes(items: Sequence[bytes | str]) -> list[bytes]:
    out = []
    for item in items:
        raw = bytes.fromhex(item) if isinstance(item, str) else bytes(item)
        if len(raw) != 32:
            raise ProofError("proof hash is not 32 bytes")
        out.append(raw)
    return out


def verify_inclusion(
    index: int, size: int, leaf: bytes, path: Sequence[bytes | str], root: bytes
) -> bool:
    """核对叶在给定大小、给定根中的包含证明。路径保留传输顺序。"""
    if size <= 0 or not (0 <= index < size):
        return False
    if len(leaf) != 32 or len(root) != 32:
        return False
    try:
        hashes = _as_bytes(path)
    except ProofError:
        return False
    fn, sn = index, size - 1
    r = leaf
    for p in hashes:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            r = node_hash(p, r)
            if not (fn & 1):
                while True:
                    fn >>= 1
                    sn >>= 1
                    if (fn & 1) or fn == 0:
                        break
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(
    old_size: int,
    new_size: int,
    old_root: bytes,
    new_root: bytes,
    path: Sequence[bytes | str],
) -> bool:
    """核对 old_root 所指前缀是 new_root 所指记录序列的前缀（RFC 9162 2.1.4.2）。"""
    if old_size < 0 or new_size < 0 or old_size > new_size:
        return False
    if len(old_root) != 32 or len(new_root) != 32:
        return False
    try:
        hashes = _as_bytes(path)
    except ProofError:
        return False
    if old_size == new_size:
        return not hashes and old_root == new_root
    if old_size == 0:
        return False
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    if old_size & (old_size - 1) == 0:
        # 旧大小恰为 2 的幂：旧根本身就是重建的起点，路径不含旧根。
        fr = sr = old_root
        rest = hashes
    else:
        # 否则路径首节点是旧树右侧的已知子树根。
        if not hashes:
            return False
        fr = sr = hashes[0]
        rest = hashes[1:]
    for c in rest:
        if sn == 0:
            return False
        if (fn & 1) or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            while fn != 0 and not (fn & 1):
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root
