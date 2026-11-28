"""检查点信誉、扩展关系与冲突范围的推理。

原则：
* 只有目录方获准签名、且被独立见证台确认观察到的检查点才算受信（trusted）。
* 同一机构、同一规模的受信检查点若根不同，就是确定性冲突。
* 冲突的“最早影响位置”是双方尚未被证明相同的第一条记录位置；能用已核实的
  一致性证明和包含证明缩小范围时，应缩小，而不是一律从 0 开始限制。
* 受信检查点之间有已核实的扩展证明时，较新者是同一记录序列的扩展；单纯滞后
  不是冲突。缺少材料只表示暂时无法确认。
* 受信检查点之间在同一记录位置出现不同叶，是真实冲突。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from itertools import combinations

from .merkle import canonical
from .wire import Checkpoint, ConsistencyProof, InclusionProof, Wire


@dataclass(frozen=True)
class Trusted:
    checkpoint: Checkpoint
    witnesses: tuple[str, ...]


@dataclass(frozen=True)
class Conflict:
    agency: str
    size: int
    roots: tuple[str, ...]
    checkpoints: tuple[str, ...]
    earliest_index: int
    first_difference: int | None
    cause: str
    established_at: int = 0

    @property
    def first_affected_index(self) -> int:
        return self.earliest_index


@dataclass(frozen=True)
class Relation:
    old: str
    new: str
    kind: str  # "same" | "extends" | "conflict" | "unknown"
    evidence: str  # "same-root" | "consistency-proof" | "divergent-root" | "none"
    verified: bool = True  # 双方是否都是独立见证过的受信检查点

    @property
    def confirmed(self) -> bool:
        return self.kind in {"same", "extends", "conflict"}


@dataclass
class Assessment:
    trusted: dict[str, Trusted] = field(default_factory=dict)
    conflicts: list[Conflict] = field(default_factory=list)
    relations: list[Relation] = field(default_factory=list)
    latest: dict[str, str] = field(default_factory=dict)
    pending: dict[str, list[str]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def is_trusted(self, checkpoint_id: str) -> bool:
        return checkpoint_id in self.trusted

    def conflict_for(self, checkpoint_id: str) -> Conflict | None:
        for conflict in self.conflicts:
            if checkpoint_id in conflict.checkpoints:
                return conflict
        return None

    def conflicts_for_agency(self, agency: str) -> list[Conflict]:
        return [c for c in self.conflicts if c.agency == agency]

    def active_conflicts(self, at: int) -> list[Conflict]:
        """在时点 at 已经能被双方独立核对到的冲突。"""
        return [c for c in self.conflicts if c.established_at <= at]

    def latest_for(self, agency: str) -> str | None:
        return self.latest.get(agency)

    def relation(self, old: str, new: str) -> Relation | None:
        for relation in self.relations:
            if relation.old == old and relation.new == new:
                return relation
        for relation in self.relations:
            if relation.old == new and relation.new == old:
                return relation
        return None


def _trusted(wire: Wire) -> dict[str, Trusted]:
    out: dict[str, Trusted] = {}
    for cid, cp in wire.checkpoints.items():
        if not cp.authorized:
            continue
        witnesses = tuple(
            sorted(
                {
                    obs.observer
                    for obs in wire.observations_for(cid)
                    if obs.independent and obs.witnessed == cp.as_value()
                }
            )
        )
        if witnesses:
            out[cid] = Trusted(checkpoint=cp, witnesses=witnesses)
    return out


def _proof_map(wire: Wire, trusted: dict[str, Trusted]) -> dict[tuple[str, str, str], ConsistencyProof]:
    """(agency, old, new) -> 已核实的一致性证明，只保留双方均受信的条目。"""
    proofs: dict[tuple[str, str, str], ConsistencyProof] = {}
    for proof in wire.consistencies:
        if not proof.proof_ok:
            continue
        new = wire.checkpoints.get(proof.new)
        old = wire.checkpoints.get(proof.old)
        if new is None or old is None:
            continue
        if proof.old not in trusted or proof.new not in trusted:
            continue
        proofs[(new.agency, proof.old, proof.new)] = proof
    return proofs


def _inclusions_by_checkpoint(wire: Wire, trusted: dict[str, Trusted]) -> dict[str, list[InclusionProof]]:
    out: dict[str, list[InclusionProof]] = {}
    for proof in wire.inclusions:
        if not proof.proof_ok or proof.checkpoint_id not in trusted:
            continue
        out.setdefault(proof.checkpoint_id, []).append(proof)
    return out


def _leaf_at(proofs: list[InclusionProof], index: int) -> dict | None:
    for proof in proofs:
        if proof.index == index:
            return proof.leaf
    return None


def _proven_common_prefix(
    agency: str,
    a: Checkpoint,
    b: Checkpoint,
    trusted: dict[str, Trusted],
    proofs: dict[tuple[str, str, str], ConsistencyProof],
) -> int:
    """双方都已被核实的同一前缀的最大长度（以较低检查点大小为上限）。"""
    limit = min(a.size, b.size)
    common = 0
    for cid, item in trusted.items():
        c = item.checkpoint
        if c.agency != agency or c.size >= limit:
            continue
        if (
            proofs.get((agency, c.id, a.id)) is not None
            and proofs.get((agency, c.id, b.id)) is not None
        ):
            common = max(common, c.size)
    return common


def _pair_scope(
    agency: str,
    a: Checkpoint,
    b: Checkpoint,
    trusted: dict[str, Trusted],
    proofs: dict[tuple[str, str, str], ConsistencyProof],
    inclusions: dict[str, list[InclusionProof]],
) -> tuple[int, int | None]:
    """返回 (最早可能不同的位置, 已证实不同的最早位置或 None)。"""
    common = _proven_common_prefix(agency, a, b, trusted, proofs)
    pa = inclusions.get(a.id, [])
    pb = inclusions.get(b.id, [])
    first_diff: int | None = None
    for i in range(common, min(a.size, b.size)):
        left = _leaf_at(pa, i)
        right = _leaf_at(pb, i)
        if left is not None and right is not None and canonical(left) != canonical(right):
            first_diff = i
            break
    return common, first_diff


def _conflicts(
    trusted: dict[str, Trusted],
    proofs: dict[tuple[str, str, str], ConsistencyProof],
    inclusions: dict[str, list[InclusionProof]],
) -> list[Conflict]:
    grouped: dict[tuple[str, int], list[Checkpoint]] = {}
    for item in trusted.values():
        cp = item.checkpoint
        grouped.setdefault((cp.agency, cp.size), []).append(cp)

    out: list[Conflict] = []
    for (agency, size), checkpoints in sorted(grouped.items()):
        roots = {cp.root for cp in checkpoints}
        if len(roots) <= 1:
            continue
        earliest = size
        first_difference: int | None = None
        for a, b in combinations(checkpoints, 2):
            common, diff = _pair_scope(agency, a, b, trusted, proofs, inclusions)
            earliest = min(earliest, common)
            if diff is not None:
                first_difference = diff if first_difference is None else min(first_difference, diff)
        out.append(
            Conflict(
                agency=agency,
                size=size,
                roots=tuple(sorted(roots)),
                checkpoints=tuple(sorted(cp.id for cp in checkpoints)),
                earliest_index=earliest,
                first_difference=first_difference,
                cause="same-size-divergent-root",
            )
        )

    # 跨规模：已核实的扩展关系却在同一位置给出不同叶，或包含证明本身矛盾。
    by_agency: dict[str, list[Checkpoint]] = {}
    for item in trusted.values():
        by_agency.setdefault(item.checkpoint.agency, []).append(item.checkpoint)
    for agency, checkpoints in sorted(by_agency.items()):
        seen: dict[int, list[tuple[Checkpoint, dict]]] = {}
        for cp in checkpoints:
            for proof in inclusions.get(cp.id, []):
                seen.setdefault(proof.index, []).append((cp, proof.leaf))
        for index, entries in sorted(seen.items()):
            if len(entries) < 2:
                continue
            values = {canonical(leaf) for _, leaf in entries}
            if len(values) <= 1:
                continue
            ids = tuple(sorted({cp.id for cp, _ in entries}))
            # 如果已被同规模冲突覆盖，只补充/收紧最早位置。
            existing = next(
                (
                    c
                    for c in out
                    if c.agency == agency
                    and c.earliest_index <= index < c.size
                    and set(ids) & set(c.checkpoints)
                ),
                None,
            )
            if existing is not None:
                if index < existing.earliest_index or existing.first_difference is None:
                    out[out.index(existing)] = Conflict(
                        agency=existing.agency,
                        size=existing.size,
                        roots=existing.roots,
                        checkpoints=existing.checkpoints,
                        earliest_index=min(existing.earliest_index, index),
                        first_difference=index
                        if existing.first_difference is None
                        else min(existing.first_difference, index),
                        cause=existing.cause,
                    )
                continue
            sizes = [cp.size for cp, _ in entries if index < cp.size]
            out.append(
                Conflict(
                    agency=agency,
                    size=min(sizes) if sizes else index + 1,
                    roots=tuple(sorted({cp.root for cp, _ in entries})),
                    checkpoints=ids,
                    earliest_index=index,
                    first_difference=index,
                    cause="divergent-leaf",
                )
            )
    return out


def _relations(
    trusted: dict[str, Trusted],
    proofs: dict[tuple[str, str, str], ConsistencyProof],
) -> tuple[list[Relation], dict[str, list[str]]]:
    relations: list[Relation] = []
    pending: dict[str, list[str]] = {}
    by_agency: dict[str, list[Checkpoint]] = {}
    for item in trusted.values():
        by_agency.setdefault(item.checkpoint.agency, []).append(item.checkpoint)
    for agency, checkpoints in sorted(by_agency.items()):
        ordered = sorted(checkpoints, key=lambda cp: (cp.size, cp.published, cp.id))
        for i, old in enumerate(ordered):
            for new in ordered[i + 1 :]:
                if old.size == new.size:
                    if old.root == new.root:
                        relations.append(Relation(old.id, new.id, "same", "same-root"))
                    else:
                        relations.append(
                            Relation(old.id, new.id, "conflict", "divergent-root")
                        )
                elif proofs.get((agency, old.id, new.id)) is not None:
                    relations.append(
                        Relation(old.id, new.id, "extends", "consistency-proof")
                    )
                else:
                    relations.append(Relation(old.id, new.id, "unknown", "none"))
                    pending.setdefault(agency, []).extend([old.id, new.id])
    for agency, ids in pending.items():
        pending[agency] = sorted(set(ids))
    return relations, pending


def _latest(
    trusted: dict[str, Trusted],
    proofs: dict[tuple[str, str, str], ConsistencyProof],
    conflicts: list[Conflict],
) -> dict[str, str]:
    by_agency: dict[str, list[Checkpoint]] = {}
    for item in trusted.values():
        by_agency.setdefault(item.checkpoint.agency, []).append(item.checkpoint)
    latest: dict[str, str] = {}
    for agency, checkpoints in by_agency.items():
        conflicted = {cid for c in conflicts if c.agency == agency for cid in c.checkpoints}
        # 冲突中的检查点不能推进“当前版本”；同根同大小者可以。
        base = max(checkpoints, key=lambda cp: (cp.size, cp.published, cp.id))
        if base.id in conflicted:
            latest[agency] = ""
            continue
        latest[agency] = base.id
    return latest


def _established_at(conflict: Conflict, wire: Wire) -> int:
    """冲突最早能被两方独立核对到的时刻：较晚发布的受信版本 + 其见证时间。"""
    seen = 0
    for cid in conflict.checkpoints:
        cp = wire.checkpoints.get(cid)
        if cp is None:
            continue
        for obs in wire.observations_for(cid):
            if obs.independent and obs.witnessed == cp.as_value():
                seen = max(seen, max(cp.published, obs.at))
    return seen


def assess(wire: Wire) -> Assessment:
    trusted = _trusted(wire)
    proofs = _proof_map(wire, trusted)
    inclusions = _inclusions_by_checkpoint(wire, trusted)
    conflicts = _conflicts(trusted, proofs, inclusions)
    conflicts = [
        Conflict(
            agency=c.agency,
            size=c.size,
            roots=c.roots,
            checkpoints=c.checkpoints,
            earliest_index=c.earliest_index,
            first_difference=c.first_difference,
            cause=c.cause,
            established_at=_established_at(c, wire),
        )
        for c in conflicts
    ]
    relations, pending = _relations(trusted, proofs)
    result = Assessment(
        trusted=trusted,
        conflicts=conflicts,
        relations=relations,
        latest=_latest(trusted, proofs, conflicts),
        pending=pending,
    )
    if conflicts:
        result.notes.append("存在受信检查点冲突；冲突范围内的证件停止发放新的入职许可。")
    if pending:
        result.notes.append("缺少可核实的扩展材料，相关较高版本暂时无法确认，不视为冲突。")
    return result


def relation_for(
    assessment: Assessment,
    wire: Wire,
    old_id: str,
    new_id: str,
    *,
    venue: str | None = None,
    now: int | None = None,
) -> Relation:
    """核对 old 与 new 的关系；可按场馆和时点限制可用的一致性证明。"""
    if old_id == new_id:
        return Relation(old_id, new_id, "same", "same-root")
    old = wire.checkpoints.get(old_id)
    new = wire.checkpoints.get(new_id)
    if old is None or new is None:
        return Relation(old_id, new_id, "unknown", "none", False)
    if old.agency != new.agency:
        return Relation(old_id, new_id, "unknown", "none", False)

    old_trusted = old_id in assessment.trusted
    new_trusted = new_id in assessment.trusted
    trusted = old_trusted and new_trusted

    if old.size == new.size:
        if old.root == new.root:
            return Relation(old_id, new_id, "same", "same-root", trusted)
        if trusted:
            return Relation(old_id, new_id, "conflict", "divergent-root", True)
        return Relation(old_id, new_id, "unknown", "none", False)

    low, high = (old, new) if old.size < new.size else (new, old)
    usable = [
        p
        for p in wire.consistencies
        if p.old == low.id
        and p.new == high.id
        and p.proof_ok
        and (venue is None or p.venue == venue)
        and (now is None or p.available <= now)
    ]
    if usable:
        # 一致性证明本身已核实；受信与否只影响是否可作为当前版本。
        return Relation(low.id, high.id, "extends", "consistency-proof", trusted)
    return Relation(low.id, high.id, "unknown", "none", trusted)

