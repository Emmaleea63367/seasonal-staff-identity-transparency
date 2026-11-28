"""场馆身份核验工作流。

单独运行本模块不会改动资料文件；状态保存在调用方给出的 JSON 文件中。
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .assessment import Conflict, Relation, assess, relation_for
from .model import Materials, load_materials
from .wire import (
    COVERAGE_ATTESTORS,
    REVIEWERS,
    Checkpoint,
    InclusionProof,
    Wire,
    load_wire,
)

STATE_VERSION = 1


@dataclass
class Verification:
    allowed: bool
    reason: str
    venue: str
    subject: str
    agency: str | None
    credential: str
    epoch: int | None
    shift: str | None
    basis: str | None = None
    view_checkpoint: str | None = None
    leaf: dict[str, Any] | None = None
    coverage: dict[str, Any] | None = None
    evidence: list[str] = field(default_factory=list)
    pending_view: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "venue": self.venue,
            "subject": self.subject,
            "agency": self.agency,
            "credential": self.credential,
            "epoch": self.epoch,
            "shift": self.shift,
            "basis": self.basis,
            "view_checkpoint": self.view_checkpoint,
            "leaf": self.leaf,
            "coverage": self.coverage,
            "evidence": list(self.evidence),
            "pending_view": list(self.pending_view),
        }


@dataclass
class VenueCheck:
    venue: str
    agency: str
    current: str | None
    status: str  # "ok" | "conflict" | "pending" | "none"
    known: list[str] = field(default_factory=list)
    pending: list[str] = field(default_factory=list)
    conflict: Conflict | None = None
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "venue": self.venue,
            "agency": self.agency,
            "current": self.current,
            "status": self.status,
            "known": list(self.known),
            "pending": list(self.pending),
            "conflict": None if self.conflict is None else {
                "size": self.conflict.size,
                "checkpoints": list(self.conflict.checkpoints),
                "earliest_index": self.conflict.earliest_index,
                "first_difference": self.conflict.first_difference,
            },
            "notes": list(self.notes),
        }


@dataclass
class Recovery:
    agency: str
    status: str  # "ready" | "pending" | "conflict" | "none"
    checkpoint: str | None = None
    reviewer: str | None = None
    supersedes: tuple[str, ...] = ()
    subject: str | None = None
    credential: str | None = None
    basis_old: str | None = None
    reviewed_at: int | None = None
    missing: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "agency": self.agency,
            "status": self.status,
            "checkpoint": self.checkpoint,
            "reviewer": self.reviewer,
            "supersedes": list(self.supersedes),
            "subject": self.subject,
            "credential": self.credential,
            "basis_old": self.basis_old,
            "reviewed_at": self.reviewed_at,
            "missing": list(self.missing),
            "notes": list(self.notes),
        }


def _new_state() -> dict[str, Any]:
    return {
        "version": STATE_VERSION,
        "decisions": {},
        "presentations": [],
        "overrides": {},
        "recovery": None,
        "declarations": [],
    }


class IdentityService:
    """一个值班台状态机：核验、限制、复核、重新放行。"""

    def __init__(
        self,
        materials: Materials | None = None,
        wire: Wire | None = None,
        state: dict[str, Any] | None = None,
    ):
        self.materials = materials if materials is not None else load_materials()
        self.wire = wire if wire is not None else load_wire()
        self.assessment = assess(self.wire)
        self.state = state if state is not None else _new_state()
        if self.state.get("version") != STATE_VERSION:
            raise ValueError("unsupported state version")
        self._bootstrap()
        self._refresh_decisions()

    # ------------------------------------------------------------------ 状态
    @classmethod
    def load(cls, path: Path | str, **kwargs: Any) -> "IdentityService":
        path = Path(path)
        if path.exists():
            state = json.loads(path.read_text(encoding="utf-8"))
        else:
            state = None
        return cls(state=state, **kwargs)

    def save(self, path: Path | str) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.state, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    # -------------------------------------------------------------- 基础查询
    def checkpoint(self, checkpoint_id: str) -> Checkpoint | None:
        return self.wire.checkpoints.get(checkpoint_id)

    def recovered(self, at: int | None = None) -> bool:
        rec = self.state.get("recovery")
        if not rec or rec.get("status") != "applied":
            return False
        return at is None or rec.get("applied_at", 0) <= at

    def current_checkpoint(self, agency: str, at: int | None = None) -> str | None:
        rec = self.state.get("recovery")
        if rec and rec.get("status") == "applied" and rec.get("agency") == agency:
            if at is None or rec.get("applied_at", 0) <= at:
                return rec.get("checkpoint")
        return self.assessment.latest.get(agency) or None

    def _trusted_ids(self, agency: str | None = None, at: int | None = None) -> set[str]:
        ids = set(self.assessment.trusted)
        rec = self.state.get("recovery")
        if rec and rec.get("status") == "applied" and (at is None or rec.get("applied_at", 0) <= at):
            if agency is None or rec.get("agency") == agency:
                ids.add(rec["checkpoint"])
        if agency is not None:
            ids = {cid for cid in ids if cid in self.wire.checkpoints and self.wire.checkpoints[cid].agency == agency}
        return ids

    def _proofs(self) -> list:
        return [p for p in self.wire.consistencies if p.proof_ok]

    def _chain(
        self,
        src: str,
        dst: str,
        *,
        venue: str | None = None,
        at: int | None = None,
    ) -> list[str] | None:
        """在已核实的一致性证明上找 src->dst 的可用链。"""
        if src == dst:
            return []
        edges: dict[str, list[tuple[str, Any]]] = {}
        for proof in self._proofs():
            if venue is not None and proof.venue != venue:
                continue
            if at is not None and proof.available > at:
                continue
            edges.setdefault(proof.old, []).append((proof.new, proof))
        queue: list[tuple[str, list[str]]] = [(src, [])]
        seen = {src}
        while queue:
            node, path = queue.pop(0)
            for nxt, proof in sorted(edges.get(node, []), key=lambda item: item[0]):
                if nxt in seen:
                    continue
                new_path = path + [f"{node}->{nxt}"]
                if nxt == dst:
                    return new_path
                seen.add(nxt)
                queue.append((nxt, new_path))
        return None

    def _inclusion(
        self, checkpoint_id: str, *, subject: str | None = None,
        credential: str | None = None, epoch: int | None = None,
        agency: str | None = None,
    ) -> InclusionProof | None:
        for proof in self.wire.inclusions:
            if proof.checkpoint_id != checkpoint_id or not proof.proof_ok:
                continue
            leaf = proof.leaf
            if agency is not None and leaf.get("agency") != agency:
                continue
            if subject is not None and leaf.get("subject") != subject:
                continue
            if credential is not None and leaf.get("credential") != credential:
                continue
            if epoch is not None and leaf.get("epoch") != epoch:
                continue
            return proof
        return None

    def _leaf_via(
        self,
        basis: str,
        *,
        subject: str,
        credential: str,
        epoch: int,
        venue: str | None = None,
        at: int | None = None,
    ) -> tuple[Checkpoint, InclusionProof, list[str]] | None:
        """在 basis 中核对叶；可直接包含，也可由已核实扩展链带入。"""
        agency = self.wire.checkpoints[basis].agency
        candidates = sorted(
            self._trusted_ids(agency, at),
            key=lambda cid: (self.wire.checkpoints[cid].size, cid),
        )
        for src in candidates:
            if src == basis:
                continue
            proof = self._inclusion(
                src, subject=subject, credential=credential, epoch=epoch, agency=agency
            )
            if proof is None:
                continue
            chain = self._chain(src, basis, venue=venue, at=at)
            if chain is None:
                continue
            # 扩展链保证 src 前缀在 basis 中原样存在。
            return self.wire.checkpoints[src], proof, chain
        direct = self._inclusion(
            basis, subject=subject, credential=credential, epoch=epoch, agency=agency
        )
        if direct is not None:
            return self.wire.checkpoints[basis], direct, []
        return None

    # ------------------------------------------------------------ 资料初始化
    def _bootstrap(self) -> None:
        decisions = self.state.setdefault("decisions", {})
        for admission in self.materials.admissions:
            if admission.id in decisions:
                continue
            person = self.materials.person(admission.person)
            status = "processed" if admission.happened is not None else "pending"
            decisions[admission.id] = {
                "id": admission.id,
                "venue": admission.venue,
                "person": admission.person,
                "subject": person.subject,
                "agency": person.agency,
                "credential": admission.credential,
                "requested": admission.requested,
                "happened": admission.happened,
                "basis": admission.checkpoint,
                "view": admission.checkpoint,
                "status": status,
                "reason": "已有办理确认" if status == "processed" else "等待办理",
                "evidence": [],
                "coverage": False,
                "retained_basis": admission.checkpoint if status == "processed" else None,
            }

    def _refresh_decisions(self) -> None:
        """已办决定若落在冲突范围，交安全复核；不得用新版本覆盖原依据。"""
        for decision in self.state["decisions"].values():
            if decision["status"] in {"pending", "denied"}:
                continue
            conflict = self.assessment.conflict_for(decision["basis"])
            if conflict is None:
                continue
            if decision.get("coverage"):
                continue
            index = self._credential_index(conflict, decision["agency"], decision["credential"])
            if index is not None and index < conflict.earliest_index:
                continue
            if decision["status"] in {"processed", "granted"}:
                decision["status"] = "review_pending"
                decision["reason"] = (
                    f"所据检查点 {decision['basis']} 在记录位置 {conflict.earliest_index} 起存在冲突；"
                    "保留原检查点并交安全复核"
                )

    def _credential_index(
        self, conflict: Conflict, agency: str, credential: str
    ) -> int | None:
        for cid in conflict.checkpoints:
            proof = self._inclusion(cid, agency=agency, credential=credential)
            if proof is not None:
                return proof.index
        return None

    # ---------------------------------------------------------------- 覆盖证明
    def _coverage(
        self,
        agency: str,
        credential: str,
        conflict: Conflict | None,
        *,
        at: int | None = None,
    ) -> dict[str, Any] | None:
        if conflict is None:
            return None
        for stmt in self.wire.coverages:
            if stmt.key not in COVERAGE_ATTESTORS or not stmt.signature_ok:
                continue
            value = stmt.value
            if value.get("agency") != agency:
                continue
            if credential not in value.get("unaffected", []):
                continue
            observed = value.get("observed_at")
            if at is not None and isinstance(observed, int) and observed > at:
                continue
            old = self.wire.checkpoints.get(value.get("old"))
            if old is None or old.id not in self.assessment.trusted:
                continue
            branches = value.get("branches") or []
            if not branches:
                continue
            # 声明必须覆盖冲突双方：每个分支都必须是 old 的已核实扩展。
            branch_ok = all(
                (branch := self.wire.checkpoints.get(branch_id)) is not None
                and (branch.size <= old.size or self._chain(old.id, branch.id) is not None)
                for branch_id in branches
            )
            if not branch_ok:
                continue
            if not {c for c in conflict.checkpoints} <= set(branches):
                continue
            proof = self._inclusion(
                old.id, agency=agency, credential=credential
            )
            if proof is None or proof.index >= conflict.earliest_index:
                continue
            return {
                "attestor": stmt.key,
                "old": old.id,
                "branches": list(branches),
                "unaffected": list(value.get("unaffected", [])),
                "observed_at": observed,
                "index": proof.index,
                "leaf": proof.leaf,
            }
        return None

    def _barred_generation(
        self,
        agency: str,
        credential: str,
        epoch: int | None,
        *,
        branches: Iterable[str] | None = None,
    ) -> bool:
        """落在此前分支冲突范围内的证件代次，不得凭迟到旧证明恢复。

        只在冲突已对本馆生效、或本馆已按修订发布恢复时适用；普通滞后仍按
        本馆最后确认的版本核验。
        """
        if not branches:
            return False
        for cid in branches:
            proof = self._inclusion(
                cid, agency=agency, credential=credential, epoch=epoch
            )
            if proof is None:
                continue
            conflict = self.assessment.conflict_for(cid)
            if conflict is not None and proof.index >= conflict.earliest_index:
                return True
        return False

    # ---------------------------------------------------------------- 场馆视图
    def venue_view(self, venue_id: str, at: int | None = None) -> dict[str, VenueCheck]:
        venue = self.materials.venue(venue_id)
        checks: dict[str, VenueCheck] = {}
        recovered = self.state.get("recovery")
        for agency in venue.agencies:
            known: list[Checkpoint] = []
            for item in self.assessment.trusted.values():
                cp = item.checkpoint
                if cp.agency != agency:
                    continue
                when = self.materials.knowledge_time(venue_id, cp.id)
                if when is not None and (at is None or when <= at):
                    known.append(cp)
            if (
                recovered
                and recovered.get("status") == "applied"
                and recovered.get("agency") == agency
                and (at is None or recovered.get("applied_at", 0) <= at)
            ):
                repl = self.wire.checkpoints.get(recovered["checkpoint"])
                if repl is not None:
                    known.append(repl)
            known = sorted(known, key=lambda cp: (cp.size, cp.published, cp.id))
            check = VenueCheck(venue=venue_id, agency=agency, current=None, status="none")
            check.known = [cp.id for cp in known]
            if not known:
                checks[agency] = check
                continue
            recovery_id = (
                recovered.get("checkpoint")
                if recovered
                and recovered.get("status") == "applied"
                and recovered.get("agency") == agency
                and (at is None or recovered.get("applied_at", 0) <= at)
                else None
            )
            if recovery_id is not None:
                # 值班员已凭目录方修订发布和独立复核重新开放；被取代的历史分支
                # 仍保留在记录里，但不再作为当前限制依据。
                repl = self.wire.checkpoints[recovery_id]
                superseded = set(recovered.get("supersedes") or [])
                check.status = "ok"
                check.current = repl.id
                check.pending = []
                check.notes.append(
                    "已按修订发布与独立复核恢复；取代 " + ", ".join(sorted(superseded))
                )
                checks[agency] = check
                continue
            current = known[0]
            pending: list[str] = []
            conflict: Conflict | None = None
            active = self.assessment.active_conflicts(at if at is not None else 10**9)
            active_ids = {
                cid for c in active if c.agency == agency for cid in c.checkpoints
            }
            for cp in known[1:]:
                if cp.size == current.size:
                    if cp.root == current.root:
                        if cp.published >= current.published:
                            current = cp
                        continue
                    if cp.id in active_ids or current.id in active_ids:
                        conflict = self.assessment.conflict_for(cp.id) or self.assessment.conflict_for(
                            current.id
                        )
                    if conflict is None:
                        # 冲突在本馆尚未成立：按滞后处理，不据此限制工作人员。
                        pending.append(cp.id)
                        continue
                    break
                if self._chain(current.id, cp.id, venue=venue_id, at=at) is not None:
                    current = cp
                else:
                    pending.append(cp.id)
            if conflict is not None:
                check.status = "conflict"
                check.conflict = conflict
            elif pending:
                check.status = "pending"
                check.pending = pending
                check.notes.append("较高版本缺少可核实的一致性证明，暂时无法确认")
            else:
                check.status = "ok"
            check.current = current.id if conflict is None else None
            checks[agency] = check
        return checks

    def compare(
        self,
        old_id: str,
        new_id: str,
        *,
        venue: str | None = None,
        at: int | None = None,
    ) -> Relation:
        return relation_for(
            self.assessment, self.wire, old_id, new_id, venue=venue, now=at
        )

    # ------------------------------------------------------------------ 核验
    def verify_presentation(
        self,
        venue: str,
        subject: str,
        credential: str,
        epoch: int,
        shift: str,
        *,
        at: int | None = None,
    ) -> Verification:
        result = Verification(
            allowed=False,
            reason="",
            venue=venue,
            subject=subject,
            agency=None,
            credential=credential,
            epoch=epoch,
            shift=shift,
        )
        try:
            venue_row = self.materials.venue(venue)
        except KeyError:
            result.reason = "未知场馆"
            return result
        person = self.materials.subject_person(subject)
        if person is None:
            result.reason = "目录中没有该具名工作人员"
            return result
        result.agency = person.agency
        override = self.state.get("overrides", {}).get(person.id)
        current_credential = override["credential"] if override else person.credential
        current_agency = override["agency"] if override else person.agency
        result.agency = current_agency
        if not venue_row.serves(current_agency):
            result.reason = "该场馆不办理此机构的认证"
            return result
        if credential != current_credential:
            result.reason = "出示证件与人事当前核定的证件不符"
            result.evidence.append(f"人事核定 {current_credential}")
            return result
        if shift != person.shift:
            result.reason = "本次出示班次与独立人事班次不符"
            result.evidence.append(f"人事班次 {person.shift}")
            return result

        checks = self.venue_view(venue, at)
        check = checks.get(current_agency)
        if check is None or not check.known:
            result.reason = "缺少该机构目录检查点"
            return result
        result.pending_view = check.pending
        if check.status == "pending":
            result.evidence.append("较高版本暂未确认，按最后确认版本核验")

        # 只在场馆自己已能核对到同规模异摘要时按冲突处理；仅存在尚未到达的
        # 较高版本时按滞后处理，避免把普通滞后误判为冲突。
        active_conflict = None
        if check.status == "conflict" and check.conflict is not None and not self.recovered(at):
            active_conflict = check.conflict
        basis = check.current
        coverage = None
        if active_conflict is not None:
            coverage = self._coverage(current_agency, credential, active_conflict, at=at)
            if coverage is not None and coverage["old"] not in check.known:
                # 本馆尚未取得覆盖声明所依据的版本，无法据它放行。
                coverage = None
                result.evidence.append("覆盖声明所依据版本本馆尚未取得")
            if coverage is not None:
                basis = coverage["old"]
                result.coverage = coverage
                result.evidence.append("覆盖证明确认该证件不在冲突范围")
            else:
                index = self._credential_index(active_conflict, current_agency, credential)
                if index is None or index >= active_conflict.earliest_index:
                    if index is None:
                        result.reason = "缺少可核对的覆盖证据，无法证明冲突部分不涉及该证件"
                    else:
                        result.reason = (
                            f"证件落在冲突影响范围（记录位置 {active_conflict.earliest_index} 起）"
                        )
                else:
                    result.reason = "缺少可核对的覆盖证据，无法证明冲突部分不涉及该证件"
                result.view_checkpoint = check.current
                return result
        if basis is None:
            result.reason = "当前没有可核实的目录检查点"
            return result
        result.view_checkpoint = check.current or basis

        barriers: list[str] = []
        if active_conflict is not None:
            barriers = list(active_conflict.checkpoints)
        elif self.recovered(at):
            rec = self.state.get("recovery") or {}
            barriers = list(rec.get("supersedes") or [])
        if self._barred_generation(
            current_agency, credential, epoch, branches=barriers
        ):
            result.reason = "该证件代次属于上一次冲突范围，不能凭迟到证明恢复"
            result.evidence.append("冲突代次")
            return result

        scope = check.known
        max_epoch = self._max_epoch(
            current_agency, subject, credential, at, scope=scope
        )
        if max_epoch is not None and epoch < max_epoch:
            result.reason = f"证件代次已过期（目录最高代次 {max_epoch}）"
            result.evidence.append(f"最高代次 {max_epoch}")
            return result
        if max_epoch is not None and epoch > max_epoch:
            result.reason = "目录中没有该证件代次"
            return result

        found = self._leaf_via(
            basis,
            subject=subject,
            credential=credential,
            epoch=epoch,
            venue=venue,
            at=at,
        )
        if found is None:
            result.reason = "缺少可核对的包含证明"
            result.basis = basis
            return result
        proof_cp, proof, chain = found
        leaf = proof.leaf
        result.basis = proof_cp.id
        result.leaf = leaf
        if leaf.get("agency") != current_agency:
            result.reason = "目录记录的机构与人事核定不符"
            return result
        if leaf.get("state") != "active":
            result.reason = f"目录状态为 {leaf.get('state')}"
            return result
        if chain:
            result.evidence.append("扩展链 " + " / ".join(chain))
        result.evidence.append(f"包含证明 {proof_cp.id} 第 {proof.index} 条")
        result.allowed = True
        result.reason = "可继续使用"
        return result

    def _max_epoch(
        self,
        agency: str,
        subject: str,
        credential: str,
        at: int | None,
        *,
        scope: Iterable[str] | None = None,
    ) -> int | None:
        epochs: list[int] = []
        ids = set(self._trusted_ids(agency, at))
        if scope is not None:
            ids &= set(scope)
        for cid in ids:
            proof = self._inclusion(cid, agency=agency, subject=subject, credential=credential)
            if proof is not None and isinstance(proof.leaf.get("epoch"), int):
                epochs.append(proof.leaf["epoch"])
        return max(epochs) if epochs else None

    def _venue_epoch(
        self, venue: str, agency: str, subject: str, credential: str, at: int | None
    ) -> int | None:
        """按场馆已取得的检查点确定该证件在此馆可出示的代次。"""
        check = self.venue_view(venue, at).get(agency)
        scope = check.known if check is not None else None
        return self._max_epoch(agency, subject, credential, at, scope=scope)

    # ---------------------------------------------------------------- 入职办理
    def process_admissions(self, at: int | None = None) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for decision in self.state["decisions"].values():
            if decision["status"] != "pending":
                continue
            when = decision["requested"] if at is None else at
            epoch = self._venue_epoch(
                decision["venue"],
                decision["agency"],
                decision["subject"],
                decision["credential"],
                when,
            )
            verification = self.verify_presentation(
                decision["venue"],
                decision["subject"],
                decision["credential"],
                epoch if epoch is not None else 1,
                self.materials.person(decision["person"]).shift,
                at=when,
            )
            if verification.allowed:
                decision["status"] = "granted"
                decision["happened"] = when
                decision["basis"] = verification.basis or decision["basis"]
                decision["view"] = verification.view_checkpoint or decision["basis"]
                decision["coverage"] = verification.coverage is not None
                decision["epoch"] = verification.epoch
                decision["reason"] = "核验通过，办理上岗"
                decision["evidence"] = verification.evidence
            else:
                decision["status"] = "denied"
                decision["reason"] = verification.reason
                decision["evidence"] = verification.evidence
            out.append(dict(decision))
        return out

    def decide(self, admission_id: str, *, at: int | None = None) -> dict[str, Any]:
        decision = self.state["decisions"].get(admission_id)
        if decision is None:
            raise KeyError(admission_id)
        if decision["status"] != "pending":
            return dict(decision)
        source = next(a for a in self.materials.admissions if a.id == admission_id)
        when = source.requested if at is None else at
        epoch = self._venue_epoch(
            source.venue,
            decision["agency"],
            decision["subject"],
            decision["credential"],
            when,
        )
        verification = self.verify_presentation(
            source.venue,
            decision["subject"],
            decision["credential"],
            epoch if epoch is not None else 1,
            self.materials.person(source.person).shift,
            at=when,
        )
        if verification.allowed:
            decision.update(
                status="granted",
                happened=when,
                basis=verification.basis,
                view=verification.view_checkpoint or verification.basis,
                coverage=verification.coverage is not None,
                reason="核验通过，办理上岗",
                evidence=verification.evidence,
            )
        else:
            decision.update(
                status="denied",
                reason=verification.reason,
                evidence=verification.evidence,
            )
        return dict(decision)

    # ------------------------------------------------------------------ 复核
    def evaluate_recovery(self, at: int | None = None) -> list[Recovery]:
        results: list[Recovery] = []
        for conflict in self.assessment.conflicts:
            rec = Recovery(agency=conflict.agency, status="pending")
            reviews = [
                stmt
                for stmt in self.wire.coverages
                if stmt.key in REVIEWERS
                and stmt.signature_ok
                and stmt.value.get("agency") == conflict.agency
                and stmt.value.get("checkpoint") in self.wire.checkpoints
            ]
            if not reviews:
                rec.missing.append("独立复核")
                results.append(rec)
                continue
            stmt = reviews[0]
            value = stmt.value
            replacement = self.wire.checkpoints[value["checkpoint"]]
            rec.reviewer = stmt.key
            rec.checkpoint = replacement.id
            rec.supersedes = tuple(value.get("supersedes", []))
            rec.subject = value.get("subject")
            rec.credential = value.get("credential")
            reviewed_at = value.get("reviewed_at")
            rec.reviewed_at = reviewed_at if isinstance(reviewed_at, int) else None

            if not replacement.authorized:
                rec.missing.append("目录方发布的修订检查点")
            if replacement.id in conflict.checkpoints or replacement.root in conflict.roots:
                rec.status = "conflict"
                rec.missing.append("不得以冲突分支作为当前版本")
            if replacement.size <= conflict.size:
                rec.missing.append("修订检查点未晚于冲突版本")
            missing_supersedes = set(conflict.checkpoints) - set(rec.supersedes)
            if missing_supersedes:
                rec.missing.append("复核未覆盖全部冲突检查点")

            proof_found = None
            bases = []
            for cid, item in self.assessment.trusted.items():
                cp = item.checkpoint
                if cp.agency != conflict.agency or cp.size > replacement.size:
                    continue
                chain = self._chain(cid, replacement.id)
                if chain is not None:
                    bases.append(cid)
                    if proof_found is None or cp.size > self.wire.checkpoints[proof_found].size:
                        proof_found = cid
            if proof_found is None:
                rec.missing.append("一致性证明")
            else:
                rec.basis_old = proof_found
                chain = self._chain(proof_found, replacement.id) or []
                if at is not None and any(
                    p.old == proof_found and p.new == replacement.id and p.available > at
                    for p in self.wire.consistencies
                ):
                    rec.missing.append("一致性证明尚未到可用时间")

            if not rec.subject or not rec.credential:
                rec.missing.append("受影响人员凭据")
            else:
                leaf = self._inclusion(
                    replacement.id,
                    agency=conflict.agency,
                    subject=rec.subject,
                    credential=rec.credential,
                )
                if leaf is None or leaf.leaf.get("state") != "active":
                    rec.missing.append("受影响人员凭据")
            if rec.reviewed_at is not None and at is not None and rec.reviewed_at > at:
                rec.missing.append("独立复核尚未完成")

            rec.missing = list(dict.fromkeys(rec.missing))
            rec.status = "ready" if not rec.missing else "pending"
            if rec.status == "ready":
                rec.notes.append("目录方修订发布与独立复核均可核对")
            results.append(rec)
        return results

    def apply_recovery(self, *, at: int | None = None) -> dict[str, Any]:
        candidates = self.evaluate_recovery(at)
        ready = [r for r in candidates if r.status == "ready"]
        if not ready:
            return {
                "applied": False,
                "recovery": [r.as_dict() for r in candidates],
                "reason": "缺少恢复所需材料",
            }
        rec = ready[0]
        self.state["recovery"] = {
            "status": "applied",
            "agency": rec.agency,
            "checkpoint": rec.checkpoint,
            "reviewer": rec.reviewer,
            "supersedes": list(rec.supersedes),
            "subject": rec.subject,
            "credential": rec.credential,
            "basis_old": rec.basis_old,
            "reviewed_at": rec.reviewed_at,
            "applied_at": at if at is not None else rec.reviewed_at,
        }
        return {"applied": True, "recovery": dict(self.state["recovery"])}

    def apply_recredential(self, *, at: int | None = None) -> dict[str, Any]:
        rec = self.state.get("recovery")
        if not rec or rec.get("status") != "applied":
            return {"applied": False, "reason": "尚未完成修订发布与独立复核"}
        subject = rec.get("subject")
        credential = rec.get("credential")
        person = self.materials.subject_person(subject)
        if person is None:
            return {"applied": False, "reason": "复核中没有对应的具名工作人员"}
        leaf_proof = self._inclusion(
            rec["checkpoint"], agency=rec["agency"], subject=subject, credential=credential
        )
        if leaf_proof is None or leaf_proof.leaf.get("state") != "active":
            return {"applied": False, "reason": "修订检查点中没有可核实的现任凭据"}
        leaf = leaf_proof.leaf
        self.state["overrides"][person.id] = {
            "credential": credential,
            "agency": rec["agency"],
            "epoch": leaf.get("epoch"),
            "source": rec["reviewer"],
            "at": at if at is not None else rec.get("reviewed_at"),
        }
        reviewed = []
        for decision in self.state["decisions"].values():
            if decision["person"] != person.id:
                continue
            if decision["status"] == "review_pending":
                decision["status"] = "reviewed"
                decision["reason"] = (
                    "安全复核完成；保留原检查点 "
                    f"{decision.get('retained_basis') or decision['basis']}，"
                    f"现任凭据重新核定为 {credential}"
                )
                decision["review"] = {
                    "reviewer": rec["reviewer"],
                    "checkpoint": rec["checkpoint"],
                    "credential": credential,
                }
                reviewed.append(decision["id"])
        return {
            "applied": True,
            "person": person.id,
            "subject": subject,
            "agency": rec["agency"],
            "credential": credential,
            "epoch": leaf.get("epoch"),
            "reviewed_decisions": reviewed,
        }

    # ---------------------------------------------------------------- 放行
    def present(
        self,
        venue: str,
        subject: str,
        credential: str,
        epoch: int,
        shift: str,
        *,
        at: int | None = None,
    ) -> dict[str, Any]:
        verification = self.verify_presentation(
            venue, subject, credential, epoch, shift, at=at
        )
        person = self.materials.subject_person(subject)
        record = verification.as_dict()
        record["id"] = f"P-{len(self.state['presentations']) + 1}"
        record["at"] = at
        record["person"] = person.id if person else None
        self.state["presentations"].append(record)
        return record

    # ---------------------------------------------------------------- 值班查询
    def duty_report(self, *, at: int | None = None) -> dict[str, Any]:
        restrictions: list[dict[str, Any]] = []
        now = at if at is not None else 10**9
        for conflict in self.assessment.conflicts:
            if conflict.established_at > now:
                # 冲突双方尚未都能被独立核对到，此时只登记临时缺料。
                continue
            for venue in self.materials.venues.values():
                if not venue.serves(conflict.agency):
                    continue
                view = self.venue_view(venue.id, at).get(conflict.agency)
                involved = False
                reasons = []
                if view is not None and view.status == "conflict":
                    involved = True
                    reasons.append("场馆已观察到同规模异摘要检查点")
                for decision in self.state["decisions"].values():
                    if (
                        decision["venue"] == venue.id
                        and decision["agency"] == conflict.agency
                        and decision["status"] in {"review_pending"}
                    ):
                        involved = True
                        reasons.append(f"已办决定 {decision['id']} 待复核")
                if not involved:
                    continue
                missing = []
                if view is not None and view.status == "pending":
                    missing.append("一致性证明（较高版本暂未确认）")
                if not self.recovered(at):
                    for rec in self.evaluate_recovery(at):
                        if rec.agency == conflict.agency:
                            missing.extend(rec.missing)
                restrictions.append(
                    {
                        "venue": venue.id,
                        "agency": conflict.agency,
                        "active": not self.recovered(at),
                        "scope_start": conflict.earliest_index,
                        "scope_confirmed": conflict.first_difference is not None,
                        "established_at": conflict.established_at,
                        "checkpoints": list(conflict.checkpoints),
                        "reasons": list(dict.fromkeys(reasons)),
                        "missing_evidence": list(dict.fromkeys(missing)),
                        "coverage": [
                            {
                                "attestor": c.key,
                                "unaffected": list(c.value.get("unaffected", [])),
                            }
                            for c in self.wire.coverages
                            if c.signature_ok
                            and c.key in COVERAGE_ATTESTORS
                            and c.value.get("agency") == conflict.agency
                        ],
                    }
                )
        pending = [
            {
                "id": d["id"],
                "venue": d["venue"],
                "person": d["person"],
                "credential": d["credential"],
                "basis": d.get("retained_basis") or d["basis"],
                "status": d["status"],
                "reason": d["reason"],
            }
            for d in self.state["decisions"].values()
            if d["status"] == "review_pending"
        ]
        recoveries = [r.as_dict() for r in self.evaluate_recovery(at)]
        return {
            "restrictions": restrictions,
            "pending_decisions": pending,
            "recoveries": recoveries,
            "recovery_applied": self.recovered(at),
        }

    def staff_status(self, subject: str) -> dict[str, Any]:
        person = self.materials.subject_person(subject)
        if person is None:
            return {"subject": subject, "known": False}
        override = self.state.get("overrides", {}).get(person.id)
        credential = override["credential"] if override else person.credential
        epoch = override.get("epoch") if override else None
        decisions = [
            d for d in self.state["decisions"].values() if d["person"] == person.id
        ]
        pending = [d for d in decisions if d["status"] == "review_pending"]
        next_step = "可按当前目录版本向场馆出示"
        if pending:
            next_step = "证件代次已进入冲突范围，等待安全复核与现任机构重新核定"
        elif any(d["status"] == "reviewed" for d in decisions):
            next_step = f"现任凭据为 {credential}，可向场馆出示以办理下一次上岗"
        elif any(d["status"] == "denied" for d in decisions):
            next_step = "上一次办理未通过，请核对待出示证件与人事班次"
        else:
            agency = override["agency"] if override else person.agency
            available = [
                venue.id
                for venue in self.materials.venues.values()
                if venue.serves(agency)
            ]
            epoch_guess = self._max_epoch(agency, subject, credential, None)
            usable = []
            for venue_id in available:
                if epoch_guess is None:
                    break
                outcome = self.verify_presentation(
                    venue_id, subject, credential, epoch_guess, person.shift
                )
                if outcome.allowed:
                    usable.append(venue_id)
            if usable:
                next_step = (
                    f"现任凭据 {credential}（代次 {epoch_guess}）可向 "
                    + "、".join(sorted(usable))
                    + " 出示"
                )
            elif self.assessment.conflicts_for_agency(agency) and not self.recovered():
                next_step = "本机构目录版本存在冲突，等待目录方修订发布与独立复核"
        return {
            "subject": subject,
            "known": True,
            "person": person.id,
            "agency": override["agency"] if override else person.agency,
            "credential": credential,
            "epoch": epoch,
            "shift": person.shift,
            "decisions": [
                {"id": d["id"], "status": d["status"], "reason": d["reason"]}
                for d in decisions
            ],
            "next_step": next_step,
        }

    def schedule(self, venue: str, agency: str) -> list[dict[str, Any]]:
        venue_row = self.materials.venue(venue)
        if not venue_row.serves(agency):
            raise ValueError("该场馆不办理此机构的认证")
        rows = []
        for person in self.materials.people.values():
            if person.agency != agency:
                continue
            override = self.state.get("overrides", {}).get(person.id)
            rows.append(
                {
                    "venue": venue,
                    "agency": agency,
                    "person": person.id,
                    "subject": person.subject,
                    "credential": override["credential"] if override else person.credential,
                    "shift": person.shift,
                }
            )
        return sorted(rows, key=lambda row: (row["shift"], row["person"]))
