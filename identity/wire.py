"""读取并核验交换材料：目录检查点、独立见证、包含/一致性证明和覆盖声明。"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from .merkle import (
    ProofError,
    canonical,
    leaf_hash,
    verify_consistency,
    verify_inclusion,
)

WIRE = Path(__file__).resolve().parents[1] / "wire"

# 各机构只认自己的目录发布签名。
DIRECTORY_KEYS = {
    "guide-coop": "guide-directory",
    "park-group": "park-directory",
}
# 独立见证台：用自己的签名确认观察到的检查点。
INDEPENDENT_WITNESSES = frozenset({"witness-east", "witness-west"})
# 复核台：可复核替代检查点和受影响人员凭据，但不能代替目录方签检查点。
REVIEWERS = frozenset({"review-office"})
# 覆盖证明声明人：可按自己核实的范围证明某些凭据未受冲突影响。
COVERAGE_ATTESTORS = frozenset({"witness-coverage"})


class WireError(ValueError):
    """交换材料结构或签名不可用。"""


@dataclass(frozen=True)
class Checkpoint:
    id: str
    agency: str
    size: int
    root: str
    published: int
    signer: str
    signature_ok: bool

    @property
    def authorized(self) -> bool:
        """发布者必须是该机构获准的目录签名方。"""
        return self.signature_ok and DIRECTORY_KEYS.get(self.agency) == self.signer

    @property
    def root_bytes(self) -> bytes:
        return bytes.fromhex(self.root)

    def as_value(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "agency": self.agency,
            "size": self.size,
            "root": self.root,
            "published": self.published,
        }


@dataclass(frozen=True)
class Observation:
    checkpoint_id: str
    observer: str
    at: int
    witnessed: dict[str, Any]
    signature_ok: bool
    matches: bool

    @property
    def independent(self) -> bool:
        return self.signature_ok and self.matches and self.observer in INDEPENDENT_WITNESSES

    @property
    def review(self) -> bool:
        return self.signature_ok and self.matches and self.observer in REVIEWERS


@dataclass(frozen=True)
class CoverageStatement:
    key: str
    value: dict[str, Any]
    signature_ok: bool


@dataclass(frozen=True)
class InclusionProof:
    checkpoint_id: str
    index: int
    leaf: dict[str, Any]
    path: list[str]
    proof_ok: bool


@dataclass(frozen=True)
class ConsistencyProof:
    old: str
    new: str
    path: list[str]
    available: int
    venue: str
    proof_ok: bool


@dataclass
class Wire:
    checkpoints: dict[str, Checkpoint] = field(default_factory=dict)
    observations: list[Observation] = field(default_factory=list)
    coverages: list[CoverageStatement] = field(default_factory=list)
    inclusions: list[InclusionProof] = field(default_factory=list)
    consistencies: list[ConsistencyProof] = field(default_factory=list)
    keys: dict[str, Any] = field(default_factory=dict)
    issues: list[str] = field(default_factory=list)

    def observations_for(self, checkpoint_id: str) -> list[Observation]:
        return [o for o in self.observations if o.checkpoint_id == checkpoint_id]


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise WireError(f"cannot read {path}: {exc}") from exc


def _verify(keys: dict[str, Any], key_id: str, signature: str, value: Any) -> bool:
    key = keys.get(key_id)
    if key is None:
        return False
    try:
        key.verify(base64.b64decode(signature, validate=True), canonical(value))
    except (InvalidSignature, ValueError):
        return False
    return True


def _checkpoint_value(value: Any) -> tuple[str, str, int, str, int]:
    if not isinstance(value, dict):
        raise WireError("checkpoint value is not an object")
    try:
        cid = value["id"]
        agency = value["agency"]
        size = value["size"]
        root = value["root"]
        published = value["published"]
    except KeyError as exc:
        raise WireError(f"checkpoint missing {exc}") from exc
    if not all(isinstance(x, str) and x for x in (cid, agency, root)):
        raise WireError("checkpoint has an empty identifier, agency or root")
    if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
        raise WireError(f"checkpoint {cid} has invalid size")
    if not isinstance(published, int) or isinstance(published, bool):
        raise WireError(f"checkpoint {cid} has invalid published time")
    try:
        raw_root = bytes.fromhex(root)
    except ValueError as exc:
        raise WireError(f"checkpoint {cid} root is not hex") from exc
    if len(raw_root) != 32:
        raise WireError(f"checkpoint {cid} root is not 32 bytes")
    return cid, agency, size, root, published


def load_wire(wire_dir: Path | str = WIRE) -> Wire:
    """读取资料目录。签名或证明不合格的条目保留但会被标为不可信。"""
    wire_dir = Path(wire_dir)
    keys: dict[str, Any] = {}
    for pub in sorted(wire_dir.glob("*.pub")):
        try:
            keys[pub.stem] = load_pem_public_key(pub.read_bytes())
        except ValueError as exc:
            raise WireError(f"invalid public key {pub.name}: {exc}") from exc

    wire = Wire(keys=keys)

    checkpoints_raw = _read_json(wire_dir / "checkpoints.json")
    if not isinstance(checkpoints_raw, list):
        raise WireError("checkpoints.json must be a list")
    for bundle in checkpoints_raw:
        if not isinstance(bundle, dict) or "checkpoint" not in bundle or "observation" not in bundle:
            raise WireError("checkpoint bundle must contain checkpoint and observation")
        cp_raw = bundle["checkpoint"]
        ob_raw = bundle["observation"]
        if not isinstance(cp_raw, dict) or not isinstance(ob_raw, dict):
            raise WireError("checkpoint bundle entries must be objects")
        signer = cp_raw.get("key")
        value = cp_raw.get("value")
        cid, agency, size, root, published = _checkpoint_value(value)
        if cid in wire.checkpoints:
            raise WireError(f"duplicate checkpoint id {cid}")
        cp = Checkpoint(
            id=cid,
            agency=agency,
            size=size,
            root=root,
            published=published,
            signer=str(signer),
            signature_ok=_verify(keys, str(signer), str(cp_raw.get("signature", "")), value),
        )
        wire.checkpoints[cid] = cp

        observer = str(ob_raw.get("key"))
        ob_value = ob_raw.get("value")
        if not isinstance(ob_value, dict):
            raise WireError(f"observation for {cid} is not an object")
        witnessed = ob_value.get("witnessed")
        at = ob_value.get("at")
        if not isinstance(witnessed, dict) or not isinstance(at, int) or isinstance(at, bool):
            raise WireError(f"observation for {cid} is malformed")
        wire.observations.append(
            Observation(
                checkpoint_id=cid,
                observer=observer,
                at=at,
                witnessed=witnessed,
                signature_ok=_verify(keys, observer, str(ob_raw.get("signature", "")), ob_value),
                matches=witnessed == cp.as_value(),
            )
        )

    for item in _read_json(wire_dir / "coverage.json"):
        if not isinstance(item, dict):
            raise WireError("coverage entry must be an object")
        key = str(item.get("key"))
        value = item.get("value")
        if not isinstance(value, dict):
            raise WireError("coverage value must be an object")
        wire.coverages.append(
            CoverageStatement(
                key=key,
                value=value,
                signature_ok=_verify(keys, key, str(item.get("signature", "")), value),
            )
        )

    for item in _read_json(wire_dir / "inclusion.json"):
        if not isinstance(item, dict):
            raise WireError("inclusion entry must be an object")
        cid = item.get("checkpoint")
        cp = wire.checkpoints.get(str(cid))
        if cp is None:
            wire.issues.append(f"inclusion proof references unknown checkpoint {cid}")
            continue
        index = item.get("index")
        leaf = item.get("leaf")
        path = item.get("path")
        if (
            not isinstance(index, int)
            or isinstance(index, bool)
            or not isinstance(leaf, dict)
            or not isinstance(path, list)
            or not all(isinstance(p, str) for p in path)
        ):
            raise WireError(f"inclusion proof for {cid} is malformed")
        try:
            ok = verify_inclusion(index, cp.size, leaf_hash(leaf), path, cp.root_bytes)
        except (ProofError, ValueError):
            ok = False
        wire.inclusions.append(
            InclusionProof(checkpoint_id=str(cid), index=index, leaf=leaf, path=path, proof_ok=ok)
        )

    for item in _read_json(wire_dir / "consistency.json"):
        if not isinstance(item, dict):
            raise WireError("consistency entry must be an object")
        old_id = str(item.get("old"))
        new_id = str(item.get("new"))
        old = wire.checkpoints.get(old_id)
        new = wire.checkpoints.get(new_id)
        path = item.get("path")
        available = item.get("available")
        venue = item.get("venue")
        if (
            not isinstance(path, list)
            or not all(isinstance(p, str) for p in path)
            or not isinstance(available, int)
            or isinstance(available, bool)
            or not isinstance(venue, str)
        ):
            raise WireError(f"consistency proof {old_id}->{new_id} is malformed")
        ok = False
        if old is not None and new is not None:
            try:
                ok = verify_consistency(
                    old.size, new.size, old.root_bytes, new.root_bytes, path
                )
            except (ProofError, ValueError):
                ok = False
        else:
            wire.issues.append(f"consistency proof references unknown checkpoint {old_id}->{new_id}")
        wire.consistencies.append(
            ConsistencyProof(
                old=old_id,
                new=new_id,
                path=path,
                available=available,
                venue=venue,
                proof_ok=ok,
            )
        )

    return wire
