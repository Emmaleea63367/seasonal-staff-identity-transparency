"""核验合成签名、包含证明与一致性证明，以及冲突推理。"""
import json
from pathlib import Path
import unittest

from identity.assessment import assess, relation_for
from identity.merkle import leaf_hash, verify_consistency, verify_inclusion
from identity.wire import load_wire

WIRE = Path(__file__).resolve().parents[1] / "wire"


class WireVerificationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.wire = load_wire()

    def test_every_checkpoint_and_witness_signature_verifies(self):
        for bundle in json.loads((WIRE / "checkpoints.json").read_text()):
            signer = bundle["checkpoint"]["key"]
            self.assertTrue(self.wire.checkpoints[bundle["checkpoint"]["value"]["id"]].signature_ok)
            self.assertEqual(self.wire.checkpoints[bundle["checkpoint"]["value"]["id"]].signer, signer)
            observation = self.wire.observations_for(bundle["checkpoint"]["value"]["id"])[0]
            self.assertTrue(observation.signature_ok)
            self.assertTrue(observation.matches)

    def test_coverage_signatures_verify(self):
        self.assertTrue(self.wire.coverages)
        for statement in self.wire.coverages:
            self.assertTrue(statement.signature_ok)

    def test_inclusion_proofs_verify_against_signed_roots(self):
        self.assertTrue(self.wire.inclusions)
        for proof in self.wire.inclusions:
            checkpoint = self.wire.checkpoints[proof.checkpoint_id]
            self.assertTrue(
                verify_inclusion(
                    proof.index,
                    checkpoint.size,
                    leaf_hash(proof.leaf),
                    proof.path,
                    checkpoint.root_bytes,
                ),
                proof.checkpoint_id,
            )

    def test_consistency_proofs_verify_against_signed_roots(self):
        self.assertTrue(self.wire.consistencies)
        for proof in self.wire.consistencies:
            old = self.wire.checkpoints[proof.old]
            new = self.wire.checkpoints[proof.new]
            self.assertTrue(
                verify_consistency(
                    old.size, new.size, old.root_bytes, new.root_bytes, proof.path
                ),
                f"{proof.old}->{proof.new}",
            )

    def test_tampered_leaf_is_rejected(self):
        proof = self.wire.inclusions[0]
        checkpoint = self.wire.checkpoints[proof.checkpoint_id]
        tampered = dict(proof.leaf, state="disabled")
        self.assertFalse(
            verify_inclusion(
                proof.index,
                checkpoint.size,
                leaf_hash(tampered),
                proof.path,
                checkpoint.root_bytes,
            )
        )

    def test_reviewer_observation_is_not_independent(self):
        replacement = self.wire.checkpoints["coop-repair"]
        self.assertTrue(replacement.authorized)
        observation = self.wire.observations_for("coop-repair")[0]
        self.assertTrue(observation.signature_ok and observation.matches)
        self.assertFalse(observation.independent)


class AssessmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.wire = load_wire()
        cls.assessment = assess(cls.wire)

    def test_same_size_divergent_roots_conflict_from_first_record(self):
        self.assertEqual(len(self.assessment.conflicts), 1)
        conflict = self.assessment.conflicts[0]
        self.assertEqual(conflict.agency, "guide-coop")
        self.assertEqual(conflict.size, 3)
        self.assertEqual(set(conflict.checkpoints), {"coop-round-a", "coop-round-b"})
        self.assertEqual(conflict.earliest_index, 2)

    def test_consistency_proof_is_an_extension_not_a_conflict(self):
        relation = relation_for(self.assessment, self.wire, "coop-prefix", "coop-round-b")
        self.assertEqual(relation.kind, "extends")
        self.assertNotIn("coop-prefix", {c for conflict in self.assessment.conflicts for c in conflict.checkpoints})

    def test_conflict_is_reported_only_after_both_sides_witnessed(self):
        self.assertGreater(conflict_established := self.assessment.conflicts[0].established_at, 0)
        self.assertEqual(
            [c.checkpoints for c in self.assessment.active_conflicts(conflict_established - 1)], []
        )
        self.assertTrue(self.assessment.active_conflicts(conflict_established))

    def test_missing_material_is_pending_not_conflict(self):
        relation = relation_for(
            self.assessment, self.wire, "coop-round-b", "coop-repair", now=601
        )
        self.assertEqual(relation.kind, "unknown")
        self.assertNotIn(
            "coop-repair",
            {cid for conflict in self.assessment.conflicts for cid in conflict.checkpoints},
        )

    def test_reviewer_signed_checkpoint_is_not_trusted_for_its_agency(self):
        self.assertNotIn("coop-repair", self.assessment.trusted)
        self.assertTrue(self.wire.checkpoints["coop-repair"].authorized)

    def test_unprovable_scope_starts_at_first_record(self):
        from identity.wire import Checkpoint, Observation, Wire

        def checkpoint(cid: str, root: str) -> Checkpoint:
            return Checkpoint(
                id=cid,
                agency="guide-coop",
                size=3,
                root=root,
                published=10,
                signer="guide-directory",
                signature_ok=True,
            )

        a, b = checkpoint("a", "aa" * 32), checkpoint("b", "bb" * 32)
        observations = [
            Observation(
                checkpoint_id=cp.id,
                observer="witness-east",
                at=11,
                witnessed=cp.as_value(),
                signature_ok=True,
                matches=True,
            )
            for cp in (a, b)
        ]
        result = assess(Wire(checkpoints={"a": a, "b": b}, observations=observations))
        self.assertEqual(len(result.conflicts), 1)
        self.assertEqual(result.conflicts[0].earliest_index, 0)
        self.assertIsNone(result.conflicts[0].first_difference)


if __name__ == "__main__":
    unittest.main()
