"""场馆核验、入职办理、安全复核与重新放行的端到端行为。"""
import json
import tempfile
import unittest
from pathlib import Path

from identity.engine import IdentityService

REPO = Path(__file__).resolve().parents[1]


class VenueVerificationTests(unittest.TestCase):
    def setUp(self):
        self.service = IdentityService()

    def verifier(self, **kwargs):
        return self.service.verify_presentation(**kwargs)

    def test_unrelated_agency_is_served_normally(self):
        outcome = self.verifier(
            venue="V-1", subject="b31", credential="C-31", epoch=1, shift="morning", at=560
        )
        self.assertTrue(outcome.allowed)
        self.assertEqual(outcome.basis, "park-1")

    def test_venue_that_does_not_serve_agency_is_refused(self):
        outcome = self.verifier(
            venue="V-2", subject="b31", credential="C-31", epoch=1, shift="morning", at=560
        )
        self.assertFalse(outcome.allowed)
        self.assertIn("不办理", outcome.reason)

    def test_shift_must_match_independent_roster(self):
        outcome = self.verifier(
            venue="V-1", subject="g55", credential="C-55", epoch=4, shift="evening", at=560
        )
        self.assertFalse(outcome.allowed)
        self.assertIn("班次", outcome.reason)

    def test_credential_must_match_personnel_record(self):
        outcome = self.verifier(
            venue="V-1", subject="g55", credential="C-99", epoch=4, shift="morning", at=560
        )
        self.assertFalse(outcome.allowed)

    def test_lagging_venue_keeps_staff_working_without_covered_conflict(self):
        outcome = self.verifier(
            venue="V-2", subject="g55", credential="C-55", epoch=4, shift="morning", at=550
        )
        self.assertTrue(outcome.allowed)
        self.assertEqual(outcome.basis, "coop-prefix")
        self.assertEqual(outcome.pending_view, ["coop-round-b"])

    def test_conflict_is_not_declared_before_both_branches_observed(self):
        view = self.service.venue_view("V-1", 540)["guide-coop"]
        self.assertEqual(view.status, "ok")
        self.assertIsNone(view.conflict)
        outcome = self.verifier(
            venue="V-1", subject="g92", credential="C-92", epoch=2, shift="morning", at=540
        )
        self.assertTrue(outcome.allowed)

    def test_extension_chain_moves_venue_to_newer_version(self):
        outcome = self.verifier(
            venue="V-2", subject="g55", credential="C-55", epoch=4, shift="morning", at=554
        )
        self.assertTrue(outcome.allowed)
        # V-2 从未观察到冲突分支，按已核实扩展链推进到较新版本即可。
        self.assertEqual(outcome.view_checkpoint, "coop-round-b")
        self.assertEqual(outcome.basis, "coop-prefix")
        self.assertIn("扩展链", " ".join(outcome.evidence))

    def test_conflicting_credential_is_stopped(self):
        outcome = self.verifier(
            venue="V-1", subject="g92", credential="C-92", epoch=2, shift="morning", at=560
        )
        self.assertFalse(outcome.allowed)
        self.assertIn("冲突", outcome.reason)

    def test_covered_credential_outside_conflict_continues(self):
        outcome = self.verifier(
            venue="V-1", subject="g55", credential="C-55", epoch=4, shift="morning", at=553
        )
        self.assertTrue(outcome.allowed)
        self.assertEqual(outcome.coverage["attestor"], "witness-coverage")
        self.assertEqual(outcome.basis, "coop-prefix")

    def test_coverage_is_not_usable_before_it_was_observed(self):
        outcome = self.verifier(
            venue="V-1", subject="g55", credential="C-55", epoch=4, shift="morning", at=552
        )
        self.assertFalse(outcome.allowed)

    def test_disabled_credential_is_refused(self):
        outcome = self.verifier(
            venue="V-2", subject="g92", credential="C-92", epoch=2, shift="morning", at=560
        )
        self.assertFalse(outcome.allowed)
        self.assertIn("disabled", outcome.reason)

    def test_stale_epoch_is_refused(self):
        outcome = self.verifier(
            venue="V-2", subject="g55", credential="C-55", epoch=3, shift="morning", at=560
        )
        self.assertFalse(outcome.allowed)
        self.assertIn("代次", outcome.reason)

    def test_venue_view_excludes_other_agency_identity_data(self):
        view = self.service.venue_view("V-1", 560)
        self.assertEqual(set(view), {"guide-coop", "park-group"})
        self.assertEqual(view["park-group"].status, "ok")
        self.assertEqual(view["guide-coop"].status, "conflict")
        # 排班只列本机构人员，不带另一机构的身份资料。
        rows = self.service.schedule("V-1", "park-group")
        self.assertEqual([row["person"] for row in rows], ["P-3"])


class AdmissionTests(unittest.TestCase):
    def test_granted_admission_retains_its_checkpoint(self):
        service = IdentityService()
        service.decide("A-2")
        decision = service.state["decisions"]["A-2"]
        self.assertEqual(decision["status"], "granted")
        self.assertEqual(decision["basis"], "coop-prefix")

    def test_admission_is_not_resolved_by_an_unverified_newer_version(self):
        service = IdentityService()
        decision = service.decide("A-1")
        self.assertEqual(decision["status"], "review_pending")
        self.assertEqual(decision["basis"], "coop-round-a")

    def test_conflict_does_not_hold_up_other_agency(self):
        service = IdentityService()
        decision = service.decide("A-3")
        self.assertEqual(decision["status"], "granted")

    def test_recovery_requires_formal_release_and_review(self):
        service = IdentityService()
        self.assertFalse(service.apply_recovery(at=605)["applied"])
        result = service.apply_recovery(at=610)
        self.assertTrue(result["applied"])
        self.assertEqual(result["recovery"]["checkpoint"], "coop-repair")
        self.assertEqual(result["recovery"]["reviewer"], "review-office")

    def test_old_generation_cannot_return_via_late_proof(self):
        service = IdentityService()
        service.apply_recovery(at=610)
        outcome = service.verify_presentation(
            "V-1", "g92", "C-92", 2, "morning", at=620
        )
        self.assertFalse(outcome.allowed)

    def test_recredentialed_staff_can_be_admitted_again(self):
        service = IdentityService()
        service.apply_recovery(at=610)
        result = service.apply_recredential(at=610)
        self.assertTrue(result["applied"])
        self.assertEqual(result["credential"], "C-93")
        outcome = service.verify_presentation(
            "V-1", "g92", "C-93", 3, "morning", at=620
        )
        self.assertTrue(outcome.allowed)
        staff = service.staff_status("g92")
        self.assertEqual(staff["credential"], "C-93")
        self.assertIn("出示", staff["next_step"])

    def test_duty_report_lists_restriction_and_missing_evidence(self):
        service = IdentityService()
        report = service.duty_report(at=560)
        self.assertEqual(len(report["restrictions"]), 1)
        restriction = report["restrictions"][0]
        self.assertEqual(restriction["venue"], "V-1")
        self.assertEqual(restriction["scope_start"], 2)
        self.assertTrue(restriction["missing_evidence"])
        self.assertEqual(report["pending_decisions"][0]["id"], "A-1")

    def test_state_round_trips_through_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            service = IdentityService()
            service.decide("A-2")
            service.save(path)
            reloaded = IdentityService.load(path)
            self.assertEqual(reloaded.state["decisions"]["A-2"]["status"], "granted")
            on_disk = json.loads(path.read_text())
            self.assertEqual(on_disk["version"], 1)


if __name__ == "__main__":
    unittest.main()
