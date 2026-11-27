import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../src")))

from effective_access_solver.calculus_engine import compute_effective_permissions
from escalation_graph_scanner.path_prover import run_redteam_escalation_audit
from abac_attribute_validator.validator import evaluate_abac_access
from boundary_drift_healer.healer import detect_and_heal_boundary_drift
from jit_breakglass_broker.quorum_broker import issue_quorum_jit_session
from merkle_iam_audit_chain.verifier import verify_iam_attestation_file

class TestFederatedDelegatedAdminControlPlane(unittest.TestCase):
    def test_wildcard_identity_policy_capped_by_set_intersection_boundary(self):
        eff = compute_effective_permissions("retail-banking", ["*"], child_role_has_boundary=True)
        self.assertNotIn("iam:DeleteRolePermissionsBoundary", eff["effective_allowed_actions"])
        self.assertNotIn("organizations:LeaveOrganization", eff["effective_allowed_actions"])
        self.assertIn("s3:GetObject", eff["effective_allowed_actions"])

    def test_recursive_boundary_blocks_unbounded_child_role_creation(self):
        eff = compute_effective_permissions("retail-banking", ["iam:CreateRole"], child_role_has_boundary=False)
        self.assertEqual(eff["effective_allowed_actions"], [])

    def test_all_redteam_privilege_escalation_vectors_blocked(self):
        audit = run_redteam_escalation_audit()
        self.assertEqual(audit["vectors_blocked"], audit["total_vectors_tested"])
        self.assertIn("UNSAT", audit["z3_safety_invariant"])

    def test_abac_tenant_and_clearance_fencing(self):
        deny_tenant = evaluate_abac_access(
            {"BusinessUnit": "RetailBanking", "Environment": "Prod", "ClearanceLevel": "3"},
            {"BusinessUnit": "CapitalMarkets", "Environment": "Prod", "ClearanceLevel": "3"}
        )
        self.assertFalse(deny_tenant["allowed"])

        deny_clearance = evaluate_abac_access(
            {"BusinessUnit": "Sovereign", "Environment": "Prod", "ClearanceLevel": "2"},
            {"BusinessUnit": "Sovereign", "Environment": "Prod", "ClearanceLevel": "4"}
        )
        self.assertFalse(deny_clearance["allowed"])

    def test_quorum_jit_sod_enforcement_and_merkle_proof(self):
        ledger_path = os.path.join(os.path.dirname(__file__), "../../evidence/merkle-attestations/latest_iam_attestation.json")
        res = issue_quorum_jit_session(
            requester="sre.lead@enterprise.io",
            approver1="vp.retail@enterprise.io",
            approver2="ciso.duty@enterprise.io",
            ttl_minutes=30,
            ledger_output=ledger_path
        )
        self.assertTrue(res["iam_governance_record"]["jit_voucher"]["sod_invariant_verified"])
        self.assertTrue(verify_iam_attestation_file(ledger_path))

        with self.assertRaises(ValueError):
            issue_quorum_jit_session("sre.lead@enterprise.io", "sre.lead@enterprise.io", "ciso.duty@enterprise.io", 30, None)

    def test_boundary_drift_self_healer(self):
        healed = detect_and_heal_boundary_drift("arn:aws:iam::111:role/bu-app", "", "arn:aws:iam::111:policy/ceiling")
        self.assertTrue(healed["drift_detected"])
        self.assertIn("REATTACHED_CISO_PERMISSION_BOUNDARY", healed["actions_executed"])

if __name__ == "__main__":
    unittest.main()
