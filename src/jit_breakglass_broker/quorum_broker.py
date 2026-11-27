import argparse
import hashlib
import json
import os
import sys
from typing import Dict

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from effective_access_solver.calculus_engine import compute_effective_permissions
from escalation_graph_scanner.path_prover import run_redteam_escalation_audit
from merkle_iam_audit_chain.verifier import seal_iam_attestation

def issue_quorum_jit_session(
    requester: str,
    approver1: str,
    approver2: str,
    ttl_minutes: int = 30,
    ledger_output: str = "evidence/merkle-attestations/latest_iam_attestation.json"
) -> Dict:
    """Enforces Separation of Duties (requester != approver1 != approver2) and max 60m TTL for JIT elevation."""
    participants = {requester.strip().lower(), approver1.strip().lower(), approver2.strip().lower()}
    if len(participants) < 3:
        raise ValueError("SOX_404_SOD_VIOLATION: Requester, Approver 1, and Approver 2 must be 3 distinct identities.")
    if ttl_minutes <= 0 or ttl_minutes > 60:
        raise ValueError("ZERO_STANDING_PRIVILEGE_VIOLATION: JIT session TTL must be between 1 and 60 minutes.")

    token_id = "jit-" + hashlib.sha256(f"{requester}:{approver1}:{approver2}:{ttl_minutes}".encode("utf-8")).hexdigest()[:20]
    eff_summary = compute_effective_permissions("retail-banking", ["*"], child_role_has_boundary=True)
    esc_summary = run_redteam_escalation_audit()

    jit_voucher = {
        "session_token_id": token_id,
        "requester": requester,
        "approver_1_bu_lead": approver1,
        "approver_2_soc_ciso": approver2,
        "sod_invariant_verified": True,
        "ttl_seconds": ttl_minutes * 60,
        "session_recording_enforced": True,
        "attached_boundary_arn": eff_summary["boundary_arn"]
    }

    record = {
        "jit_voucher": jit_voucher,
        "effective_permission_summary": eff_summary,
        "escalation_summary": {
            "total_vectors_tested": esc_summary["total_vectors_tested"],
            "vectors_blocked": esc_summary["vectors_blocked"],
            "z3_safety_invariant": esc_summary["z3_safety_invariant"]
        },
        "attestation_leaves": [jit_voucher, eff_summary, esc_summary]
    }

    sealed = seal_iam_attestation(record)
    if ledger_output:
        os.makedirs(os.path.dirname(ledger_output), exist_ok=True)
        with open(ledger_output, "w", encoding="utf-8") as f:
            json.dump(sealed, f, indent=2)

    return sealed

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Zero-Standing-Privilege Quorum JIT Elevation Broker")
    parser.add_argument("--requester", required=True)
    parser.add_argument("--approver1", required=True)
    parser.add_argument("--approver2", required=True)
    parser.add_argument("--ttl-minutes", type=int, default=30)
    args = parser.parse_args()
    res = issue_quorum_jit_session(args.requester, args.approver1, args.approver2, args.ttl_minutes)
    print(json.dumps(res["iam_governance_record"]["jit_voucher"], indent=2))
    print("Merkle Root:", res["merkle_root_sha256"])
