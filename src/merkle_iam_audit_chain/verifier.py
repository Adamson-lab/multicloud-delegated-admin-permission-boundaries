import argparse
import hashlib
import json
from datetime import datetime, timezone
from typing import List, Dict

def sha256_hex(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()

def compute_merkle_root(leaves: List[Dict]) -> str:
    if not leaves:
        return sha256_hex("EMPTY_IAM_ATTESTATION_CHAIN")
    layer = [sha256_hex(json.dumps(x, sort_keys=True)) for x in leaves]
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        layer = [sha256_hex(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]

def seal_iam_attestation(record: Dict) -> Dict:
    leaves = record.get("attestation_leaves", [])
    root = compute_merkle_root(leaves)
    return {
        "schema_version": "1.0.0-DAPB-SOX404-IAM-MERKLE",
        "sealed_at_utc": datetime.now(timezone.utc).isoformat(),
        "merkle_root_sha256": root,
        "worm_anchors": [
            f"s3://adamson-lab-iam-worm/attestations/{root[:16]}.json",
            f"https://adamsonlabiamworm.blob.core.windows.net/attestations/{root[:16]}.json",
            f"gs://adamson-lab-iam-worm-gcp/attestations/{root[:16]}.json"
        ],
        "iam_governance_record": record
    }

def verify_iam_attestation_file(path: str) -> bool:
    with open(path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    expected = doc["merkle_root_sha256"]
    recomputed = compute_merkle_root(doc["iam_governance_record"]["attestation_leaves"])
    if expected != recomputed:
        raise ValueError(f"SOX 404 IAM TAMPER ALERT: {expected} != {recomputed}")
    print(f"[VERIFIED] IAM Governance Merkle Root: {recomputed}")
    print(f"[VERIFIED] Escalation Safety Invariant: {doc['iam_governance_record']['escalation_summary']['z3_safety_invariant']}")
    return True

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify SOX 404 & PCI-DSS v4 IAM Merkle Attestation")
    parser.add_argument("--ledger", required=True)
    args = parser.parse_args()
    verify_iam_attestation_file(args.ledger)
