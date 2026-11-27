import argparse
import fnmatch
import json
from typing import List, Dict

BU_PERMISSION_BOUNDARIES = {
    "retail-banking": {
        "boundary_arn": "arn:aws:iam::111122223333:policy/DAPB-RetailBanking-Ceiling-v4",
        "allowed_patterns": [
            "s3:Get*", "s3:Put*", "s3:List*",
            "ec2:RunInstances", "ec2:Describe*", "ec2:TerminateInstances",
            "rds:CreateDBInstance", "rds:Describe*",
            "iam:CreateRole", "iam:AttachRolePolicy", "iam:PassRole",
            "kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"
        ],
        "require_recursive_boundary": True
    },
    "ai-agent-sandbox": {
        "boundary_arn": "arn:aws:iam::111122223333:policy/DAPB-AutonomousAgent-NonDelegable-v2",
        "allowed_patterns": [
            "s3:Get*", "s3:List*", "ec2:Describe*", "cloudwatch:GetMetricData", "logs:FilterLogEvents"
        ],
        "require_recursive_boundary": True
    }
}

GLOBAL_ORG_DENIES = [
    "iam:DeleteRolePermissionsBoundary",
    "iam:PutRolePermissionsBoundary",
    "iam:CreateUser",
    "iam:CreateAccessKey",
    "organizations:*",
    "guardduty:DeleteDetector",
    "cloudtrail:StopLogging",
    "kms:ScheduleKeyDeletion"
]

ALL_CLOUD_ACTIONS_UNIVERSE = [
    "s3:GetObject", "s3:PutObject", "s3:DeleteBucket",
    "ec2:RunInstances", "ec2:DescribeInstances", "ec2:TerminateInstances",
    "rds:CreateDBInstance", "rds:DeleteDBInstance",
    "iam:CreateRole", "iam:AttachRolePolicy", "iam:PassRole",
    "iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary",
    "iam:CreateUser", "iam:CreateAccessKey",
    "kms:Encrypt", "kms:Decrypt", "kms:ScheduleKeyDeletion",
    "organizations:LeaveOrganization", "guardduty:DeleteDetector", "cloudtrail:StopLogging"
]

def matches_any(action: str, patterns: List[str]) -> bool:
    return any(fnmatch.fnmatch(action, pat) for pat in patterns)

def compute_effective_permissions(
    bu: str,
    identity_grants: List[str],
    child_role_has_boundary: bool = True
) -> Dict:
    """Computes EffectiveAccess = (IdentityPolicy INTERSECT PermissionBoundary) MINUS GlobalOrgDenies."""
    boundary = BU_PERMISSION_BOUNDARIES[bu]
    effective_allowed = []
    blocked_by_boundary = []
    blocked_by_org_deny = []

    for action in ALL_CLOUD_ACTIONS_UNIVERSE:
        if not matches_any(action, identity_grants):
            continue
        if matches_any(action, GLOBAL_ORG_DENIES):
            blocked_by_org_deny.append(action)
            continue
        if not matches_any(action, boundary["allowed_patterns"]):
            blocked_by_boundary.append(action)
            continue
        if action in ("iam:CreateRole", "iam:AttachRolePolicy") and boundary["require_recursive_boundary"] and not child_role_has_boundary:
            blocked_by_boundary.append(f"{action} (Missing Recursive Boundary)")
            continue
        effective_allowed.append(action)

    return {
        "business_unit": bu,
        "boundary_arn": boundary["boundary_arn"],
        "requested_identity_grants": identity_grants,
        "effective_allowed_actions": effective_allowed,
        "blocked_by_permission_boundary": blocked_by_boundary,
        "blocked_by_global_org_deny": blocked_by_org_deny,
        "blast_radius_reduction_pct": round(
            (1.0 - (len(effective_allowed) / max(len(ALL_CLOUD_ACTIONS_UNIVERSE), 1))) * 100.0, 2
        )
    }

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Mathematical Set-Intersection Effective Permission Solver")
    parser.add_argument("--bu", default="retail-banking")
    parser.add_argument("--requested-wildcard", action="store_true")
    args = parser.parse_args()
    grants = ["*"] if args.requested_wildcard else ["s3:*", "ec2:*"]
    print(json.dumps(compute_effective_permissions(args.bu, grants), indent=2))
