from typing import Dict

def evaluate_abac_access(principal_tags: Dict[str, str], resource_tags: Dict[str, str]) -> Dict:
    """Enforces ABAC tenant isolation and Bell-LaPadula clearance fencing across federated sessions."""
    p_bu = principal_tags.get("BusinessUnit", "")
    r_bu = resource_tags.get("BusinessUnit", "")
    p_env = principal_tags.get("Environment", "")
    r_env = resource_tags.get("Environment", "")
    p_clr = int(principal_tags.get("ClearanceLevel", "1"))
    r_clr = int(resource_tags.get("ClearanceLevel", "1"))

    if not p_bu or p_bu != r_bu:
        return {"allowed": False, "reason": f"ABAC_TENANT_MISMATCH ({p_bu} != {r_bu})"}
    if not p_env or p_env != r_env:
        return {"allowed": False, "reason": f"ABAC_ENVIRONMENT_MISMATCH ({p_env} != {r_env})"}
    if p_clr < r_clr:
        return {"allowed": False, "reason": f"CLEARANCE_BOUNDARY_DENY (L{p_clr} < L{r_clr})"}

    return {"allowed": True, "reason": "ABAC_AND_CLEARANCE_MATCH"}
