package enterprise.iam.delegation

default allow_role_creation = false

allow_role_creation if {
    input.action == "iam:CreateRole"
    input.request.permissions_boundary_arn == input.bu.assigned_boundary_arn
    not input.request.can_detach_boundary
}
