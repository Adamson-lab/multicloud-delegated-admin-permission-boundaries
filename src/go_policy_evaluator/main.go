package main

import "fmt"

func IntersectAndSubtract(identity, boundary, orgDeny []string) []string {
	bMap := make(map[string]bool)
	for _, b := range boundary {
		bMap[b] = true
	}
	dMap := make(map[string]bool)
	for _, d := range orgDeny {
		dMap[d] = true
	}
	var eff []string
	for _, act := range identity {
		if bMap[act] && !dMap[act] {
			eff = append(eff, act)
		}
	}
	return eff
}

func main() {
	id := []string{"s3:GetObject", "ec2:RunInstances", "iam:DeleteRolePermissionsBoundary", "organizations:LeaveOrganization"}
	bnd := []string{"s3:GetObject", "ec2:RunInstances", "iam:DeleteRolePermissionsBoundary"}
	deny := []string{"iam:DeleteRolePermissionsBoundary", "organizations:LeaveOrganization"}
	eff := IntersectAndSubtract(id, bnd, deny)
	fmt.Printf("DAPB Go Policy Evaluator | Effective Allowed Actions (%d): %v\n", len(eff), eff)
}
