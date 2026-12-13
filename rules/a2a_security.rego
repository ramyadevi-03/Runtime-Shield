package runtime_shield.a2a.authz

import rego.v1

max_delegation_lifetime_ns := 300000000000
expected_audience := "runtime-shield-a2a"

default decision := {
	"status": "DENY",
	"allow": false,
	"requires_hitl": false,
	"can_execute": false,
	"reason_code": "no_matching_delegation",
	"policy_id": "a2a-default-deny",
}

decision := {
	"status": "ALLOW",
	"allow": true,
	"requires_hitl": false,
	"can_execute": true,
	"reason_code": "permitted_case_summary",
	"policy_id": "a2a-case-summary-v1",
} if {
	valid_delegation
	delegation := object.get(input, "delegation", {})
	delegation.source_agent_id == "spiffe://runtime-shield/a2a-investigation-agent"
	input.auth.workload_id == "spiffe://runtime-shield/workload/a2a-investigation-agent"
	delegation.target_agent_id == "spiffe://runtime-shield/a2a-case-summarizer"
	delegation.action == "soc.case.summary.read"
	"soc:case:read" in delegation.scopes
	regex.match("^soc://cases/[A-Z0-9-]+/summary$", delegation.resource)
}

decision := {
	"status": "HITL_REQUIRED",
	"allow": false,
	"requires_hitl": true,
	"can_execute": false,
	"reason_code": "sensitive_host_isolation_requires_approval",
	"policy_id": "a2a-host-isolation-hitl-v1",
} if {
	valid_delegation
	delegation := object.get(input, "delegation", {})
	delegation.source_agent_id == "spiffe://runtime-shield/a2a-dfir-agent"
	input.auth.workload_id == "spiffe://runtime-shield/workload/a2a-dfir-agent"
	delegation.target_agent_id == "spiffe://runtime-shield/a2a-containment-agent"
	delegation.action == "soc.host.isolate"
	"soc:host:isolate" in delegation.scopes
	regex.match("^soc://hosts/[A-Z0-9-]+$", delegation.resource)
	not valid_a2a_approval
}

decision := {
	"status": "ALLOW",
	"allow": true,
	"requires_hitl": false,
	"can_execute": true,
	"reason_code": "approved_host_isolation",
	"policy_id": "a2a-host-isolation-approved-v1",
} if {
	valid_delegation
	delegation := object.get(input, "delegation", {})
	delegation.source_agent_id == "spiffe://runtime-shield/a2a-dfir-agent"
	input.auth.workload_id == "spiffe://runtime-shield/workload/a2a-dfir-agent"
	delegation.target_agent_id == "spiffe://runtime-shield/a2a-containment-agent"
	delegation.action == "soc.host.isolate"
	"soc:host:isolate" in delegation.scopes
	regex.match("^soc://hosts/[A-Z0-9-]+$", delegation.resource)
	valid_a2a_approval
}

valid_a2a_approval if {
	approval := object.get(input, "trusted_approval", {})
	delegation := object.get(input, "delegation", {})
	auth := object.get(input, "auth", {})
	now_ns := object.get(input, "now_ns", 0)

	object.get(approval, "verified", false) == true
	object.get(approval, "status", "") == "APPROVED"
	approval_id := object.get(approval, "approval_id", "")
	regex.match("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$", approval_id)
	approver_id := object.get(approval, "approver_id", "")
	approver_id != ""
	approver_id != object.get(auth, "user_id", "")
	"a2a:approve" in object.get(approval, "approver_permissions", [])

	object.get(approval, "request_id", "") == object.get(delegation, "request_id", "")
	object.get(approval, "grant_id", "") == object.get(delegation, "grant_id", "")
	object.get(approval, "initiating_user_id", "") == object.get(auth, "user_id", "")
	object.get(approval, "source_agent_id", "") == object.get(auth, "source_agent_id", "")
	object.get(approval, "workload_identity", "") == object.get(auth, "workload_id", "")
	object.get(approval, "target_agent_id", "") == object.get(delegation, "target_agent_id", "")
	object.get(approval, "audience", "") == object.get(delegation, "audience", "")
	object.get(approval, "action", "") == object.get(delegation, "action", "")
	object.get(approval, "resource", "") == object.get(delegation, "resource", "")
	object.get(approval, "expires_at_ns", 0) == object.get(delegation, "expires_at_ns", -1)
	regex.match("^[0-9a-f]{64}$", object.get(approval, "approved_operation_digest", ""))

	approved_scopes := object.get(approval, "scopes", [])
	requested_scopes := object.get(delegation, "scopes", [])
	count(approved_scopes) == count(requested_scopes)
	every scope in requested_scopes {
		scope in approved_scopes
	}

	approved_at_ns := object.get(approval, "approved_at_ns", 0)
	is_number(approved_at_ns)
	approved_at_ns <= now_ns
	object.get(approval, "expires_at_ns", 0) > now_ns
}

valid_delegation if {
	auth := object.get(input, "auth", {})
	delegation := object.get(input, "delegation", {})
	now_ns := object.get(input, "now_ns", 0)
	is_number(now_ns)
	now_ns > 0
	object.get(auth, "authenticated", false) == true

	user_id := object.get(auth, "user_id", "")
	user_id != ""
	object.get(delegation, "initiating_user_id", "") == user_id

	workload_id := object.get(auth, "workload_id", "")
	regex.match("^spiffe://runtime-shield/workload/[a-z][a-z0-9-]{0,62}$", workload_id)
	source_agent_id := object.get(auth, "source_agent_id", "")
	regex.match("^spiffe://runtime-shield/[a-z][a-z0-9-]{0,62}$", source_agent_id)
	object.get(delegation, "source_agent_id", "") == source_agent_id
	target_agent_id := object.get(delegation, "target_agent_id", "")
	regex.match("^spiffe://runtime-shield/[a-z][a-z0-9-]{0,62}$", target_agent_id)

	request_id := object.get(delegation, "request_id", "")
	regex.match("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$", request_id)
	grant_id := object.get(delegation, "grant_id", "")
	regex.match("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89aAbB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$", grant_id)
	request_id != grant_id

	issued_at_ns := object.get(delegation, "issued_at_ns", 0)
	expires_at_ns := object.get(delegation, "expires_at_ns", 0)
	auth_expires_at_ns := object.get(auth, "expires_at_ns", 0)
	is_number(issued_at_ns)
	is_number(expires_at_ns)
	is_number(auth_expires_at_ns)
	issued_at_ns <= now_ns
	expires_at_ns > now_ns
	expires_at_ns > issued_at_ns
	expires_at_ns - issued_at_ns <= max_delegation_lifetime_ns
	now_ns - issued_at_ns <= max_delegation_lifetime_ns
	auth_expires_at_ns > now_ns
	expires_at_ns <= auth_expires_at_ns

	delegation_audience := object.get(delegation, "audience", "")
	delegation_audience == expected_audience
	delegation_audience in object.get(auth, "audiences", [])

	requested_scopes := object.get(delegation, "scopes", [])
	user_scopes := object.get(auth, "scopes", [])
	count(requested_scopes) > 0
	every scope in requested_scopes {
		scope in user_scopes
	}

	action := object.get(delegation, "action", "")
	regex.match("^[a-z][a-z0-9_.-]{1,95}$", action)
	resource := object.get(delegation, "resource", "")
	regex.match("^soc://[A-Za-z0-9._/-]{1,240}$", resource)
	not contains(resource, "/../")
}
