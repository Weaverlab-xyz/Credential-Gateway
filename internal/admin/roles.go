package admin

import "time"

// perm is what a console session may do. It is the console's counterpart of the management API's
// read, write and approve scopes.
type perm uint8

const (
	permRead perm = 1 << iota
	permWrite
	permApprove
	permAll = permRead | permWrite | permApprove
)

func (p perm) has(n need) bool {
	switch n {
	case needRead:
		return p&permRead != 0
	case needWrite:
		return p&permWrite != 0
	case needApprove:
		return p&permApprove != 0
	}
	return false
}

// permsForRole is what a role allows. An administrator can approve too, unless approving has been made a
// separate duty by naming an approver group.
func permsForRole(role string, approverSeparate bool) perm {
	switch role {
	case "reader":
		return permRead
	case "approver":
		return permRead | permApprove
	case "administrator":
		p := permRead | permWrite
		if !approverSeparate {
			p |= permApprove
		}
		return p
	}
	return 0
}

// roleName describes a session's permissions for the person who has them.
func roleName(p perm) string {
	switch {
	case p == permAll:
		return "administrator"
	case p&permWrite != 0:
		return "administrator (cannot approve)"
	case p&permApprove != 0:
		return "approver"
	case p&permRead != 0:
		return "reader"
	}
	return "none"
}

const (
	// The break-glass admin token is for emergencies, so its session is short.
	breakGlassTTL = time.Hour
	breakGlassWho = "admin-token (break-glass)"
)
