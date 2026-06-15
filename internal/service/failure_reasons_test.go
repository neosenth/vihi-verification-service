package service

import "testing"

func TestFailureReasonText(t *testing.T) {
	// Known code: distinct user vs admin copy, neither empty.
	user := FailureReasonText("aadhaar_face_match_failed", false)
	admin := FailureReasonText("aadhaar_face_match_failed", true)
	if user == "" || admin == "" {
		t.Fatalf("known code returned empty copy (user=%q admin=%q)", user, admin)
	}
	if user == admin {
		t.Fatalf("expected tailored user/admin copy, got identical: %q", user)
	}

	// Unknown code never leaks the raw string to the user, but admins see it.
	leak := "panic: runtime error at 0xdeadbeef"
	if got := FailureReasonText(leak, false); got != genericUserReason {
		t.Fatalf("unknown code should give generic user copy, got %q", got)
	}
	if got := FailureReasonText(leak, true); got == genericAdminReason {
		t.Fatalf("admin copy for unknown code should include the code for debugging")
	}

	// Empty code → generic, no trailing "(code: )".
	if got := FailureReasonText("", true); got != genericAdminReason {
		t.Fatalf("empty code admin copy = %q, want %q", got, genericAdminReason)
	}
}
