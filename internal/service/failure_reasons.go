package service

import "strings"

// supersededFailureCode marks an attempt that was closed because the user
// started a newer verification of the same type.
const supersededFailureCode = "superseded"

// failureReason holds audience-specific copy for a verification failure code.
// userMessage is shown to the end user in the app — friendly, actionable, and
// free of internal/provider detail. adminMessage is shown in the admin console —
// clean but more diagnostic.
type failureReason struct {
	category string
	user     string
	admin    string
}

const (
	genericUserReason  = "We couldn't complete this verification. Please try again."
	genericAdminReason = "Verification failed without a specific captured reason."
)

// failureReasonCatalog maps every failure code the service sets onto safe,
// human-readable copy. Codes not present here (e.g. raw provider/AI passthrough
// codes) fall back to the generic messages, so raw error text is never exposed.
var failureReasonCatalog = map[string]failureReason{
	// --- selfie liveness ---
	"liveness_failed": {
		category: "selfie",
		user:     "We couldn't confirm a live selfie. Please retry in good lighting, facing the camera, with no mask, sunglasses, or filters.",
		admin:    "Selfie liveness AI returned fail, or score/face-count/liveness checks were below threshold.",
	},
	"ai_analysis_failed": {
		category: "selfie",
		user:     "We couldn't process your selfie just now. Please try again in a moment.",
		admin:    "Selfie liveness AI job errored (status=failed); provider error is in attempt metadata.",
	},
	// --- government ID / Aadhaar (Digio) ---
	"selfie_artifact_missing": {
		category: "government_id",
		user:     "We couldn't find your verified selfie for the photo match. Please complete selfie verification first, then try again.",
		admin:    "No verified selfie image was available to run the Aadhaar face match.",
	},
	"aadhaar_portrait_missing": {
		category: "government_id",
		user:     "We couldn't read the photo from your Aadhaar. Please try Aadhaar verification again.",
		admin:    "Failed to extract the Aadhaar portrait from the DigiLocker response.",
	},
	"aadhaar_face_match_failed": {
		category: "government_id",
		user:     "Your Aadhaar photo didn't match your selfie. Please make sure you're verifying your own Aadhaar.",
		admin:    "Aadhaar↔selfie face-match decision=fail or similarity below threshold.",
	},
	"face_match_analysis_failed": {
		category: "government_id",
		user:     "We couldn't complete the photo match just now. Please try again in a moment.",
		admin:    "Aadhaar face-match AI job errored (status=failed); provider error is in attempt metadata.",
	},
	"duplicate_government_id": {
		category: "government_id",
		user:     "This Aadhaar is already verified on another account. Each Aadhaar can verify only one account.",
		admin:    "Strong Aadhaar identifier HMAC matched an active identity document on a different user.",
	},
	"digio_create_failed": {
		category: "government_id",
		user:     "We couldn't start Aadhaar verification right now. Please try again shortly.",
		admin:    "Digio CreateDigiLockerKYC request failed; provider error is in attempt metadata.",
	},
	"digio_gateway_token_missing": {
		category: "government_id",
		user:     "We couldn't start Aadhaar verification right now. Please try again shortly.",
		admin:    "Digio did not return a request id / gateway access token.",
	},
	"digio_verification_failed": {
		category: "government_id",
		user:     "Aadhaar verification through DigiLocker didn't succeed. Please try again.",
		admin:    "Digio DigiLocker action evaluation failed (default outcome).",
	},
	"digilocker_action_failed": {
		category: "government_id",
		user:     "Aadhaar verification through DigiLocker didn't succeed. Please try again.",
		admin:    "DigiLocker Aadhaar action status=failed/rejected.",
	},
	"digilocker_action_expired": {
		category: "government_id",
		user:     "Your DigiLocker session expired before finishing. Please start Aadhaar verification again.",
		admin:    "DigiLocker Aadhaar action status=expired.",
	},
	"aadhaar_evidence_missing": {
		category: "government_id",
		user:     "We couldn't read your Aadhaar details from DigiLocker. Please try again.",
		admin:    "Digio status=approved but no DigiLocker Aadhaar action/evidence was present.",
	},
	"digio_request_expired": {
		category: "government_id",
		user:     "Your Aadhaar verification request expired. Please start again.",
		admin:    "Digio DigiLocker request status=expired.",
	},
	// --- system ---
	"verification_timeout": {
		category: "system",
		user:     "Your verification timed out before it finished. Please try again.",
		admin:    "Auto-failed by the stale-attempt reaper — did not finalize within the processing window.",
	},
	"attempt_expired": {
		category: "system",
		user:     "Your verification session expired before it finished. Please try again.",
		admin:    "Attempt TTL elapsed before submission/finalization.",
	},
	supersededFailureCode: {
		category: "system",
		user:     "This attempt was replaced by a newer verification.",
		admin:    "Cancelled — superseded by a newer attempt of the same type.",
	},
}

// FailureReasonText returns clean, audience-appropriate copy for a verification
// failure code. Unknown codes fall back to a safe generic message so raw
// provider/internal error text is never surfaced to users or admins.
func FailureReasonText(code string, admin bool) string {
	code = strings.TrimSpace(code)
	if r, ok := failureReasonCatalog[code]; ok {
		if admin {
			return r.admin
		}
		return r.user
	}
	if admin {
		if code != "" {
			return genericAdminReason + " (code: " + code + ")"
		}
		return genericAdminReason
	}
	return genericUserReason
}
