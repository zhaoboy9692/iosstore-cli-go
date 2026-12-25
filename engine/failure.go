package engine

import (
	"fmt"
	"strings"
	"syscall"

	"iosstore/core"
)

// Failure 描述面向调用方的非敏感错误摘要。
type Failure struct {
	Kind    string
	Title   string
	Message string
	Action  string
}

func sanitizeStoreMessage(message string) (string, bool) {
	trimmed := core.TrimASCII(message)
	if trimmed == "" || len(trimmed) > 180 {
		return "", false
	}
	lower := core.LowerASCII(trimmed)
	if strings.Contains(lower, "://") ||
		strings.Contains(lower, "token") ||
		strings.Contains(lower, "password") ||
		strings.Contains(lower, "dsid") ||
		strings.Contains(lower, "http") ||
		strings.Contains(trimmed, "\n") ||
		strings.Contains(trimmed, "\r") {
		return "", false
	}
	return trimmed, true
}

func classifyStoreError(failureType, customerMessage string) (Failure, bool) {
	lower := core.LowerASCII(core.TrimASCII(customerMessage))
	if strings.Contains(lower, "not available") || strings.Contains(lower, "no longer available") {
		return Failure{
			Kind:  "NotFound",
			Title: "Application not available",
			Message: "Apple reported that this application is not available for your account or storefront " +
				"region. It may not be listed in your Apple ID's country, or it may have been removed " +
				"from the App Store.",
			Action: "Review account region",
		}, true
	}
	if strings.Contains(lower, "price has changed") ||
		strings.Contains(lower, "no longer free") ||
		strings.Contains(lower, "payment information") ||
		strings.Contains(lower, "billing") ||
		strings.Contains(lower, "credit card") ||
		strings.Contains(lower, "insufficient") {
		return Failure{
			Kind:  "PaidAppRequired",
			Title: "Purchase or billing action required",
			Message: "This application requires payment or billing verification in the official App Store " +
				"before it can be downloaded.",
			Action: "Open App Store",
		}, true
	}
	if strings.Contains(lower, "temporarily unavailable") || failureType == "2059" {
		return Failure{
			Kind:  "Unavailable",
			Title: "Temporarily unavailable",
			Message: "The App Store reported that this application is temporarily unavailable. Wait a moment " +
				"and retry.",
			Action: "Retry",
		}, true
	}
	if strings.Contains(lower, "disabled") || strings.Contains(lower, "locked") {
		return Failure{
			Kind:  "AuthenticationRejected",
			Title: "Apple account restricted",
			Message: "Apple reported that this Apple account is disabled or locked. Resolve the account " +
				"status with Apple before retrying.",
			Action: "Review account",
		}, true
	}
	if strings.Contains(lower, "terms and conditions") ||
		strings.Contains(lower, "never been used") ||
		strings.Contains(lower, "not yet been used") ||
		strings.Contains(lower, "review your account") {
		return Failure{
			Kind:  "AuthenticationRejected",
			Title: "App Store account setup required",
			Message: "Sign in to the official App Store with this Apple ID to accept the latest terms or " +
				"complete account setup, then retry.",
			Action: "Review account",
		}, true
	}
	if safe, ok := sanitizeStoreMessage(customerMessage); ok {
		return Failure{
			Kind:    "Unavailable",
			Title:   "App Store rejected the request",
			Message: "App Store reported: " + safe,
			Action:  "Review and retry",
		}, true
	}
	return Failure{}, false
}

func authorizationTitle(err *core.Error) string {
	switch {
	case err.HasKind(core.ErrorKindAuthorizationMissing):
		return "No saved FairPlay authorization. Export it on the Mac signed in to the App Store."
	case err.HasKind(core.ErrorKindAuthorizationNoMatch):
		return "No saved FairPlay authorization matches an IPA license."
	case err.HasKind(core.ErrorKindAuthorizationAmbiguous):
		return "Multiple authorization records authenticate the same IPA license with different keys."
	case err.HasKind(core.ErrorKindAuthorizationExists):
		return "FairPlay authorization already exists. Move the existing file before exporting or importing again."
	case err.HasKind(core.ErrorKindAuthorizationUnsupported):
		return "FairPlay authorization files require Unix private-file permissions."
	case err.HasKind(core.ErrorKindAuthorizationInvalid):
		return "FairPlay authorization could not be read or authenticated."
	default:
		return ""
	}
}

// Classify 将任意错误分类为非敏感 Failure 摘要。
func Classify(err error) Failure {
	ce := core.ToError(err)
	if ce == nil {
		return Failure{
			Kind:  "Unavailable",
			Title: "Operation could not complete",
			Message: "Review the selected inputs, account access, network connection, and available disk space before " +
				"retrying. Private protocol responses are not included in task history.",
			Action: "Review and retry",
		}
	}
	if core.IsCancellation(ce) {
		return Failure{
			Kind:    "Cancelled",
			Title:   "Cancelled",
			Message: "The operation stopped at a safe boundary.",
			Action:  "Retry",
		}
	}
	if title := authorizationTitle(ce); title != "" {
		var kind, message string
		switch {
		case ce.HasKind(core.ErrorKindAuthorizationMissing), ce.HasKind(core.ErrorKindAuthorizationNoMatch):
			kind = "ModelRequired"
			message = "Export authorization on the Mac signed in to the App Store account that obtained this IPA, or " +
				"import matching authorization."
		case ce.HasKind(core.ErrorKindAuthorizationExists):
			kind = "OutputExists"
			message = "Move the previous authorization file out of the FairPlay folder before preparing another."
		case ce.HasKind(core.ErrorKindAuthorizationUnsupported):
			kind = "Unavailable"
			message = "Use macOS or Linux to decrypt with exported authorization."
		default:
			kind = "Unavailable"
			message = "Check the private file permissions or export the authorization again on the original Mac."
		}
		return Failure{
			Kind:    kind,
			Title:   title,
			Message: message,
			Action:  "Review FairPlay authorization",
		}
	}
	if ce.HasKind(core.ErrorKindAccountRegionUnavailable) {
		country := ce.Field("country")
		return Failure{
			Kind:  "NotFound",
			Title: fmt.Sprintf("Application unavailable in %s", country),
			Message: fmt.Sprintf(
				"The application was not found for the selected platform in your account's %s region. "+
					"Search can show applications from other regions; changing the browsing region does "+
					"not change your Apple account's region. No package download started.",
				country,
			),
			Action: "Review platform and account region",
		}
	}
	if ce.HasKind(core.ErrorKindPaidAppUnsupported) {
		return Failure{
			Kind:  "PaidAppRequired",
			Title: "Paid app requires purchase",
			Message: "Automatic purchasing of paid apps is not supported. Buy this app in the official App Store using " +
				"the same Apple account first, then retry.",
			Action: "Buy in App Store",
		}
	}
	if ce.HasKind(core.ErrorKindSubscriptionRequired) {
		return Failure{
			Kind:  "SubscriptionRequired",
			Title: "Subscription required",
			Message: "This app requires an active App Store subscription (such as Apple Arcade). Subscribe in the " +
				"official App Store first, then retry.",
			Action: "Manage subscriptions",
		}
	}
	if ce.HasKind(core.ErrorKindStoreDownloadError) || ce.HasKind(core.ErrorKindStorePurchaseError) {
		if classified, ok := classifyStoreError(ce.Field("failure_type"), ce.Field("customer_message")); ok {
			return classified
		}
	}

	verificationRejected := ce.ChainStartsWith("Apple did not complete sign-in;")
	authenticationRejected := ce.ChainStartsWith("Apple authentication failed:") || ce.ChainEquals("account is disabled")
	authenticationTransportFailed := ce.ChainStartsWith("authentication request failed after ")
	adiProvisioningFailed := ce.HasKind(core.ErrorKindDeviceProvisioningRequired) ||
		ce.ChainStartsWith("ADI ") ||
		ce.ChainStartsWith("initialize Store ADI device proof") ||
		ce.ChainStartsWith("Store ADI provisioning endpoint returned")
	missingAccount := ce.HasKind(core.ErrorKindAccountNotFound) || ce.ChainEquals("account not found in keychain")

	if ce.HasKind(core.ErrorKindAuthCodeRequired) {
		return Failure{
			Kind:  "VerificationRequired",
			Title: "Verification code required",
			Message: "Enter a fresh code from your trusted Apple device, or verify your Apple ID and password if no " +
				"code prompt appeared.",
			Action: "Enter code",
		}
	}
	if verificationRejected {
		return Failure{
			Kind:    "AuthenticationRejected",
			Title:   "Sign-in rejected",
			Message: "Check your Apple ID, password, and 2FA code, then retry.",
			Action:  "Review credentials",
		}
	}
	if ce.HasKind(core.ErrorKindCredentialUnlockRequired) {
		return Failure{
			Kind:    "UnlockRequired",
			Title:   "Unlock credential storage",
			Message: "Enter the passphrase for the encrypted file store.",
			Action:  "Unlock",
		}
	}
	if ce.HasKind(core.ErrorKindAccountChanged) {
		return Failure{
			Kind:  "AuthenticationRequired",
			Title: "Account or storefront changed",
			Message: "Load the active account and review this operation before retrying. The previous account's task " +
				"was not resumed automatically.",
			Action: "Open account",
		}
	}
	if ce.HasKind(core.ErrorKindPasswordTokenExpired) || missingAccount {
		return Failure{
			Kind:    "AuthenticationRequired",
			Title:   "Session expired",
			Message: "Sign in again to continue this operation.",
			Action:  "Sign in",
		}
	}
	if authenticationRejected {
		return Failure{
			Kind:  "AuthenticationRejected",
			Title: "Apple did not accept the sign-in",
			Message: "Check your Apple ID and password, account status, and any verification requirements. No account " +
				"response or credentials are included in task history.",
			Action: "Review credentials",
		}
	}
	if adiProvisioningFailed {
		return Failure{
			Kind:    "Unavailable",
			Title:   "Device verification setup failed",
			Message: "Could not complete Apple Store ADI device verification. Check your network connection and retry.",
			Action:  "Retry",
		}
	}
	if authenticationTransportFailed || ce.HasKind(core.ErrorKindNetwork) {
		return Failure{
			Kind:  "NetworkUnavailable",
			Title: "Network request did not complete",
			Message: "Check your network connection and retry. Apple may also be temporarily unavailable. Received " +
				"download bytes are retained where the package workflow supports safe resumption.",
			Action: "Retry",
		}
	}
	if ce.HasKind(core.ErrorKindLicenseRequired) {
		return Failure{
			Kind:  "LicenseRequired",
			Title: "License required",
			Message: "This account needs an application license before downloading. You can explicitly request a free " +
				"license.",
			Action: "Review license",
		}
	}
	if ce.HasKind(core.ErrorKindAppNotFound) {
		return Failure{
			Kind:    "NotFound",
			Title:   "Application unavailable",
			Message: "The application was not found for the selected platform and storefront.",
			Action:  "Review filters",
		}
	}
	if ce.HasKind(core.ErrorKindIo) && ce.OSError() == int(syscall.EEXIST) {
		return Failure{
			Kind:    "OutputExists",
			Title:   "Output already exists",
			Message: "The existing file was preserved. Review this task and choose a new output path before retrying.",
			Action:  "Choose another path",
		}
	}
	if ce.HasKind(core.ErrorKindIo) && (ce.OSError() == int(syscall.EACCES) || ce.OSError() == int(syscall.EPERM)) {
		return Failure{
			Kind:  "PermissionDenied",
			Title: "Access denied",
			Message: "The application could not access a required file or folder. Choose an accessible path and review " +
				"the material requirements.",
			Action: "Review paths",
		}
	}
	if ce.HasKind(core.ErrorKindIo) && ce.OSError() == int(syscall.ENOSPC) {
		return Failure{
			Kind:    "Unavailable",
			Title:   "Not enough disk space",
			Message: "Free up storage space on this device before retrying the download.",
			Action:  "Free storage",
		}
	}
	return Failure{
		Kind:  "Unavailable",
		Title: "Operation could not complete",
		Message: "Review the selected inputs, account access, network connection, and available disk space before " +
			"retrying. Private protocol responses are not included in task history.",
		Action: "Review and retry",
	}
}

// ErrorEnvelope 构造 {"ok":false,"error":{"kind","title","message","action","detail"}} 响应信封。
func ErrorEnvelope(err error) core.JSON {
	ce := core.ToError(err)
	failure := Classify(ce)
	var kind string
	switch {
	case ce != nil && ce.HasKind(core.ErrorKindAuthCodeRequired):
		kind = "VerificationRequired"
	case ce != nil && ce.HasKind(core.ErrorKindAccountRegionUnavailable):
		kind = "RegionUnavailable"
	case ce != nil && ce.HasKind(core.ErrorKindPaidAppUnsupported):
		kind = "PaidAppRequired"
	case ce != nil && ce.HasKind(core.ErrorKindSubscriptionRequired):
		kind = "SubscriptionRequired"
	case ce != nil && ce.HasKind(core.ErrorKindIo) && ce.OSError() == int(syscall.ENOSPC):
		kind = "StorageFull"
	default:
		kind = failure.Kind
	}
	detail := ""
	if ce != nil {
		detail = ce.Full()
	}
	return core.JSONObjectValue(
		core.JSONMember{Key: "ok", Value: core.JSONBoolValue(false)},
		core.JSONMember{
			Key: "error",
			Value: core.JSONObjectValue(
				core.JSONMember{Key: "kind", Value: core.JSONStringValue(kind)},
				core.JSONMember{Key: "title", Value: core.JSONStringValue(failure.Title)},
				core.JSONMember{Key: "message", Value: core.JSONStringValue(failure.Message)},
				core.JSONMember{Key: "action", Value: core.JSONStringValue(failure.Action)},
				core.JSONMember{Key: "detail", Value: core.JSONStringValue(detail)},
			),
		},
	)
}

// OkEnvelope 构造 {"ok":true,"value":...} 响应信封。
func OkEnvelope(value core.JSON) core.JSON {
	return core.JSONObjectValue(
		core.JSONMember{Key: "ok", Value: core.JSONBoolValue(true)},
		core.JSONMember{Key: "value", Value: value},
	)
}
