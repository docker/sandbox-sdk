package sandbox

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type ErrorCode string

const (
	ErrorCodeInvalidArgument      ErrorCode = "invalid_argument"
	ErrorCodeOutOfRange           ErrorCode = "out_of_range"
	ErrorCodeUnauthenticated      ErrorCode = "unauthenticated"
	ErrorCodePermissionDenied     ErrorCode = "permission_denied"
	ErrorCodeNotFound             ErrorCode = "not_found"
	ErrorCodeMethodNotAllowed     ErrorCode = "method_not_allowed"
	ErrorCodeConflict             ErrorCode = "conflict"
	ErrorCodeAlreadyExists        ErrorCode = "already_exists"
	ErrorCodeFailedPrecondition   ErrorCode = "failed_precondition"
	ErrorCodeGone                 ErrorCode = "gone"
	ErrorCodeRequestTooLarge      ErrorCode = "request_too_large"
	ErrorCodeUnsupportedMediaType ErrorCode = "unsupported_media_type"
	ErrorCodeResourceExhausted    ErrorCode = "resource_exhausted"
	ErrorCodeInternal             ErrorCode = "internal"
	ErrorCodeUnsupported          ErrorCode = "unsupported"
	ErrorCodeUnimplemented        ErrorCode = "unimplemented"
	ErrorCodeUpstreamError        ErrorCode = "upstream_error"
	ErrorCodeUnavailable          ErrorCode = "unavailable"
	ErrorCodeDeadlineExceeded     ErrorCode = "deadline_exceeded"
)

// Error is a non-success response from the API.
type Error struct {
	Method     string
	Path       string
	StatusCode int
	Code       ErrorCode
	Details    ErrorDetails
	Message    string
	RequestID  string
	// Info is an advisory hint for humans; do not parse it.
	Info string
	// IdempotencyKey can be passed to WithIdempotencyKey to replay the call.
	IdempotencyKey string

	retryAfterHeader string
}

type ErrorDetails struct {
	Reason    string
	Header    string
	Field     string
	State     string
	Operation string
	Aspect    string
}

// Sentinels matched via errors.Is against Error.Code.
var (
	ErrInvalidArgument      = errors.New("sandbox: invalid argument")
	ErrOutOfRange           = errors.New("sandbox: a value is out of range")
	ErrUnauthenticated      = errors.New("sandbox: not authenticated")
	ErrPermissionDenied     = errors.New("sandbox: permission denied")
	ErrNotFound             = errors.New("sandbox: the resource was not found")
	ErrMethodNotAllowed     = errors.New("sandbox: method not allowed")
	ErrConflict             = errors.New("sandbox: conflict with the state of the resource")
	ErrAlreadyExists        = errors.New("sandbox: the resource already exists")
	ErrFailedPrecondition   = errors.New("sandbox: the resource changed since it was read")
	ErrGone                 = errors.New("sandbox: the resource is gone")
	ErrRequestTooLarge      = errors.New("sandbox: the request is too large")
	ErrUnsupportedMediaType = errors.New("sandbox: unsupported media type")
	ErrResourceExhausted    = errors.New("sandbox: a limit was reached")
	ErrInternal             = errors.New("sandbox: internal error of the API")
	// ErrUnsupported is returned by the API; ErrNotSupported is the SDK's pre-flight refusal.
	ErrUnsupported      = errors.New("sandbox: the operation does not support part of the request")
	ErrUnimplemented    = errors.New("sandbox: not implemented by the API")
	ErrUpstreamError    = errors.New("sandbox: a service behind the API failed")
	ErrUnavailable      = errors.New("sandbox: the API is unavailable")
	ErrDeadlineExceeded = errors.New("sandbox: the deadline was exceeded")
)

// Sentinels matched via errors.Is against Error.Details.Reason.
var (
	ErrNameInUse         = errors.New("sandbox: the name is already in use")
	ErrSandboxNotRunning = errors.New("sandbox: the sandbox is not running")
	ErrRateLimited       = errors.New("sandbox: rate limited")
	// ErrBindingApprovalRequired means a bound secret needs domain approval via Secrets.ApproveDomains before retrying.
	ErrBindingApprovalRequired = errors.New("sandbox: a bound secret is not approved for the domains its kit injects it into")
	ErrSecretManagedBySandbox  = errors.New("sandbox: the secret belongs to a sandbox")
	ErrServiceTypeInUse        = errors.New("sandbox: a secret already exists for the service type")
	ErrVolumeAttached          = errors.New("sandbox: the volume is attached to a sandbox")
	// ErrPolicyUnknown means a policy ID does not exist or cannot be attached by the caller, such as one given to a sandbox creation.
	ErrPolicyUnknown = errors.New("sandbox: the policy does not exist")
	// ErrPolicyManagedBySandbox means the policy belongs to a sandbox, so it cannot be changed, deleted or attached.
	ErrPolicyManagedBySandbox = errors.New("sandbox: the policy belongs to a sandbox")
	// ErrOutcomeUnknown is a 504 OUTCOME_UNKNOWN: replay with WithIdempotencyKey(apiErr.IdempotencyKey).
	ErrOutcomeUnknown = errors.New("sandbox: the outcome of the call is unknown")
)

// SDK-level error sentinels.
var (
	ErrNotSupported         = errors.New("sandbox: not supported by this deployment")
	ErrOperationFailed      = errors.New("sandbox: the operation failed")
	ErrNotDeclared          = errors.New("sandbox: the kits declare no such command")
	ErrDisplayNameNotUnique = errors.New("sandbox: several sandboxes have the display name")
	ErrOutputLost           = errors.New("sandbox: output of the process was lost while reconnecting")
	ErrOutputTaken          = errors.New("sandbox: the output of the attachment is already read through another form; to read stdout and stderr both, use Streams")
	ErrPTYOutput            = errors.New("sandbox: the output of a process on a pseudo-terminal is the pty stream, not stdout or stderr")
)

var codeSentinels = map[ErrorCode]error{
	ErrorCodeInvalidArgument:      ErrInvalidArgument,
	ErrorCodeOutOfRange:           ErrOutOfRange,
	ErrorCodeUnauthenticated:      ErrUnauthenticated,
	ErrorCodePermissionDenied:     ErrPermissionDenied,
	ErrorCodeNotFound:             ErrNotFound,
	ErrorCodeMethodNotAllowed:     ErrMethodNotAllowed,
	ErrorCodeConflict:             ErrConflict,
	ErrorCodeAlreadyExists:        ErrAlreadyExists,
	ErrorCodeFailedPrecondition:   ErrFailedPrecondition,
	ErrorCodeGone:                 ErrGone,
	ErrorCodeRequestTooLarge:      ErrRequestTooLarge,
	ErrorCodeUnsupportedMediaType: ErrUnsupportedMediaType,
	ErrorCodeResourceExhausted:    ErrResourceExhausted,
	ErrorCodeInternal:             ErrInternal,
	ErrorCodeUnsupported:          ErrUnsupported,
	ErrorCodeUnimplemented:        ErrUnimplemented,
	ErrorCodeUpstreamError:        ErrUpstreamError,
	ErrorCodeUnavailable:          ErrUnavailable,
	ErrorCodeDeadlineExceeded:     ErrDeadlineExceeded,
}

var reasonSentinels = map[string]error{
	"NAME_IN_USE":               ErrNameInUse,
	"SANDBOX_NOT_RUNNING":       ErrSandboxNotRunning,
	reasonRateLimited:           ErrRateLimited,
	"BINDING_APPROVAL_REQUIRED": ErrBindingApprovalRequired,
	"SECRET_MANAGED_BY_SANDBOX": ErrSecretManagedBySandbox,
	"SERVICE_TYPE_IN_USE":       ErrServiceTypeInUse,
	"VOLUME_ATTACHED":           ErrVolumeAttached,
	"POLICY_UNKNOWN":            ErrPolicyUnknown,
	"POLICY_MANAGED_BY_SANDBOX": ErrPolicyManagedBySandbox,
}

// Is matches the sentinels of the API's codes and reasons.
func (e *Error) Is(target error) bool {
	if target == ErrOutcomeUnknown {
		return e.StatusCode == http.StatusGatewayTimeout && e.Details.Reason == reasonOutcomeUnknown
	}
	return reasonSentinels[e.Details.Reason] == target || codeSentinels[e.Code] == target
}

const (
	reasonOutcomeUnknown = "OUTCOME_UNKNOWN"
	reasonRateLimited    = "RATE_LIMITED"
)

func (e *Error) retryAfter() (time.Duration, bool) {
	if seconds, err := strconv.Atoi(e.retryAfterHeader); err == nil {
		return time.Duration(seconds) * time.Second, seconds >= 0
	}
	if date, err := http.ParseTime(e.retryAfterHeader); err == nil {
		return max(0, time.Until(date)), true
	}
	return 0, false
}

func (e *Error) Error() string {
	var b strings.Builder
	label := string(e.Code)
	if label == "" {
		label = http.StatusText(e.StatusCode)
	}
	b.WriteString("sandbox: ")
	if e.Method != "" || e.Path != "" {
		fmt.Fprintf(&b, "%s %s: ", e.Method, e.Path)
	}
	fmt.Fprintf(&b, "HTTP %d %s: %s", e.StatusCode, label, e.Message)
	if e.Details.Reason != "" {
		fmt.Fprintf(&b, " (reason %s)", e.Details.Reason)
	}
	fmt.Fprintf(&b, " (request id %s)", e.RequestID)
	return b.String()
}
