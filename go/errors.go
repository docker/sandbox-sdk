package sandbox

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ErrorCode is the machine-readable code of an API error; values the SDK does not know are kept as received.
type ErrorCode string

// The closed vocabulary of error codes of the API.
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

// Error is a non-success answer of the API.
type Error struct {
	// Method and Path are the request the answer refused, such as GET and /v0/sandboxes/sbx1, the path without its query;
	// for an error the API sent on an attachment, they are the GET of its interact route.
	Method     string
	Path       string
	StatusCode int
	// Code is empty when the answer carried no error envelope.
	Code ErrorCode
	// Details is the zero ErrorDetails when the answer carried none.
	Details ErrorDetails
	Message string
	// RequestID is the X-Request-Id of the response, or the one the SDK sent when the response had none.
	RequestID string
	// Info is the advisory _info hint for humans; never parse it.
	Info string
	// IdempotencyKey is the Idempotency-Key the SDK sent, empty when none was sent; pass it to WithIdempotencyKey to replay the call.
	IdempotencyKey string

	retryAfterHeader string
}

// ErrorDetails is the details object of an API error, in the API's words; a member the answer does not carry is empty.
type ErrorDetails struct {
	// Reason is the uppercase classified cause of the error, such as NAME_IN_USE.
	Reason string
	// Header names the request header the error refers to, such as X-Docker-ID-Token with ID_TOKEN_REQUIRED.
	Header string
	// Field names the input the error refers to, such as bindings.credentials[0].service.
	Field string
	// State is the status of the sandbox that refused the call, such as stopped with SANDBOX_NOT_RUNNING.
	State string
	// Operation is the operation member of the API's details.
	Operation string
	// Aspect names the aspect of an operation the deployment does not support, with the code unsupported.
	Aspect string
}

// The sentinels of the API's error codes, one per ErrorCode and named after it; an *Error matches the one of its Code.
var (
	// ErrInvalidArgument matches the code invalid_argument, and an argument or a field of a Cmd that the SDK refuses before any request.
	ErrInvalidArgument = errors.New("sandbox: invalid argument")
	// ErrOutOfRange matches the code out_of_range.
	ErrOutOfRange = errors.New("sandbox: a value is out of range")
	// ErrUnauthenticated matches the code unauthenticated.
	ErrUnauthenticated = errors.New("sandbox: not authenticated")
	// ErrPermissionDenied matches the code permission_denied.
	ErrPermissionDenied = errors.New("sandbox: permission denied")
	// ErrNotFound matches the code not_found.
	ErrNotFound = errors.New("sandbox: the resource was not found")
	// ErrMethodNotAllowed matches the code method_not_allowed.
	ErrMethodNotAllowed = errors.New("sandbox: method not allowed")
	// ErrConflict matches the code conflict, and a Sandbox.KitCommands whose commands cannot be tied to the revision installed in the sandbox.
	ErrConflict = errors.New("sandbox: conflict with the state of the resource")
	// ErrAlreadyExists matches the code already_exists.
	ErrAlreadyExists = errors.New("sandbox: the resource already exists")
	// ErrFailedPrecondition matches the code failed_precondition: a 412, the If-Match precondition no longer holds.
	ErrFailedPrecondition = errors.New("sandbox: the resource changed since it was read")
	// ErrGone matches the code gone.
	ErrGone = errors.New("sandbox: the resource is gone")
	// ErrRequestTooLarge matches the code request_too_large.
	ErrRequestTooLarge = errors.New("sandbox: the request is too large")
	// ErrUnsupportedMediaType matches the code unsupported_media_type.
	ErrUnsupportedMediaType = errors.New("sandbox: unsupported media type")
	// ErrResourceExhausted matches the code resource_exhausted.
	ErrResourceExhausted = errors.New("sandbox: a limit was reached")
	// ErrInternal matches the code internal.
	ErrInternal = errors.New("sandbox: internal error of the API")
	// ErrUnsupported matches the code unsupported, which the API answers; ErrNotSupported is the SDK's refusal before sending.
	ErrUnsupported = errors.New("sandbox: the operation does not support part of the request")
	// ErrUnimplemented matches the code unimplemented.
	ErrUnimplemented = errors.New("sandbox: not implemented by the API")
	// ErrUpstreamError matches the code upstream_error.
	ErrUpstreamError = errors.New("sandbox: a service behind the API failed")
	// ErrUnavailable matches the code unavailable.
	ErrUnavailable = errors.New("sandbox: the API is unavailable")
	// ErrDeadlineExceeded matches the code deadline_exceeded.
	ErrDeadlineExceeded = errors.New("sandbox: the deadline was exceeded")
)

// The sentinels of the API's reasons a caller branches on, named after the reason; an *Error matches the one of its Details.Reason
// and still matches the sentinel of its Code.
var (
	// ErrNameInUse matches the reason NAME_IN_USE, whichever code it comes with.
	ErrNameInUse = errors.New("sandbox: the name is already in use")
	// ErrSandboxNotRunning matches the reason SANDBOX_NOT_RUNNING.
	ErrSandboxNotRunning = errors.New("sandbox: the sandbox is not running")
	// ErrRateLimited matches the reason RATE_LIMITED, once the retry policy gave up or for Cmd.Exec, which does not retry it.
	ErrRateLimited = errors.New("sandbox: rate limited")
	// ErrDockerCredentialRequired matches the reason DOCKER_CREDENTIAL_REQUIRED: the account has no stored Docker credential.
	ErrDockerCredentialRequired = errors.New("sandbox: the account has no stored Docker credential")
	// ErrBindingApprovalRequired matches the reason BINDING_APPROVAL_REQUIRED of a sandbox create: a kit would inject a bound secret into domains
	// the secret is not approved for. Details.Field names the binding, bindings.credentials[<i>].secret_id, and the message names the domains:
	// approve them with Secrets.ApproveDomains, then retry. An inline secret, refused on bindings.credentials[<i>].secret, has no id to approve:
	// store it with Secrets.Create, approve its domains and bind it with WithCredential.
	ErrBindingApprovalRequired = errors.New("sandbox: a bound secret is not approved for the domains its kit injects it into")
	// ErrSecretManagedBySandbox matches the reason SECRET_MANAGED_BY_SANDBOX: the secret belongs to a sandbox and goes with it.
	ErrSecretManagedBySandbox = errors.New("sandbox: the secret belongs to a sandbox")
	// ErrServiceTypeInUse matches the reason SERVICE_TYPE_IN_USE: the host keeps one secret per service type and it exists.
	ErrServiceTypeInUse = errors.New("sandbox: a secret already exists for the service type")
	// ErrVolumeAttached matches the reason VOLUME_ATTACHED: the volume is attached to a sandbox, stopped ones included, and keeps its display name.
	ErrVolumeAttached = errors.New("sandbox: the volume is attached to a sandbox")
	// ErrOutcomeUnknown matches a 504 answer with the reason OUTCOME_UNKNOWN: the mutation may or may not have happened.
	ErrOutcomeUnknown = errors.New("sandbox: the outcome of the call is unknown")
)

// The sentinels of the SDK's own errors, which no API answer matches.
var (
	// ErrNotSupported matches a call the SDK refused before sending it, because the deployment does not serve it.
	ErrNotSupported = errors.New("sandbox: not supported by this deployment")
	// ErrOperationFailed matches the error of an operation that ended in failure.
	ErrOperationFailed = errors.New("sandbox: the operation failed")
	// ErrNotDeclared matches running a kit command that the kits of the sandbox do not declare.
	ErrNotDeclared = errors.New("sandbox: the kits declare no such command")

	// ErrDisplayNameNotUnique matches the error of GetByDisplayName when several sandboxes have the display name; the error names their ids.
	ErrDisplayNameNotUnique = errors.New("sandbox: several sandboxes have the display name")
	// ErrOutputLost matches the error of an attachment that could not resume its output without a gap.
	ErrOutputLost = errors.New("sandbox: output of the process was lost while reconnecting")
	// ErrOutputTaken matches a read of an attachment's output through a second form: its output is read once, through one of OutputChunked, Output, Stdout, Stderr or Streams.
	ErrOutputTaken = errors.New("sandbox: the output of the attachment is already read through another form; to read stdout and stderr both, use Streams")
	// ErrPTYOutput matches a read that keeps only stdout or stderr of a process with a pseudo-terminal, whose output is the pty stream.
	ErrPTYOutput = errors.New("sandbox: the output of a process on a pseudo-terminal is the pty stream, not stdout or stderr")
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
	"NAME_IN_USE":                ErrNameInUse,
	"SANDBOX_NOT_RUNNING":        ErrSandboxNotRunning,
	reasonRateLimited:            ErrRateLimited,
	"DOCKER_CREDENTIAL_REQUIRED": ErrDockerCredentialRequired,
	"BINDING_APPROVAL_REQUIRED":  ErrBindingApprovalRequired,
	"SECRET_MANAGED_BY_SANDBOX":  ErrSecretManagedBySandbox,
	"SERVICE_TYPE_IN_USE":        ErrServiceTypeInUse,
	"VOLUME_ATTACHED":            ErrVolumeAttached,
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
