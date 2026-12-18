package sandbox_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func getFeaturesError(t *testing.T, handler http.HandlerFunc) *sandbox.Error {
	t.Helper()
	api := newAPI(t, handler)
	_, err := newClient(t, api, withToken("t")).Features.Get(context.Background())
	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *sandbox.Error", err)
	}
	return apiErr
}

func TestErrorCarriesCodeReasonMessageStatusAndRequestID(t *testing.T) {
	apiErr := getFeaturesError(t, serveError(http.StatusConflict, "req-42", errorEnvelope("conflict", "NAME_IN_USE")))

	if apiErr.StatusCode != http.StatusConflict || apiErr.Code != sandbox.ErrorCodeConflict ||
		apiErr.Details.Reason != "NAME_IN_USE" || apiErr.Message != "it went wrong" ||
		apiErr.RequestID != "req-42" || apiErr.Info != "Look at the request." {
		t.Fatalf("error = %+v", apiErr)
	}
	if !containsAll(apiErr.Error(), "409", "conflict", "it went wrong", "NAME_IN_USE", "req-42") {
		t.Fatalf("message = %q", apiErr.Error())
	}
}

func TestErrorToleratesUnknownCode(t *testing.T) {
	apiErr := getFeaturesError(t, serveError(http.StatusTeapot, "r", errorEnvelope("brand_new", "")))

	if apiErr.Code != "brand_new" {
		t.Fatalf("code = %q", apiErr.Code)
	}
}

func TestErrorWithoutEnvelopeKeepsStatusAndRequestID(t *testing.T) {
	apiErr := getFeaturesError(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("X-Request-Id", "edge-1")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html>bad gateway</html>"))
	})

	if apiErr.Code != "" || apiErr.StatusCode != http.StatusBadGateway || apiErr.RequestID != "edge-1" || apiErr.Message != "Bad Gateway" {
		t.Fatalf("error = %+v", apiErr)
	}
}

func TestErrorCarriesSentRequestIDWhenResponseHasNone(t *testing.T) {
	var sent string
	apiErr := getFeaturesError(t, func(w http.ResponseWriter, r *http.Request) {
		sent = r.Header.Get("X-Request-Id")
		serveError(http.StatusInternalServerError, "", errorEnvelope("internal", ""))(w, r)
	})

	if sent == "" || apiErr.RequestID != sent {
		t.Fatalf("request id = %q, sent %q", apiErr.RequestID, sent)
	}
}

func TestErrNotFoundMatchesAWrappedNotFoundError(t *testing.T) {
	notFound := getFeaturesError(t, serveError(http.StatusNotFound, "r", errorEnvelope("not_found", "")))
	conflict := getFeaturesError(t, serveError(http.StatusConflict, "r", errorEnvelope("conflict", "")))

	if !errors.Is(fmt.Errorf("lookup: %w", notFound), sandbox.ErrNotFound) {
		t.Fatal("wrapped not_found error was not recognised")
	}
	if errors.Is(conflict, sandbox.ErrNotFound) {
		t.Fatal("conflict error was taken for not_found")
	}
}

var codeSentinels = map[sandbox.ErrorCode]error{
	sandbox.ErrorCodeInvalidArgument:      sandbox.ErrInvalidArgument,
	sandbox.ErrorCodeOutOfRange:           sandbox.ErrOutOfRange,
	sandbox.ErrorCodeUnauthenticated:      sandbox.ErrUnauthenticated,
	sandbox.ErrorCodePermissionDenied:     sandbox.ErrPermissionDenied,
	sandbox.ErrorCodeNotFound:             sandbox.ErrNotFound,
	sandbox.ErrorCodeMethodNotAllowed:     sandbox.ErrMethodNotAllowed,
	sandbox.ErrorCodeConflict:             sandbox.ErrConflict,
	sandbox.ErrorCodeAlreadyExists:        sandbox.ErrAlreadyExists,
	sandbox.ErrorCodeFailedPrecondition:   sandbox.ErrFailedPrecondition,
	sandbox.ErrorCodeGone:                 sandbox.ErrGone,
	sandbox.ErrorCodeRequestTooLarge:      sandbox.ErrRequestTooLarge,
	sandbox.ErrorCodeUnsupportedMediaType: sandbox.ErrUnsupportedMediaType,
	sandbox.ErrorCodeResourceExhausted:    sandbox.ErrResourceExhausted,
	sandbox.ErrorCodeInternal:             sandbox.ErrInternal,
	sandbox.ErrorCodeUnsupported:          sandbox.ErrUnsupported,
	sandbox.ErrorCodeUnimplemented:        sandbox.ErrUnimplemented,
	sandbox.ErrorCodeUpstreamError:        sandbox.ErrUpstreamError,
	sandbox.ErrorCodeUnavailable:          sandbox.ErrUnavailable,
	sandbox.ErrorCodeDeadlineExceeded:     sandbox.ErrDeadlineExceeded,
}

func TestErrorSentinelsMatchTheirAPICodes(t *testing.T) {
	for code, own := range codeSentinels {
		t.Run(string(code), func(t *testing.T) {
			err := getFeaturesError(t, serveError(http.StatusBadRequest, "r", errorEnvelope(string(code), "")))

			for _, other := range codeSentinels {
				if got := errors.Is(err, other); got != (other == own) {
					t.Fatalf("errors.Is(%s error, %v) = %v", code, other, got)
				}
			}
		})
	}
}

func TestErrorKeepsCodeWhenInfoIsNotAString(t *testing.T) {
	body := `{"error":{"code":"conflict","message":"it went wrong","details":{"reason":"NAME_IN_USE"}},"_info":{"text":"structured"}}`
	client := newClient(t, newAPI(t, serveError(http.StatusConflict, "req-7", body)), withToken("t"))

	_, err := client.Features.Get(context.Background())

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *sandbox.Error", err)
	}
	if apiErr.Code != sandbox.ErrorCodeConflict || apiErr.Details.Reason != "NAME_IN_USE" || apiErr.Message != "it went wrong" || apiErr.Info != "" {
		t.Fatalf("error = %+v", apiErr)
	}
}

func TestErrorCarriesEveryMemberOfItsDetails(t *testing.T) {
	body := `{"error":{"code":"conflict","message":"it went wrong","details":{"reason":"SANDBOX_NOT_RUNNING","header":"If-Match","field":"resources.cpus","state":"stopping","operation":"sandbox-start","aspect":"resume"}},"_info":"Look at the request."}`

	apiErr := getFeaturesError(t, serveError(http.StatusConflict, "r", body))

	want := sandbox.ErrorDetails{Reason: "SANDBOX_NOT_RUNNING", Header: "If-Match", Field: "resources.cpus", State: "stopping", Operation: "sandbox-start", Aspect: "resume"}
	if apiErr.Details != want {
		t.Fatalf("details = %+v, want %+v", apiErr.Details, want)
	}
}

func TestErrorWithoutDetailsHasZeroDetails(t *testing.T) {
	apiErr := getFeaturesError(t, serveError(http.StatusBadRequest, "r", errorEnvelope("invalid_argument", "")))

	if apiErr.Details != (sandbox.ErrorDetails{}) {
		t.Fatalf("details = %+v, want the zero ErrorDetails", apiErr.Details)
	}
}

func TestErrorIgnoresUnknownMembersOfItsDetails(t *testing.T) {
	body := `{"error":{"code":"invalid_argument","message":"it went wrong","details":{"field":"policy_ids[0]","hint":"new","limits":{"max":3}}},"_info":"Look at the request."}`

	apiErr := getFeaturesError(t, serveError(http.StatusBadRequest, "r", body))

	if apiErr.Code != sandbox.ErrorCodeInvalidArgument || apiErr.Details != (sandbox.ErrorDetails{Field: "policy_ids[0]"}) {
		t.Fatalf("error = %+v, want code invalid_argument with only the field in its details", apiErr)
	}
}

var reasonSentinels = []struct {
	reason   string
	code     sandbox.ErrorCode
	sentinel error
}{
	{"NAME_IN_USE", sandbox.ErrorCodeAlreadyExists, sandbox.ErrNameInUse},
	{"SANDBOX_NOT_RUNNING", sandbox.ErrorCodeConflict, sandbox.ErrSandboxNotRunning},
	{"RATE_LIMITED", sandbox.ErrorCodeResourceExhausted, sandbox.ErrRateLimited},
	{"BINDING_APPROVAL_REQUIRED", sandbox.ErrorCodeConflict, sandbox.ErrBindingApprovalRequired},
	{"POLICY_UNKNOWN", sandbox.ErrorCodeInvalidArgument, sandbox.ErrPolicyUnknown},
	{"POLICY_MANAGED_BY_SANDBOX", sandbox.ErrorCodeConflict, sandbox.ErrPolicyManagedBySandbox},
}

func TestReasonSentinelsMatchTheirReasonAndTheSentinelOfTheirCode(t *testing.T) {
	for _, want := range reasonSentinels {
		t.Run(want.reason, func(t *testing.T) {
			err := getFeaturesError(t, serveError(http.StatusBadRequest, "r", errorEnvelope(string(want.code), want.reason)))

			if !errors.Is(err, want.sentinel) || !errors.Is(err, codeSentinels[want.code]) {
				t.Fatalf("error = %v, want it to match %v and %v", err, want.sentinel, codeSentinels[want.code])
			}
			for _, other := range reasonSentinels {
				if other.reason != want.reason && errors.Is(err, other.sentinel) {
					t.Fatalf("%s error matches %v", want.reason, other.sentinel)
				}
			}
		})
	}
}

func TestReasonSentinelDoesNotMatchItsCodeWithoutTheReason(t *testing.T) {
	for _, want := range reasonSentinels {
		t.Run(want.reason, func(t *testing.T) {
			err := getFeaturesError(t, serveError(http.StatusBadRequest, "r", errorEnvelope(string(want.code), "")))

			if errors.Is(err, want.sentinel) {
				t.Fatalf("a %s error without a reason matches %v", want.code, want.sentinel)
			}
		})
	}
}

func TestErrNameInUseMatchesWithEitherCodeTheAPIAnswers(t *testing.T) {
	err := getFeaturesError(t, serveError(http.StatusConflict, "r", errorEnvelope("conflict", "NAME_IN_USE")))

	if !errors.Is(err, sandbox.ErrNameInUse) || !errors.Is(err, sandbox.ErrConflict) || errors.Is(err, sandbox.ErrAlreadyExists) {
		t.Fatalf("error = %v, want ErrNameInUse and ErrConflict, not ErrAlreadyExists", err)
	}
}

type uncomparableError []string

func (uncomparableError) Error() string { return "uncomparable" }

func TestErrorIsFalseForAnUncomparableTarget(t *testing.T) {
	err := getFeaturesError(t, serveError(http.StatusConflict, "r", errorEnvelope("already_exists", "NAME_IN_USE")))

	if errors.Is(err, uncomparableError{"x"}) {
		t.Fatal("an uncomparable target matched")
	}
}

func TestErrorNamesTheMethodAndPathOfTheRefusedCall(t *testing.T) {
	client, _ := sandboxClient(t, serveError(http.StatusNotFound, "req-7", errorEnvelope("not_found", "")))

	_, err := client.Sandboxes.Get(context.Background(), "sbx1")

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.Method != http.MethodGet || apiErr.Path != "/v0/sandboxes/sbx1" {
		t.Fatalf("err = %#v, want an *Error of GET /v0/sandboxes/sbx1", err)
	}
	if want := "sandbox: GET /v0/sandboxes/sbx1: HTTP 404 not_found: it went wrong (request id req-7)"; apiErr.Error() != want {
		t.Fatalf("message = %q, want %q", apiErr.Error(), want)
	}
}

func TestErrorPathLeavesOutTheQuery(t *testing.T) {
	client, _ := sandboxClient(t, serveError(http.StatusBadRequest, "req-8", errorEnvelope("invalid_argument", "")))

	_, err := client.Sandboxes.ListPage(context.Background(), sandbox.ListSandboxesOptions{DisplayName: "demo", Limit: 1}, "c1")

	var apiErr *sandbox.Error
	if !errors.As(err, &apiErr) || apiErr.Path != "/v0/sandboxes" || strings.Contains(apiErr.Error(), "?") || strings.Contains(apiErr.Error(), "demo") {
		t.Fatalf("err = %#v, want the path /v0/sandboxes without its query", err)
	}
}

func TestErrorWithoutMethodOrPathStartsWithItsStatus(t *testing.T) {
	apiErr := &sandbox.Error{StatusCode: http.StatusConflict, Code: sandbox.ErrorCodeConflict, Message: "busy", RequestID: "r1"}

	if want := "sandbox: HTTP 409 conflict: busy (request id r1)"; apiErr.Error() != want {
		t.Fatalf("message = %q, want %q", apiErr.Error(), want)
	}
}
