package sandbox_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const portsFeaturesJSON = `{"etag":"rev-1","actions":{` +
	`"feature.get":{"served":true},"sandbox.get":{"served":true},` +
	`"port.create":{"served":true,"replay":"optional"},"port.get":{"served":true},"port.list":{"served":true},"port.delete":{"served":true}},` +
	`"_info":"Features of this deployment."}`

const publishedPortJSON = `{"number":8080,"protocol":"tcp","url":"https://8080-sbx1.example.com","etag":"p1",` +
	`"bindings":[{"protocol":"tcp4","host_ip":"","host_port":0,"url":"https://8080-sbx1.example.com","name":"web"},{"protocol":"tcp6"}]`

// portsSandbox is a handle to sandbox sbx1 on a fake that answers its read and passes every port request to handler.
func portsSandbox(t *testing.T, features string, handler http.HandlerFunc, opts ...sandbox.CloudOption) (*sandbox.Sandbox, *requestLog) {
	t.Helper()
	api, log := newSandboxAPIWithFeatures(t, features, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/sandboxes/sbx1" {
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
			return
		}
		handler(w, r)
	})
	box, err := newClient(t, api, withToken("t"), opts...).Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	return box, log
}

// portRequests are the requests after the sandbox's read.
func portRequests(log *requestLog) []loggedRequest { return log.all()[1:] }

func wantPublishedPort() sandbox.Port {
	empty, zero := "", 0
	return sandbox.Port{
		Number: 8080, Protocol: sandbox.PortProtocolTCP, URL: "https://8080-sbx1.example.com", ETag: "p1",
		Bindings: []sandbox.PortBinding{
			{Protocol: sandbox.PortProtocolTCP4, HostIP: &empty, HostPort: &zero, URL: "https://8080-sbx1.example.com", Name: "web"},
			{Protocol: sandbox.PortProtocolTCP6},
		},
	}
}

func TestCreatePortSendsTheNumberWithAnIdempotencyKeyAndReturnsThePort(t *testing.T) {
	box, log := portsSandbox(t, portsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusCreated, publishedPortJSON+`,"_info":"A port."}`)
	})

	port, err := box.CreatePort(context.Background(), 8080)
	if err != nil {
		t.Fatal(err)
	}

	got := portRequests(log)[0]
	if got.method != http.MethodPost || got.path != "/v0/sandboxes/sbx1/ports" || got.header.Get("Idempotency-Key") == "" ||
		!reflect.DeepEqual(decodeBody(t, got.body), map[string]any{"number": float64(8080)}) {
		t.Fatalf("request = %+v", got)
	}
	if !reflect.DeepEqual(port, wantPublishedPort()) {
		t.Fatalf("port = %+v, want %+v", port, wantPublishedPort())
	}
}

func TestCreatePortSendsNoIdempotencyKeyWhereReplayIsUnsupported(t *testing.T) {
	features := strings.Replace(portsFeaturesJSON, `"port.create":{"served":true,"replay":"optional"}`, `"port.create":{"served":true,"replay":"unsupported"}`, 1)
	box, log := portsSandbox(t, features, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusCreated, publishedPortJSON+`,"_info":"A port."}`)
	})

	if _, err := box.CreatePort(context.Background(), 8080); err != nil {
		t.Fatal(err)
	}
	_, err := box.CreatePort(context.Background(), 8080, sandbox.WithIdempotencyKey("key-1"))

	requests := portRequests(log)
	if requests[0].header.Get("Idempotency-Key") != "" || !errors.Is(err, sandbox.ErrNotSupported) || len(requests) != 1 {
		t.Fatalf("requests = %+v, err of a given key = %v", requests, err)
	}
}

func TestCreatePortOfAPublishedPortMatchesErrConflict(t *testing.T) {
	box, _ := portsSandbox(t, portsFeaturesJSON, serveError(http.StatusConflict, "", errorEnvelope("conflict", "")))

	_, err := box.CreatePort(context.Background(), 8080)

	if !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("err = %v", err)
	}
}

func TestPortCallsRefuseANumberOutsideTheTCPRangeBeforeAnyRequest(t *testing.T) {
	box, log := portsSandbox(t, portsFeaturesJSON, serveJSON(http.StatusOK, publishedPortJSON+`,"_info":"A port."}`))
	ctx := context.Background()

	for _, number := range []int{0, -1, 65536} {
		calls := map[string]func() error{
			"CreatePort": func() error { _, err := box.CreatePort(ctx, number); return err },
			"GetPort":    func() error { _, err := box.GetPort(ctx, number); return err },
			"DeletePort": func() error { return box.DeletePort(ctx, number) },
		}
		for name, call := range calls {
			if err := call(); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("%s(%d): err = %v, want one naming %s", name, number, err, name)
			}
		}
	}
	if requests := portRequests(log); len(requests) != 0 {
		t.Fatalf("requests = %v", requests)
	}
}

func TestGetPortReadsThePortAndTakesTheETagHeaderWhenTheBodyHasNone(t *testing.T) {
	box, log := portsSandbox(t, portsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"h1"`)
		writeJSON(w, http.StatusOK, `{"number":3000,"bindings":[],"_info":"A port."}`)
	})

	port, err := box.GetPort(context.Background(), 3000)
	if err != nil {
		t.Fatal(err)
	}

	if got := portRequests(log)[0]; got.method != http.MethodGet || got.path != "/v0/sandboxes/sbx1/ports/3000" {
		t.Fatalf("request = %+v", got)
	}
	if port.Number != 3000 || port.ETag != "h1" || port.Bindings != nil {
		t.Fatalf("port = %+v", port)
	}
}

func TestGetPortOfAnUnpublishedPortMatchesErrNotFound(t *testing.T) {
	box, _ := portsSandbox(t, portsFeaturesJSON, serveError(http.StatusNotFound, "", errorEnvelope("not_found", "")))

	_, err := box.GetPort(context.Background(), 3000)

	if !errors.Is(err, sandbox.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestListPortsSendsFilterOrderAndLimitAndFollowsTheCursor(t *testing.T) {
	box, log := portsSandbox(t, portsFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page_cursor") == "" {
			writeJSON(w, http.StatusOK, `{"ports":[`+publishedPortJSON+`}],"next_page_cursor":"c2","total_count":2,"_info":"Ports."}`)
			return
		}
		writeJSON(w, http.StatusOK, `{"ports":[{"number":3000,"bindings":[]}],"total_count":2,"_info":"Ports."}`)
	})
	opts := sandbox.PortListOptions{Protocol: sandbox.PortProtocolTCP6, OrderBy: sandbox.PortOrderIDDesc, Limit: 1}

	var numbers []int
	for port, err := range box.ListPorts(context.Background(), opts) {
		if err != nil {
			t.Fatal(err)
		}
		numbers = append(numbers, port.Number)
	}

	requests := portRequests(log)
	if !slices.Equal(numbers, []int{8080, 3000}) || len(requests) != 2 || requests[0].path != "/v0/sandboxes/sbx1/ports" {
		t.Fatalf("numbers = %v, requests = %v", numbers, requests)
	}
	if q := requests[0].query; q != "filter=protocol%3Dtcp6&limit=1&order_by=id+desc" {
		t.Fatalf("query = %q", q)
	}
	if q := requests[1].query; !strings.Contains(q, "page_cursor=c2") {
		t.Fatalf("second query = %q", q)
	}
}

func TestListPortsPageReturnsTheCursorTotalAndPorts(t *testing.T) {
	box, _ := portsSandbox(t, portsFeaturesJSON, serveJSON(http.StatusOK, `{"ports":[`+publishedPortJSON+`}],"next_page_cursor":"c2","total_count":2,"_info":"Ports."}`))

	page, err := box.ListPortsPage(context.Background(), sandbox.PortListOptions{}, "")

	if err != nil || page.NextPageCursor != "c2" || page.TotalCount != 2 || len(page.Items) != 1 || !reflect.DeepEqual(page.Items[0], wantPublishedPort()) {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
}

func TestListPortsRefusesAFilterValueWithAComma(t *testing.T) {
	box, log := portsSandbox(t, portsFeaturesJSON, serveJSON(http.StatusOK, `{"ports":[],"total_count":0,"_info":"Ports."}`))

	_, err := box.ListPortsPage(context.Background(), sandbox.PortListOptions{Protocol: "tcp,tcp6"}, "")

	if err == nil || !strings.Contains(err.Error(), "comma") || len(portRequests(log)) != 0 {
		t.Fatalf("err = %v, requests = %v", err, portRequests(log))
	}
}

func TestDeletePortSendsNoIfMatchOrIdempotencyKeyEvenUnderConcurrencyChecks(t *testing.T) {
	box, log := portsSandbox(t, portsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) },
		sandbox.WithConcurrencyChecks())

	if err := box.DeletePort(context.Background(), 8080); err != nil {
		t.Fatal(err)
	}

	got := portRequests(log)[0]
	if got.method != http.MethodDelete || got.path != "/v0/sandboxes/sbx1/ports/8080" || got.header.Get("If-Match") != "" || got.header.Get("Idempotency-Key") != "" {
		t.Fatalf("request = %+v", got)
	}
}

func TestDeletePortOnAGoneSandboxMatchesErrNotFound(t *testing.T) {
	box, _ := portsSandbox(t, portsFeaturesJSON, serveError(http.StatusNotFound, "", errorEnvelope("not_found", "")))

	err := box.DeletePort(context.Background(), 8080)

	if !errors.Is(err, sandbox.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestPortCallsAreRefusedWhereTheActionIsNotServed(t *testing.T) {
	box, log := portsSandbox(t, `{"etag":"r","actions":{"feature.get":{"served":true},"sandbox.get":{"served":true}},"_info":"Features."}`,
		serveJSON(http.StatusOK, publishedPortJSON+`,"_info":"A port."}`))
	ctx := context.Background()

	calls := map[string]func() error{
		"create": func() error { _, err := box.CreatePort(ctx, 8080); return err },
		"get":    func() error { _, err := box.GetPort(ctx, 8080); return err },
		"list":   func() error { _, err := box.ListPortsPage(ctx, sandbox.PortListOptions{}, ""); return err },
		"delete": func() error { return box.DeletePort(ctx, 8080) },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, sandbox.ErrNotSupported) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if requests := portRequests(log); len(requests) != 0 {
		t.Fatalf("requests = %v", requests)
	}
}

func TestPortsOfTheLocalDaemonAreReachedWithoutCredentials(t *testing.T) {
	var authorization []string
	socket := serveOnUnixSocket(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v0/features":
			writeJSON(w, http.StatusOK, portsFeaturesJSON)
			return
		case "/v0/sandboxes/sbx1":
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
			return
		}
		authorization = append(authorization, r.Header.Get("Authorization"))
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeJSON(w, http.StatusCreated, publishedPortJSON+`,"_info":"A port."}`)
	})
	box, err := localDaemonClient(t, socket).Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := box.CreatePort(context.Background(), 8080); err != nil {
		t.Fatal(err)
	}
	if err := box.DeletePort(context.Background(), 8080); err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(authorization, []string{"", ""}) {
		t.Fatalf("Authorization headers = %q, want none", authorization)
	}
}
