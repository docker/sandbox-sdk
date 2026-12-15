package sandbox_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func listPages(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("page_cursor") == "c1" {
		writeJSON(w, http.StatusOK, `{"sandboxes":[{"id":"c","status":"running"}],"total_count":3,"_info":"A page."}`)
		return
	}
	writeJSON(w, http.StatusOK, `{"sandboxes":[{"id":"a","status":"running","etag":"ea"},{"id":"b","status":"stopped"}],"next_page_cursor":"c1","total_count":3,"_info":"A page."}`)
}

func demoPages(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("page_cursor") == "c1" {
		writeJSON(w, http.StatusOK, `{"sandboxes":[{"id":"c","status":"running","display_name":"demo"}],"total_count":3,"_info":"A page."}`)
		return
	}
	writeJSON(w, http.StatusOK, `{"sandboxes":[{"id":"a","status":"running","display_name":"demo"},{"id":"b","status":"stopped","display_name":"demo"}],"next_page_cursor":"c1","total_count":3,"_info":"A page."}`)
}

func TestListPagesOnDemand(t *testing.T) {
	client, log := sandboxClient(t, listPages)

	for item, err := range client.Sandboxes.List(context.Background(), sandbox.ListSandboxesOptions{}) {
		if err != nil || item.ID() != "a" {
			t.Fatalf("item = %v, err = %v", item, err)
		}
		break
	}
	if len(log.all()) != 1 {
		t.Fatalf("requests after a break = %v, want one page", log.lines())
	}

	var ids []string
	for item, err := range client.Sandboxes.List(context.Background(), sandbox.ListSandboxesOptions{}) {
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, item.ID())
	}

	requests := log.all()
	if !slices.Equal(ids, []string{"a", "b", "c"}) || len(requests) != 3 || requests[2].query != "page_cursor=c1" {
		t.Fatalf("ids = %v, requests = %v", ids, log.lines())
	}
}

func TestListSendsTypedFilterOrderAndLimit(t *testing.T) {
	client, log := sandboxClient(t, listPages)

	for _, err := range client.Sandboxes.List(context.Background(), sandbox.ListSandboxesOptions{
		DisplayName: "x", Status: sandbox.SandboxStatusRunning, OrderBy: sandbox.SandboxOrderIDDesc, Limit: 10,
	}) {
		if err != nil {
			t.Fatal(err)
		}
		break
	}

	query, err := url.ParseQuery(log.all()[0].query)
	if err != nil {
		t.Fatal(err)
	}
	if query.Get("filter") != "display_name=x,status=running" || query.Get("order_by") != "id desc" || query.Get("limit") != "10" {
		t.Fatalf("query = %v", query)
	}
}

func TestListPageReturnsTotalCountAndCursor(t *testing.T) {
	client, _ := sandboxClient(t, listPages)

	page, err := client.Sandboxes.ListPage(context.Background(), sandbox.ListSandboxesOptions{}, "")

	if err != nil || len(page.Items) != 2 || page.NextPageCursor != "c1" || page.TotalCount != 3 || page.Items[0].Info().ETag != "ea" {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
}

func TestListErrorEndsTheIteration(t *testing.T) {
	client, _ := sandboxClient(t, serveError(http.StatusForbidden, "", errorEnvelope("permission_denied", "")))

	var errs int
	for _, err := range client.Sandboxes.List(context.Background(), sandbox.ListSandboxesOptions{}) {
		if err == nil {
			t.Fatal("expected an error item")
		}
		errs++
	}

	if errs != 1 {
		t.Fatalf("errors = %d, want 1", errs)
	}
}

func TestListFilterValueWithACommaIsRefusedBeforeTheRequest(t *testing.T) {
	client, log := sandboxClient(t, listPages)

	var gotErr error
	for _, err := range client.Sandboxes.List(context.Background(), sandbox.ListSandboxesOptions{DisplayName: "a,b"}) {
		gotErr = err
	}

	if gotErr == nil || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", gotErr, log.lines())
	}
}

func TestGetByDisplayNameReturnsTheCompleteSandbox(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v0/sandboxes":
			writeJSON(w, http.StatusOK, `{"sandboxes":[{"id":"sbx1","status":"running","display_name":"demo"}],"total_count":1,"_info":"A page."}`)
		case r.Method == http.MethodGet:
			writeJSON(w, http.StatusOK, `{"id":"sbx1","status":"running","etag":"e1","display_name":"demo","labels":{"team":"sdk"},"_info":"A sandbox."}`)
		default:
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e2"))
		}
	}, sandbox.WithClientConcurrencyChecks())

	found, err := client.Sandboxes.GetByDisplayName(context.Background(), "demo")
	if err != nil {
		t.Fatal(err)
	}
	info := found.Info()
	updateErr := found.Update(context.Background(), sandbox.SandboxPatch{DisplayName: "renamed"})

	requests := log.all()
	query, errQuery := url.ParseQuery(requests[0].query)
	if errQuery != nil || query.Get("filter") != "display_name=demo" ||
		!slices.Equal(log.lines(), []string{"GET /v0/sandboxes", "GET /v0/sandboxes/sbx1", "PATCH /v0/sandboxes/sbx1"}) {
		t.Fatalf("requests = %v, list query = %q", log.lines(), requests[0].query)
	}
	if info.ETag != "e1" || info.Labels["team"] != "sdk" || updateErr != nil || requests[2].header.Get("If-Match") != `"e1"` {
		t.Fatalf("info = %+v, update error = %v, If-Match = %q", info, updateErr, requests[2].header.Get("If-Match"))
	}
}

func TestGetByDisplayNameWithoutAMatchIsNotFound(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"sandboxes":[],"total_count":0,"_info":"A page."}`)
	})

	_, err := client.Sandboxes.GetByDisplayName(context.Background(), "demo")

	if !errors.Is(err, sandbox.ErrNotFound) || !slices.Equal(log.lines(), []string{"GET /v0/sandboxes"}) {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestGetByDisplayNameWithSeveralMatchesNamesTheirIDs(t *testing.T) {
	client, log := sandboxClient(t, demoPages)

	_, err := client.Sandboxes.GetByDisplayName(context.Background(), "demo")

	if !errors.Is(err, sandbox.ErrDisplayNameNotUnique) || !strings.Contains(err.Error(), `"demo"`) || !strings.Contains(err.Error(), "a, b, c") ||
		!slices.Equal(log.lines(), []string{"GET /v0/sandboxes", "GET /v0/sandboxes"}) {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestGetByDisplayNameWithoutADisplayNameIsRefusedBeforeTheRequest(t *testing.T) {
	client, log := sandboxClient(t, listPages)

	_, err := client.Sandboxes.GetByDisplayName(context.Background(), "")

	if err == nil || len(log.all()) != 0 {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestGetByDisplayNameKeepsOnlyTheExactDisplayName(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/sandboxes" {
			writeJSON(w, http.StatusOK, `{"sandboxes":[{"id":"sbx2","status":"running","display_name":"demo-2"},`+
				`{"id":"sbx1","status":"running","display_name":"demo"},{"id":"sbx3","status":"running","display_name":"Demo"}],"total_count":3,"_info":"A page."}`)
			return
		}
		writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
	})

	found, err := client.Sandboxes.GetByDisplayName(context.Background(), "demo")

	if err != nil || found.ID() != "sbx1" || !slices.Equal(log.lines(), []string{"GET /v0/sandboxes", "GET /v0/sandboxes/sbx1"}) {
		t.Fatalf("found = %v, error = %v, requests = %v", found, err, log.lines())
	}
}

func TestGetByDisplayNameWithOnlyOtherDisplayNamesIsNotFound(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"sandboxes":[{"id":"sbx2","status":"running","display_name":"demo-2"}],"total_count":1,"_info":"A page."}`)
	})

	_, err := client.Sandboxes.GetByDisplayName(context.Background(), "demo")

	if !errors.Is(err, sandbox.ErrNotFound) || !slices.Equal(log.lines(), []string{"GET /v0/sandboxes"}) {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestGetByDisplayNameOfASandboxGoneBeforeTheReadIsNotFound(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/sandboxes" {
			writeJSON(w, http.StatusOK, `{"sandboxes":[{"id":"sbx1","status":"running","display_name":"demo"}],"total_count":1,"_info":"A page."}`)
			return
		}
		serveError(http.StatusNotFound, "", errorEnvelope("not_found", ""))(w, r)
	})

	_, err := client.Sandboxes.GetByDisplayName(context.Background(), "demo")

	if !errors.Is(err, sandbox.ErrNotFound) || !slices.Equal(log.lines(), []string{"GET /v0/sandboxes", "GET /v0/sandboxes/sbx1"}) {
		t.Fatalf("error = %v, requests = %v", err, log.lines())
	}
}

func TestListReportsTheBindingsOfEachSandbox(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"sandboxes":[{"id":"a","status":"running","bindings":`+bindingsJSON+`},{"id":"b","status":"running"}],"total_count":2,"_info":"A page."}`)
	})
	page, err := client.Sandboxes.ListPage(context.Background(), sandbox.ListSandboxesOptions{}, "")
	if err != nil {
		t.Fatal(err)
	}

	if len(page.Items) != 2 || !reflect.DeepEqual(page.Items[0].Info().Bindings, reportedBindings) || !reflect.DeepEqual(page.Items[1].Info().Bindings, sandbox.SandboxBindings{}) {
		t.Fatalf("items = %v, want a with the reported bindings and b with none", page.Items)
	}
}
