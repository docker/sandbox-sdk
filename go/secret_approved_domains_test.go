package sandbox_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const approvedDomainsFeaturesJSON = `{"etag":"rev-1","actions":{"feature.get":{"served":true},` +
	`"secretapproveddomain.get":{"served":true},"secretapproveddomain.replace":{"served":true}},"_info":"Features of this deployment."}`

const approvedDomainsPath = "/v0/secrets/sec1/approved-domains"

func approvedDomainsJSON(t *testing.T, etag string, domains ...string) string {
	t.Helper()
	if domains == nil {
		domains = []string{}
	}
	encoded, err := json.Marshal(domains)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`{"domains":%s,"etag":%q,"_info":"The approved domains of the secret."}`, encoded, etag)
}

func sentDomains(t *testing.T, body string) []string {
	t.Helper()
	var sent struct {
		Domains []string `json:"domains"`
	}
	if err := json.Unmarshal([]byte(body), &sent); err != nil {
		t.Fatal(err)
	}
	return sent.Domains
}

func TestSecretsApprovedDomainsReadsTheSetAndItsETag(t *testing.T) {
	client, log := secretsClient(t, approvedDomainsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, approvedDomainsJSON(t, "d1", "a.example.com", "b.example.com"))
	})
	approved, err := client.Secrets.ApprovedDomains(context.Background(), "sec1")
	if err != nil {
		t.Fatal(err)
	}
	got := log.all()[0]
	if got.method != http.MethodGet || got.path != approvedDomainsPath || got.header.Get("If-Match") != "" || got.header.Get("Idempotency-Key") != "" {
		t.Fatalf("request = %+v", got)
	}
	if !slices.Equal(approved.Domains, []string{"a.example.com", "b.example.com"}) || approved.ETag != "d1" {
		t.Fatalf("approved = %+v", approved)
	}
}

func TestSecretsApprovedDomainsTakesTheETagHeaderWhenTheBodyHasNone(t *testing.T) {
	client, _ := secretsClient(t, approvedDomainsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"d1"`)
		writeJSON(w, http.StatusOK, approvedDomainsJSON(t, ""))
	})
	approved, err := client.Secrets.ApprovedDomains(context.Background(), "sec1")
	if err != nil {
		t.Fatal(err)
	}
	if approved.ETag != "d1" {
		t.Fatalf("ETag = %q", approved.ETag)
	}
}

func TestSecretsReplaceApprovedDomainsSendsTheWholeSetWithoutIfMatchEvenUnderConcurrencyChecks(t *testing.T) {
	client, log := secretsClient(t, approvedDomainsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, approvedDomainsJSON(t, "d2", "a.example.com"))
	}, sandbox.WithClientConcurrencyChecks())
	replaced, err := client.Secrets.ReplaceApprovedDomains(context.Background(), "sec1", []string{"a.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	got := log.all()[0]
	if got.method != http.MethodPut || got.path != approvedDomainsPath || got.header.Get("If-Match") != "" || got.header.Get("Idempotency-Key") != "" {
		t.Fatalf("request = %+v", got)
	}
	if sent := sentDomains(t, got.body); !slices.Equal(sent, []string{"a.example.com"}) {
		t.Fatalf("sent domains = %v", sent)
	}
	if !slices.Equal(replaced.Domains, []string{"a.example.com"}) || replaced.ETag != "d2" {
		t.Fatalf("replaced = %+v", replaced)
	}
}

func TestSecretsReplaceApprovedDomainsWithoutDomainsSendsAnEmptySet(t *testing.T) {
	client, log := secretsClient(t, approvedDomainsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, approvedDomainsJSON(t, "d0"))
	})
	if _, err := client.Secrets.ReplaceApprovedDomains(context.Background(), "sec1", nil); err != nil {
		t.Fatal(err)
	}
	if body := log.all()[0].body; body != `{"domains":[]}` {
		t.Fatalf("body = %s", body)
	}
}

func TestSecretsReplaceApprovedDomainsWithAnEmptySliceSendsAnEmptySet(t *testing.T) {
	client, log := secretsClient(t, approvedDomainsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, approvedDomainsJSON(t, "d0"))
	})
	if _, err := client.Secrets.ReplaceApprovedDomains(context.Background(), "sec1", []string{}); err != nil {
		t.Fatal(err)
	}
	if body := log.all()[0].body; body != `{"domains":[]}` {
		t.Fatalf("body = %s", body)
	}
}

func TestSecretsApproveDomainsReplacesTheSortedUnionUnderIfMatchOfTheRead(t *testing.T) {
	client, log := secretsClient(t, approvedDomainsFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, approvedDomainsJSON(t, "d1", "c.example.com"))
			return
		}
		writeJSON(w, http.StatusOK, approvedDomainsJSON(t, "d2", "a.example.com", "b.example.com", "c.example.com"))
	})
	approved, err := client.Secrets.ApproveDomains(context.Background(), "sec1", "b.example.com", "a.example.com", "c.example.com", "b.example.com")
	if err != nil {
		t.Fatal(err)
	}
	requests := log.all()
	if lines := log.lines(); !slices.Equal(lines, []string{"GET " + approvedDomainsPath, "PUT " + approvedDomainsPath}) {
		t.Fatalf("requests = %v", lines)
	}
	if put := requests[1]; put.header.Get("If-Match") != `"d1"` || put.header.Get("Idempotency-Key") != "" {
		t.Fatalf("replace = %+v, want If-Match of the read's ETag", put)
	}
	if sent := sentDomains(t, requests[1].body); !slices.Equal(sent, []string{"a.example.com", "b.example.com", "c.example.com"}) {
		t.Fatalf("sent domains = %v", sent)
	}
	if approved.ETag != "d2" || len(approved.Domains) != 3 {
		t.Fatalf("approved = %+v", approved)
	}
}

func TestSecretsApproveDomainsReadsAgainAndRetriesAfterAStaleETag(t *testing.T) {
	var reads, writes atomic.Int32
	client, log := secretsClient(t, approvedDomainsFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, approvedDomainsJSON(t, fmt.Sprintf("d%d", reads.Add(1))))
			return
		}
		if writes.Add(1) == 1 {
			writeJSON(w, http.StatusPreconditionFailed, errorEnvelope("failed_precondition", ""))
			return
		}
		writeJSON(w, http.StatusOK, approvedDomainsJSON(t, "d3", "a.example.com"))
	})
	approved, err := client.Secrets.ApproveDomains(context.Background(), "sec1", "a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	requests := log.all()
	if len(requests) != 4 || requests[2].method != http.MethodGet || requests[3].header.Get("If-Match") != `"d2"` {
		t.Fatalf("requests = %v, want a second read and a replace under its ETag", log.lines())
	}
	if approved.ETag != "d3" {
		t.Fatalf("approved = %+v", approved)
	}
}

func TestSecretsApproveDomainsGivesUpAfterThreeStaleAttempts(t *testing.T) {
	client, log := secretsClient(t, approvedDomainsFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, approvedDomainsJSON(t, "d1"))
			return
		}
		writeJSON(w, http.StatusPreconditionFailed, errorEnvelope("failed_precondition", ""))
	})
	_, err := client.Secrets.ApproveDomains(context.Background(), "sec1", "a.example.com")
	if !errors.Is(err, sandbox.ErrFailedPrecondition) {
		t.Fatalf("err = %v", err)
	}
	if n := len(log.all()); n != 6 {
		t.Fatalf("requests = %v, want 3 reads and 3 replaces", log.lines())
	}
}

func TestSecretsApproveDomainsWritesNothingWhenEveryDomainIsApproved(t *testing.T) {
	client, log := secretsClient(t, approvedDomainsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, approvedDomainsJSON(t, "d1", "a.example.com", "b.example.com"))
	})
	approved, err := client.Secrets.ApproveDomains(context.Background(), "sec1", "b.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if lines := log.lines(); !slices.Equal(lines, []string{"GET " + approvedDomainsPath}) {
		t.Fatalf("requests = %v, want the read only", lines)
	}
	if !slices.Equal(approved.Domains, []string{"a.example.com", "b.example.com"}) || approved.ETag != "d1" {
		t.Fatalf("approved = %+v", approved)
	}
}

func TestSecretsApproveDomainsRefusesToReplaceASetReadWithoutAnETag(t *testing.T) {
	client, log := secretsClient(t, approvedDomainsFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, approvedDomainsJSON(t, ""))
	})
	_, err := client.Secrets.ApproveDomains(context.Background(), "sec1", "a.example.com")
	if err == nil || !strings.Contains(err.Error(), "without an ETag") || len(log.all()) != 1 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func approvedDomainsCalls(client *sandbox.Client) map[string]func(context.Context) error {
	return map[string]func(context.Context) error{
		"read": func(ctx context.Context) error {
			_, err := client.Secrets.ApprovedDomains(ctx, "sec1")
			return err
		},
		"replace": func(ctx context.Context) error {
			_, err := client.Secrets.ReplaceApprovedDomains(ctx, "sec1", []string{"a.example.com"})
			return err
		},
		"approve": func(ctx context.Context) error {
			_, err := client.Secrets.ApproveDomains(ctx, "sec1", "a.example.com")
			return err
		},
	}
}

func TestApprovedDomainsCallsAreRefusedBeforeAnyRequestWhereTheDeploymentDoesNotServeThem(t *testing.T) {
	client, log := secretsClient(t, `{"etag":"r","actions":{"feature.get":{"served":true},`+
		`"secretapproveddomain.get":{"served":false},"secretapproveddomain.replace":{"served":false}},"_info":"Features."}`,
		serveJSON(http.StatusOK, `{"domains":[],"etag":"d1","_info":"The approved domains of the secret."}`))
	for name, call := range approvedDomainsCalls(client) {
		if err := call(context.Background()); !errors.Is(err, sandbox.ErrNotSupported) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if n := len(log.all()); n != 0 {
		t.Fatalf("requests = %v", log.lines())
	}
}

func TestApprovedDomainsOfACustomSecretAreRefusedWithErrUnsupported(t *testing.T) {
	client, _ := secretsClient(t, approvedDomainsFeaturesJSON, serveError(http.StatusBadRequest, "", errorEnvelope("unsupported", "")))
	for name, call := range approvedDomainsCalls(client) {
		if err := call(context.Background()); !errors.Is(err, sandbox.ErrUnsupported) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
