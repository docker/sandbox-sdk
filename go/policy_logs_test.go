package sandbox_test

import (
	"context"
	"errors"
	"iter"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const fullPolicyLogEntryJSON = `{"resource":"github.com:443","decision":"blocked","proxy_type":"forward","rule":"deny-github","reason":"policy",` +
	`"domain":"network","sandbox_id":"sbx1","first_seen_at":"2026-12-01T10:00:00Z","last_seen_at":"2026-12-02T11:30:00.5Z","count":7}`

func policyLogPageJSON(nextPageCursor string, entries ...string) string {
	body := `{"policy_logs":[` + strings.Join(entries, ",") + `],"_info":"Policy logs."`
	if nextPageCursor != "" {
		body += `,"next_page_cursor":"` + nextPageCursor + `"`
	}
	return body + `}`
}

type policyLogCall struct {
	name   string
	path   string
	list   func(client *sandbox.Client, box *sandbox.Sandbox, opts sandbox.ListPolicyLogsOptions) ([]sandbox.PolicyLogEntry, error)
	follow func(ctx context.Context, client *sandbox.Client, box *sandbox.Sandbox, opts ...sandbox.FollowPolicyLogsOption) iter.Seq2[sandbox.PolicyLogEntry, error]
}

var policyLogCalls = []policyLogCall{
	{
		name: "Sandbox.PolicyLogs", path: "/v0/sandboxes/sbx1/policy-logs",
		list: func(_ *sandbox.Client, box *sandbox.Sandbox, opts sandbox.ListPolicyLogsOptions) ([]sandbox.PolicyLogEntry, error) {
			return box.PolicyLogs(context.Background(), opts)
		},
		follow: func(ctx context.Context, _ *sandbox.Client, box *sandbox.Sandbox, opts ...sandbox.FollowPolicyLogsOption) iter.Seq2[sandbox.PolicyLogEntry, error] {
			return box.FollowPolicyLogs(ctx, opts...)
		},
	},
	{
		name: "PoliciesClient.Logs", path: "/v0/policy-logs",
		list: func(client *sandbox.Client, _ *sandbox.Sandbox, opts sandbox.ListPolicyLogsOptions) ([]sandbox.PolicyLogEntry, error) {
			return client.Policies.Logs(context.Background(), opts)
		},
		follow: func(ctx context.Context, client *sandbox.Client, _ *sandbox.Sandbox, opts ...sandbox.FollowPolicyLogsOption) iter.Seq2[sandbox.PolicyLogEntry, error] {
			return client.Policies.FollowLogs(ctx, opts...)
		},
	},
}

func policyLogQueryOf(t *testing.T, request loggedRequest) url.Values {
	t.Helper()
	query, err := url.ParseQuery(request.query)
	if err != nil {
		t.Fatal(err)
	}
	return query
}

func serveAnEmptyPolicyLog(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, policyLogPageJSON(""))
}

func TestPolicyLogReadsSendEveryFilterInUTCAndThePageSize(t *testing.T) {
	paris := time.FixedZone("UTC+2", 2*60*60)
	opts := sandbox.ListPolicyLogsOptions{
		Domain:           sandbox.PolicyLogEntryDomainNetwork,
		LastSeenAtFrom:   time.Date(2026, 12, 1, 12, 0, 0, 0, paris),
		LastSeenAtBefore: time.Date(2026, 12, 2, 12, 30, 0, 500_000_000, paris),
	}
	wantFilter := "domain=network,last_seen_at>=2026-12-01T10:00:00Z,last_seen_at<2026-12-02T10:30:00.5Z"

	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			client, box, log := policyClient(t, networkPolicyFeaturesJSON, serveAnEmptyPolicyLog)

			if _, err := call.list(client, box, opts); err != nil {
				t.Fatal(err)
			}

			requests := requestsAfterTheSandboxRead(log)
			if len(requests) != 1 {
				t.Fatalf("requests = %v", requests)
			}
			if query := policyLogQueryOf(t, requests[0]); !reflect.DeepEqual(query, url.Values{"filter": {wantFilter}, "limit": {"100"}}) {
				t.Fatalf("query = %v", query)
			}
		})
	}
}

func TestPolicyLogReadsSendOnlyTheFilterTermOfTheOptionThatIsSet(t *testing.T) {
	from := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	before := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	cases := map[string]struct {
		opts       sandbox.ListPolicyLogsOptions
		wantFilter string
	}{
		"domain":           {sandbox.ListPolicyLogsOptions{Domain: sandbox.PolicyLogEntryDomainNetwork}, "domain=network"},
		"lastSeenAtFrom":   {sandbox.ListPolicyLogsOptions{LastSeenAtFrom: from}, "last_seen_at>=2026-12-01T10:00:00Z"},
		"lastSeenAtBefore": {sandbox.ListPolicyLogsOptions{LastSeenAtBefore: before}, "last_seen_at<2026-12-02T10:00:00Z"},
	}

	for _, call := range policyLogCalls {
		for name, c := range cases {
			t.Run(call.name+"/"+name, func(t *testing.T) {
				client, box, log := policyClient(t, networkPolicyFeaturesJSON, serveAnEmptyPolicyLog)

				if _, err := call.list(client, box, c.opts); err != nil {
					t.Fatal(err)
				}

				query := policyLogQueryOf(t, requestsAfterTheSandboxRead(log)[0])
				if !reflect.DeepEqual(query, url.Values{"filter": {c.wantFilter}, "limit": {"100"}}) {
					t.Fatalf("query = %v", query)
				}
			})
		}
	}
}

func TestPolicyLogReadsPercentEncodeTheComparisonOperatorsOfTheFilterOnTheWire(t *testing.T) {
	opts := sandbox.ListPolicyLogsOptions{
		LastSeenAtFrom:   time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		LastSeenAtBefore: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC),
	}

	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			client, box, log := policyClient(t, networkPolicyFeaturesJSON, serveAnEmptyPolicyLog)

			if _, err := call.list(client, box, opts); err != nil {
				t.Fatal(err)
			}

			want := "filter=last_seen_at%3E%3D2026-12-01T10%3A00%3A00Z%2Clast_seen_at%3C2026-12-02T10%3A00%3A00Z&limit=100"
			if got := requestsAfterTheSandboxRead(log)[0].query; got != want {
				t.Fatalf("raw query = %q, want %q", got, want)
			}
		})
	}
}

func TestPolicyLogReadsRefuseADomainWithAComma(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			client, box, log := policyClient(t, networkPolicyFeaturesJSON, serveAnEmptyPolicyLog)

			_, err := call.list(client, box, sandbox.ListPolicyLogsOptions{Domain: "network,unspecified"})

			if err == nil || !strings.Contains(err.Error(), "comma") || len(requestsAfterTheSandboxRead(log)) != 0 {
				t.Fatalf("err = %v, requests = %v", err, requestsAfterTheSandboxRead(log))
			}
		})
	}
}

func TestPolicyLogReadsSendNoFilterForZeroOptions(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			client, box, log := policyClient(t, networkPolicyFeaturesJSON, serveAnEmptyPolicyLog)

			if _, err := call.list(client, box, sandbox.ListPolicyLogsOptions{}); err != nil {
				t.Fatal(err)
			}

			if request := requestsAfterTheSandboxRead(log)[0]; request.query != "limit=100" {
				t.Fatalf("query = %q", request.query)
			}
		})
	}
}

func TestPolicyLogReadsReachTheirOwnCollection(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			client, box, log := policyClient(t, networkPolicyFeaturesJSON, serveAnEmptyPolicyLog)

			if _, err := call.list(client, box, sandbox.ListPolicyLogsOptions{}); err != nil {
				t.Fatal(err)
			}

			request := requestsAfterTheSandboxRead(log)[0]
			if request.method != http.MethodGet || request.path != call.path {
				t.Fatalf("request = %v", request)
			}
		})
	}
}

func TestPolicyLogReadsWalkEveryPageKeepingTheFilter(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			client, box, log := policyClient(t, networkPolicyFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Query().Get("page_cursor") {
				case "":
					writeJSON(w, http.StatusOK, policyLogPageJSON("c2", `{"resource":"a.example","decision":"allowed","domain":"network"}`))
				case "c2":
					writeJSON(w, http.StatusOK, policyLogPageJSON("c3", `{"resource":"b.example","decision":"blocked","domain":"network"}`))
				case "c3":
					writeJSON(w, http.StatusOK, policyLogPageJSON("", `{"resource":"c.example","decision":"blocked","domain":"network"}`))
				default:
					t.Errorf("unexpected cursor %q", r.URL.Query().Get("page_cursor"))
				}
			})

			entries, err := call.list(client, box, sandbox.ListPolicyLogsOptions{Domain: sandbox.PolicyLogEntryDomainNetwork})

			if err != nil || len(entries) != 3 || entries[0].Resource != "a.example" || entries[1].Resource != "b.example" || entries[2].Resource != "c.example" {
				t.Fatalf("entries = %+v, err = %v", entries, err)
			}
			requests := requestsAfterTheSandboxRead(log)
			if len(requests) != 3 {
				t.Fatalf("requests = %v", requests)
			}
			for i, cursor := range []string{"", "c2", "c3"} {
				want := url.Values{"filter": {"domain=network"}, "limit": {"100"}}
				if cursor != "" {
					want.Set("page_cursor", cursor)
				}
				if got := policyLogQueryOf(t, requests[i]); !reflect.DeepEqual(got, want) {
					t.Fatalf("query %d = %v, want %v", i, got, want)
				}
			}
		})
	}
}

func TestPolicyLogReadsReturnAnEmptyLogAsNoEntries(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			client, box, _ := policyClient(t, networkPolicyFeaturesJSON, serveAnEmptyPolicyLog)

			entries, err := call.list(client, box, sandbox.ListPolicyLogsOptions{})

			if err != nil || len(entries) != 0 {
				t.Fatalf("entries = %+v, err = %v", entries, err)
			}
		})
	}
}

func TestPolicyLogEntriesDecodeEveryFieldAndAnAbsentCountAsZero(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			client, box, _ := policyClient(t, networkPolicyFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
				writeJSON(w, http.StatusOK, policyLogPageJSON("", fullPolicyLogEntryJSON,
					`{"resource":"example.org:80","decision":"allowed","domain":"network"}`))
			})

			entries, err := call.list(client, box, sandbox.ListPolicyLogsOptions{})

			want := []sandbox.PolicyLogEntry{
				{
					Resource: "github.com:443", Decision: sandbox.PolicyLogEntryDecisionBlocked, ProxyType: "forward", Rule: "deny-github", Reason: "policy",
					Domain: sandbox.PolicyLogEntryDomainNetwork, SandboxID: "sbx1",
					FirstSeenAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), LastSeenAt: time.Date(2026, 12, 2, 11, 30, 0, 500_000_000, time.UTC), Count: 7,
				},
				{Resource: "example.org:80", Decision: sandbox.PolicyLogEntryDecisionAllowed, Domain: sandbox.PolicyLogEntryDomainNetwork},
			}
			if err != nil || !reflect.DeepEqual(entries, want) {
				t.Fatalf("entries = %+v, err = %v", entries, err)
			}
		})
	}
}

func TestPolicyLogsOfADeletedSandboxMatchErrNotFound(t *testing.T) {
	_, box, _ := policyClient(t, networkPolicyFeaturesJSON, serveError(http.StatusNotFound, "", errorEnvelope("not_found", "")))

	_, errList := box.PolicyLogs(context.Background(), sandbox.ListPolicyLogsOptions{})
	_, errFollow := firstOf(box.FollowPolicyLogs(context.Background()))

	if !errors.Is(errList, sandbox.ErrNotFound) || !errors.Is(errFollow, sandbox.ErrNotFound) {
		t.Fatalf("list err = %v, follow err = %v", errList, errFollow)
	}
}

func TestPolicyLogCallsAreRefusedWhereTheirActionIsNotServed(t *testing.T) {
	for _, call := range policyLogCalls {
		action := map[string]string{
			"Sandbox.PolicyLogs":  "networkpolicy.list_sandbox_policy_logs",
			"PoliciesClient.Logs": "networkpolicy.list_policy_logs",
		}[call.name]
		calls := map[string]func(client *sandbox.Client, box *sandbox.Sandbox) error{
			"list": func(client *sandbox.Client, box *sandbox.Sandbox) error {
				_, err := call.list(client, box, sandbox.ListPolicyLogsOptions{})
				return err
			},
			"follow": func(client *sandbox.Client, box *sandbox.Sandbox) error {
				_, err := firstOf(call.follow(context.Background(), client, box))
				return err
			},
		}
		for kind, run := range calls {
			t.Run(call.name+"/"+kind, func(t *testing.T) {
				client, box, log := policyClient(t, featuresWithout(action), serveAnEmptyPolicyLog)

				err := run(client, box)

				if !errors.Is(err, sandbox.ErrNotSupported) || !strings.Contains(err.Error(), action) {
					t.Fatalf("err = %v", err)
				}
				if requests := requestsAfterTheSandboxRead(log); len(requests) != 0 {
					t.Fatalf("requests = %v", requests)
				}
			})
		}
	}
}
