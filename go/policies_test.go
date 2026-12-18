package sandbox_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const policiesFeaturesJSON = `{"etag":"rev-1","actions":{` +
	`"feature.get":{"served":true},` +
	`"policy.create":{"served":true},"policy.get":{"served":true},"policy.list":{"served":true},` +
	`"policy.update":{"served":true},"policy.delete":{"served":true}},"_info":"Features of this deployment."}`

const (
	ruleAllowGitHub = `{"id":"r1","display_name":"github","decision":"allow","actions":["connect_tcp"],"targets":["github.com"],"excluded_targets":["gist.github.com"],` +
		`"http_targets":[{"host":"api.github.com","port":443,"path":"/repos/*","query_parameters":[{"name":"per_page","value_pattern":"*"}]}]}`
	ruleDenyExample = `{"id":"r2","decision":"deny","actions":["connect_tcp","connect_udp"],"targets":["example.com"]}`
)

func policyJSON(id, displayName, etag string, rules ...string) string {
	return fmt.Sprintf(`{"id":%q,"display_name":%q,"description":"what it is for","applies_to":"attached_sandboxes","enabled":true,"managed_by":"owner",`+
		`"built_in":false,"approval":"persistent","rules":[%s],"created_at":"2026-12-01T10:00:00Z","updated_at":"2026-12-02T11:00:00Z","etag":%q,"_info":"A policy."}`,
		id, displayName, strings.Join(rules, ","), etag)
}

func policiesClient(t *testing.T, features string, handler http.HandlerFunc, opts ...sandbox.CloudOption) (*sandbox.Client, *requestLog) {
	t.Helper()
	api, log := newSandboxAPIWithFeatures(t, features, handler)
	return newClient(t, api, withToken("t"), opts...), log
}

func servePolicy(etag string, rules ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPost:
			writeJSON(w, http.StatusCreated, policyJSON("pol1", "ci-egress", etag, rules...))
		default:
			writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", etag, rules...))
		}
	}
}

// serveReadThenPatch answers the read with readETag and rules, and the patch with the list the patch sent, under patchedETag.
func serveReadThenPatch(readETag, patchedETag string, rules ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", readETag, rules...))
			return
		}
		writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", patchedETag))
	}
}

func allowRule(targets ...string) sandbox.PolicyRuleWrite {
	return sandbox.PolicyRuleWrite{
		Decision: sandbox.PolicyRuleDecisionAllow,
		Actions:  []sandbox.PolicyAction{sandbox.PolicyActionConnectTCP},
		Targets:  targets,
	}
}

func requestsWithMethod(log *requestLog, method string) []loggedRequest {
	var matching []loggedRequest
	for _, r := range log.all() {
		if r.method == method {
			matching = append(matching, r)
		}
	}
	return matching
}

func TestPoliciesCreateSendsOnlyTheDisplayNameByDefault(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, servePolicy("e1"))

	policy, err := client.Policies.Create(context.Background(), "ci-egress")
	if err != nil {
		t.Fatal(err)
	}

	got := lastRequest(log)
	if got.method != http.MethodPost || got.path != "/v0/policies" || got.header.Get("Idempotency-Key") != "" || got.header.Get("If-Match") != "" ||
		!reflect.DeepEqual(decodeBody(t, got.body), map[string]any{"display_name": "ci-egress"}) {
		t.Fatalf("request = %+v", got)
	}
	if policy.ID() != "pol1" || policy.DisplayName() != "ci-egress" || policy.String() != `pol1 "ci-egress"` {
		t.Fatalf("policy = %v", policy)
	}
}

func TestPoliciesCreateSendsEachOptionsField(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, servePolicy("e1"))

	_, err := client.Policies.Create(context.Background(), "ci-egress",
		sandbox.WithPolicyDescription("what CI may reach"),
		sandbox.WithPolicyAppliesTo(sandbox.PolicyAppliesToAllSandboxes),
		sandbox.WithPolicyApproval(sandbox.PolicyApprovalPersistent),
		sandbox.WithPolicyRules(
			allowRule("github.com"),
			sandbox.PolicyRuleWrite{
				ID: "keep", DisplayName: "web", Decision: sandbox.PolicyRuleDecisionDeny,
				Actions: []sandbox.PolicyAction{sandbox.PolicyActionHTTPGet, sandbox.PolicyActionHTTPPost},
				HTTPTargets: []sandbox.PolicyHTTPTarget{
					{Host: "a.example.com"},
					{Host: "b.example.com", Port: 8443, Path: "/v1/*", QueryParameters: []sandbox.PolicyHTTPQueryParameter{{Name: "q", ValuePattern: "x*"}}},
				},
			},
		),
	)
	if err != nil {
		t.Fatal(err)
	}

	want := decodeBody(t, `{"display_name":"ci-egress","description":"what CI may reach","applies_to":"all_sandboxes","approval":"persistent","rules":[`+
		`{"decision":"allow","actions":["connect_tcp"],"targets":["github.com"]},`+
		`{"id":"keep","display_name":"web","decision":"deny","actions":["http_get","http_post"],"http_targets":[`+
		`{"host":"a.example.com"},{"host":"b.example.com","port":8443,"path":"/v1/*","query_parameters":[{"name":"q","value_pattern":"x*"}]}]}]}`)
	if got := decodeBody(t, lastRequest(log).body); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
}

func TestPoliciesCreateRefusesAnEmptyDisplayNameBeforeAnyRequest(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, servePolicy("e1"))

	if _, err := client.Policies.Create(context.Background(), ""); err == nil || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestPoliciesCreateOfATakenDisplayNameMatchesErrNameInUse(t *testing.T) {
	client, _ := policiesClient(t, policiesFeaturesJSON, serveJSON(http.StatusConflict, errorEnvelope("already_exists", "NAME_IN_USE")))

	_, err := client.Policies.Create(context.Background(), "ci-egress")

	if !errors.Is(err, sandbox.ErrNameInUse) || !errors.Is(err, sandbox.ErrAlreadyExists) {
		t.Fatalf("err = %v", err)
	}
}

func TestPoliciesGetReadsThePolicyIntoANewHandle(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, servePolicy("e1", ruleAllowGitHub, ruleDenyExample))

	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	if got := lastRequest(log); got.method != http.MethodGet || got.path != "/v0/policies/pol1" {
		t.Fatalf("request = %+v", got)
	}
	want := sandbox.PolicyInfo{
		ID: "pol1", ETag: "e1", DisplayName: "ci-egress", Description: "what it is for",
		AppliesTo: sandbox.PolicyAppliesToAttachedSandboxes, Enabled: true, ManagedBy: sandbox.PolicyManagedByOwner,
		Approval:  sandbox.PolicyApprovalPersistent,
		CreatedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), UpdatedAt: time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC),
		Rules: []sandbox.PolicyRule{
			{
				ID: "r1", DisplayName: "github", Decision: sandbox.PolicyRuleDecisionAllow,
				Actions: []sandbox.PolicyAction{sandbox.PolicyActionConnectTCP}, Targets: []string{"github.com"}, ExcludedTargets: []string{"gist.github.com"},
				HTTPTargets: []sandbox.PolicyHTTPTarget{{
					Host: "api.github.com", Port: 443, Path: "/repos/*",
					QueryParameters: []sandbox.PolicyHTTPQueryParameter{{Name: "per_page", ValuePattern: "*"}},
				}},
			},
			{
				ID: "r2", Decision: sandbox.PolicyRuleDecisionDeny,
				Actions: []sandbox.PolicyAction{sandbox.PolicyActionConnectTCP, sandbox.PolicyActionConnectUDP}, Targets: []string{"example.com"},
			},
		},
	}
	if got := policy.Info(); !reflect.DeepEqual(got, want) {
		t.Fatalf("info = %+v, want %+v", got, want)
	}
}

func TestPoliciesListDecodesEveryFieldOfEachPolicy(t *testing.T) {
	client, _ := policiesClient(t, policiesFeaturesJSON, serveJSON(http.StatusOK,
		`{"policies":[`+policyJSON("pol1", "a", "e1", ruleAllowGitHub)+`],"total_count":1,"_info":"Policies."}`))
	want := sandbox.PolicyInfo{
		ID: "pol1", ETag: "e1", DisplayName: "a", Description: "what it is for",
		AppliesTo: sandbox.PolicyAppliesToAttachedSandboxes, Enabled: true, ManagedBy: sandbox.PolicyManagedByOwner,
		Approval:  sandbox.PolicyApprovalPersistent,
		CreatedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), UpdatedAt: time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC),
		Rules: []sandbox.PolicyRule{{
			ID: "r1", DisplayName: "github", Decision: sandbox.PolicyRuleDecisionAllow,
			Actions: []sandbox.PolicyAction{sandbox.PolicyActionConnectTCP}, Targets: []string{"github.com"}, ExcludedTargets: []string{"gist.github.com"},
			HTTPTargets: []sandbox.PolicyHTTPTarget{{
				Host: "api.github.com", Port: 443, Path: "/repos/*",
				QueryParameters: []sandbox.PolicyHTTPQueryParameter{{Name: "per_page", ValuePattern: "*"}},
			}},
		}},
	}

	var infos []sandbox.PolicyInfo
	for policy, err := range client.Policies.List(context.Background(), sandbox.ListPoliciesOptions{}) {
		if err != nil {
			t.Fatal(err)
		}
		infos = append(infos, policy.Info())
	}

	if !reflect.DeepEqual(infos, []sandbox.PolicyInfo{want}) {
		t.Fatalf("infos = %+v, want %+v", infos, want)
	}
}

func TestPolicyInfoIsACopyTheCallerCannotUseToChangeTheHandle(t *testing.T) {
	client, _ := policiesClient(t, policiesFeaturesJSON, servePolicy("e1", ruleAllowGitHub))
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	info := policy.Info()
	info.Rules[0].Targets[0] = "changed.example.com"
	info.Rules[0].HTTPTargets[0].QueryParameters[0].Name = "changed"

	if got := policy.Info().Rules[0]; got.Targets[0] != "github.com" || got.HTTPTargets[0].QueryParameters[0].Name != "per_page" {
		t.Fatalf("rule = %+v", got)
	}
}

func TestPoliciesGetOfAPolicyWithoutAnETagInTheBodyReadsTheHeader(t *testing.T) {
	client, _ := policiesClient(t, policiesFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"from-header"`)
		writeJSON(w, http.StatusOK, strings.Replace(policyJSON("pol1", "ci-egress", "x"), `"etag":"x",`, "", 1))
	})

	policy, err := client.Policies.Get(context.Background(), "pol1")

	if err != nil || policy.Info().ETag != "from-header" {
		t.Fatalf("err = %v, ETag = %q", err, policy.Info().ETag)
	}
}

func TestZeroPolicyReadsAsZeroValues(t *testing.T) {
	var policy sandbox.Policy

	if policy.ID() != "" || policy.DisplayName() != "" || policy.String() != "" || policy.Info().ID != "" {
		t.Fatalf("policy = %q", policy.String())
	}
}

func TestPoliciesListSendsTheFilterAndTheOrderAndNeverALimitOrACursor(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, serveJSON(http.StatusOK,
		`{"policies":[`+policyJSON("pol1", "a", "e1")+`,`+policyJSON("pol2", "b", "e2")+`],"total_count":2,"_info":"Policies."}`))

	var ids []string
	for policy, err := range client.Policies.List(context.Background(), sandbox.ListPoliciesOptions{
		DisplayName: "ci", ManagedBy: sandbox.PolicyManagedByOwner, OrderBy: sandbox.PolicyOrderCreatedAtAsc,
	}) {
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, policy.ID())
	}

	requests := log.all()
	if len(requests) != 1 || requests[0].path != "/v0/policies" || !reflect.DeepEqual(ids, []string{"pol1", "pol2"}) {
		t.Fatalf("requests = %v, ids = %v", log.lines(), ids)
	}
	query, err := url.ParseQuery(requests[0].query)
	if err != nil {
		t.Fatal(err)
	}
	want := url.Values{"filter": {"display_name=ci,managed_by=owner"}, "order_by": {"created_at asc"}}
	if !reflect.DeepEqual(query, want) {
		t.Fatalf("query = %v, want %v", query, want)
	}
}

func TestPoliciesListWithoutOptionsSendsNoQuery(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, serveJSON(http.StatusOK, `{"policies":[],"total_count":0,"_info":"Policies."}`))

	for _, err := range client.Policies.List(context.Background(), sandbox.ListPoliciesOptions{}) {
		t.Fatal(err)
	}

	if got := lastRequest(log).query; got != "" {
		t.Fatalf("query = %q", got)
	}
}

func TestPoliciesListRefusesAFilterValueWithACommaBeforeAnyRequest(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, serveJSON(http.StatusOK, `{"policies":[],"total_count":0,"_info":"Policies."}`))

	var err error
	for _, listErr := range client.Policies.List(context.Background(), sandbox.ListPoliciesOptions{DisplayName: "a,b"}) {
		err = listErr
	}

	if err == nil || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestPolicyRefreshReplacesTheState(t *testing.T) {
	var reads atomic.Int32
	client, log := policiesClient(t, policiesFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", fmt.Sprintf("e%d", reads.Add(1))))
	})
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	if err := policy.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	if policy.Info().ETag != "e2" || len(log.all()) != 2 {
		t.Fatalf("ETag = %q, requests = %v", policy.Info().ETag, log.lines())
	}
}

func updateWith(t *testing.T, patch sandbox.PolicyPatch) (map[string]any, loggedRequest) {
	t.Helper()
	client, log := policiesClient(t, policiesFeaturesJSON, servePolicy("e1"))
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}
	if err := policy.Update(context.Background(), patch); err != nil {
		t.Fatal(err)
	}
	sent := lastRequest(log)
	if sent.method != http.MethodPatch || sent.path != "/v0/policies/pol1" || sent.header.Get("Content-Type") != "application/merge-patch+json" ||
		sent.header.Get("Idempotency-Key") != "" || sent.header.Get("If-Match") != "" {
		t.Fatalf("request = %+v", sent)
	}
	return decodeBody(t, sent.body), sent
}

func TestPolicyUpdateSendsEveryFieldThePatchSets(t *testing.T) {
	description := "new description"
	got, _ := updateWith(t, sandbox.PolicyPatch{
		DisplayName: "renamed", Description: &description, AppliesTo: sandbox.PolicyAppliesToAllSandboxes, Approval: sandbox.PolicyApprovalNone,
		Rules: []sandbox.PolicyRuleWrite{{ID: "r1", Decision: sandbox.PolicyRuleDecisionDeny, Actions: []sandbox.PolicyAction{sandbox.PolicyActionConnectTCP}, Targets: []string{"a.com"}}},
	})

	want := decodeBody(t, `{"display_name":"renamed","description":"new description","applies_to":"all_sandboxes","approval":"none",`+
		`"rules":[{"id":"r1","decision":"deny","actions":["connect_tcp"],"targets":["a.com"]}]}`)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
}

func TestPolicyUpdateSendsEachFieldAloneWithoutTheOthers(t *testing.T) {
	description := "d"
	for field, patch := range map[string]sandbox.PolicyPatch{
		"display_name": {DisplayName: "n"},
		"description":  {Description: &description},
		"applies_to":   {AppliesTo: sandbox.PolicyAppliesToAttachedSandboxes},
		"approval":     {Approval: sandbox.PolicyApprovalPersistent},
		"rules":        {Rules: []sandbox.PolicyRuleWrite{allowRule("a.com")}},
	} {
		got, _ := updateWith(t, patch)
		if len(got) != 1 || got[field] == nil {
			t.Errorf("patch of %s sent %v", field, got)
		}
	}
}

func TestPolicyUpdateSendsAnEmptyDescriptionToClearIt(t *testing.T) {
	empty := ""

	got, _ := updateWith(t, sandbox.PolicyPatch{Description: &empty})

	if !reflect.DeepEqual(got, map[string]any{"description": ""}) {
		t.Fatalf("body = %v", got)
	}
}

func TestPolicyUpdateSendsAnEmptyRulesListToRemoveAllRules(t *testing.T) {
	got, sent := updateWith(t, sandbox.PolicyPatch{Rules: []sandbox.PolicyRuleWrite{}})

	if !reflect.DeepEqual(got, map[string]any{"rules": []any{}}) {
		t.Fatalf("body = %s", sent.body)
	}
}

func TestPolicyUpdateLeavesTheRulesOutWhenThePatchHasNone(t *testing.T) {
	got, _ := updateWith(t, sandbox.PolicyPatch{DisplayName: "renamed"})

	if _, sent := got["rules"]; sent {
		t.Fatalf("body = %v", got)
	}
}

func TestPolicyUpdateRefusesAPatchThatSendsNothingBeforeAnyRequest(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, servePolicy("e1"))
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	err = policy.Update(context.Background(), sandbox.PolicyPatch{})

	if err == nil || len(log.all()) != 1 {
		t.Fatalf("err = %v, requests = %v, want the get alone", err, log.lines())
	}
}

func TestPolicyUpdateStoresTheAnswerOnTheHandle(t *testing.T) {
	client, _ := policiesClient(t, policiesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "e1"))
			return
		}
		writeJSON(w, http.StatusOK, policyJSON("pol1", "renamed", "e2", ruleDenyExample))
	})
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	if err := policy.Update(context.Background(), sandbox.PolicyPatch{DisplayName: "renamed"}); err != nil {
		t.Fatal(err)
	}

	if info := policy.Info(); info.DisplayName != "renamed" || info.ETag != "e2" || len(info.Rules) != 1 || policy.DisplayName() != "renamed" {
		t.Fatalf("info = %+v", info)
	}
}

func TestPolicyUpdateOfADuplicateDisplayNameMatchesErrNameInUse(t *testing.T) {
	client, _ := policiesClient(t, policiesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "e1"))
			return
		}
		writeJSON(w, http.StatusConflict, errorEnvelope("conflict", "NAME_IN_USE"))
	})
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	err = policy.Update(context.Background(), sandbox.PolicyPatch{DisplayName: "taken"})

	if !errors.Is(err, sandbox.ErrNameInUse) || !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("err = %v", err)
	}
}

func TestPolicyUpdateAndDeleteOfASandboxManagedPolicyMatchErrPolicyManagedBySandbox(t *testing.T) {
	client, _ := policiesClient(t, policiesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, policyJSON("pol1", "sandbox-policy", "e1"))
			return
		}
		writeJSON(w, http.StatusConflict, errorEnvelope("conflict", "POLICY_MANAGED_BY_SANDBOX"))
	})
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	updateErr := policy.Update(context.Background(), sandbox.PolicyPatch{DisplayName: "renamed"})
	deleteErr := policy.Delete(context.Background())
	addErr := policy.AddRules(context.Background(), allowRule("a.com"))

	for name, err := range map[string]error{"update": updateErr, "delete": deleteErr, "add rules": addErr} {
		if !errors.Is(err, sandbox.ErrPolicyManagedBySandbox) || !errors.Is(err, sandbox.ErrConflict) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestSandboxCreateWithAnUnknownPolicyMatchesErrPolicyUnknown(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusBadRequest, errorEnvelope("invalid_argument", "POLICY_UNKNOWN"))
	})

	_, err := client.Sandboxes.Create(context.Background(), sandbox.WithSpecPolicyIDs("missing"))

	if !errors.Is(err, sandbox.ErrPolicyUnknown) || !errors.Is(err, sandbox.ErrInvalidArgument) {
		t.Fatalf("err = %v", err)
	}
}

func TestSandboxCreateWithASandboxManagedPolicyMatchesErrPolicyManagedBySandbox(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusBadRequest, errorEnvelope("invalid_argument", "POLICY_MANAGED_BY_SANDBOX"))
	})

	_, err := client.Sandboxes.Create(context.Background(), sandbox.WithSpecPolicyIDs("managed"))

	if !errors.Is(err, sandbox.ErrPolicyManagedBySandbox) || !errors.Is(err, sandbox.ErrInvalidArgument) {
		t.Fatalf("err = %v", err)
	}
}

const (
	keptWriteGit = `{"id":"r1","display_name":"github","decision":"allow","actions":["connect_tcp"],"targets":["github.com"],` +
		`"http_targets":[{"host":"api.github.com","port":443,"path":"/repos/*","query_parameters":[{"name":"per_page","value_pattern":"*"}]}]}`
	keptWriteDeny = `{"id":"r2","decision":"deny","actions":["connect_tcp","connect_udp"],"targets":["example.com"]}`
)

func TestPolicyAddRulesSendsTheRulesReadWithTheirIDsAndTheNewOnesWithTheETagItRead(t *testing.T) {
	for name, opts := range map[string][]sandbox.CloudOption{
		"without client concurrency checks": nil,
		"with client concurrency checks":    {sandbox.WithClientConcurrencyChecks()},
	} {
		t.Run(name, func(t *testing.T) {
			var reads atomic.Int32
			client, log := policiesClient(t, policiesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodGet && reads.Add(1) == 1:
					writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "stale"))
				case r.Method == http.MethodGet:
					writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "fresh", ruleAllowGitHub, ruleDenyExample))
				default:
					writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "after", ruleAllowGitHub, ruleDenyExample))
				}
			}, opts...)
			policy, err := client.Policies.Get(context.Background(), "pol1")
			if err != nil {
				t.Fatal(err)
			}

			if err := policy.AddRules(context.Background(), allowRule("new.example.com"), allowRule("other.example.com")); err != nil {
				t.Fatal(err)
			}

			patches := requestsWithMethod(log, http.MethodPatch)
			if len(patches) != 1 {
				t.Fatalf("requests = %v", log.lines())
			}
			if got := patches[0].header.Get("If-Match"); got != `"fresh"` {
				t.Fatalf("If-Match = %q, want the ETag of the read the call made", got)
			}
			want := decodeBody(t, `{"rules":[`+keptWriteGit+`,`+keptWriteDeny+`,`+
				`{"decision":"allow","actions":["connect_tcp"],"targets":["new.example.com"]},`+
				`{"decision":"allow","actions":["connect_tcp"],"targets":["other.example.com"]}]}`)
			if got := decodeBody(t, patches[0].body); !reflect.DeepEqual(got, want) {
				t.Fatalf("body = %v, want %v", got, want)
			}
			if got := policy.Info().ETag; got != "after" {
				t.Fatalf("handle ETag = %q, want the ETag of the patch's answer", got)
			}
		})
	}
}

func TestPolicyAddRulesStoresTheAnswerOnTheHandle(t *testing.T) {
	client, _ := policiesClient(t, policiesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "e1"))
			return
		}
		writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "e2", ruleDenyExample))
	})
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	if err := policy.AddRules(context.Background(), allowRule("a.com")); err != nil {
		t.Fatal(err)
	}

	if info := policy.Info(); info.ETag != "e2" || len(info.Rules) != 1 || info.Rules[0].ID != "r2" {
		t.Fatalf("info = %+v", info)
	}
}

func TestPolicyAddRulesPreconditionFailureMatchesErrFailedPreconditionWithOnePatch(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "e1", ruleDenyExample))
			return
		}
		writeJSON(w, http.StatusPreconditionFailed, errorEnvelope("failed_precondition", ""))
	})
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}
	before := policy.Info()

	err = policy.AddRules(context.Background(), allowRule("a.com"))

	if !errors.Is(err, sandbox.ErrFailedPrecondition) || len(requestsWithMethod(log, http.MethodPatch)) != 1 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
	if !reflect.DeepEqual(policy.Info(), before) {
		t.Fatalf("the handle changed to %+v", policy.Info())
	}
}

func TestPolicyAddRulesWithNoRulesSendsNothing(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, servePolicy("e1"))
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	err = policy.AddRules(context.Background())

	if err == nil || len(log.all()) != 1 {
		t.Fatalf("err = %v, requests = %v, want the get alone", err, log.lines())
	}
}

func TestPolicyRemoveRuleSendsTheOtherRulesOnlyWithTheETagItRead(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "fresh", ruleAllowGitHub, ruleDenyExample))
			return
		}
		writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "after", ruleDenyExample))
	})
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	if err := policy.RemoveRule(context.Background(), "r1"); err != nil {
		t.Fatal(err)
	}

	patches := requestsWithMethod(log, http.MethodPatch)
	if len(patches) != 1 || patches[0].header.Get("If-Match") != `"fresh"` {
		t.Fatalf("requests = %v", log.lines())
	}
	if got, want := decodeBody(t, patches[0].body), decodeBody(t, `{"rules":[`+keptWriteDeny+`]}`); !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %v, want %v", got, want)
	}
	if info := policy.Info(); info.ETag != "after" || len(info.Rules) != 1 || info.Rules[0].ID != "r2" {
		t.Fatalf("info = %+v", info)
	}
}

func TestPolicyRemoveRuleOfTheLastRuleSendsAnEmptyList(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, serveReadThenPatch("e1", "e2", ruleDenyExample))
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	if err := policy.RemoveRule(context.Background(), "r2"); err != nil {
		t.Fatal(err)
	}

	if got := decodeBody(t, requestsWithMethod(log, http.MethodPatch)[0].body); !reflect.DeepEqual(got, map[string]any{"rules": []any{}}) {
		t.Fatalf("body = %v", got)
	}
}

func TestPolicyRemoveRuleOfAnUnknownIDMatchesErrNotFoundWithoutAPatch(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, servePolicy("e1", ruleDenyExample))
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}
	before := policy.Info()

	err = policy.RemoveRule(context.Background(), "missing")

	if !errors.Is(err, sandbox.ErrNotFound) || len(requestsWithMethod(log, http.MethodPatch)) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
	if !reflect.DeepEqual(policy.Info(), before) {
		t.Fatalf("the handle changed to %+v", policy.Info())
	}
}

func TestPolicyRemoveRulePreconditionFailureMatchesErrFailedPreconditionWithOnePatch(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "e1", ruleDenyExample))
			return
		}
		writeJSON(w, http.StatusPreconditionFailed, errorEnvelope("failed_precondition", ""))
	})
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	err = policy.RemoveRule(context.Background(), "r2")

	if !errors.Is(err, sandbox.ErrFailedPrecondition) || len(requestsWithMethod(log, http.MethodPatch)) != 1 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestPolicyUpdateAndDeleteSendIfMatchUnderClientConcurrencyChecks(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "e1"))
		case http.MethodPatch:
			writeJSON(w, http.StatusOK, policyJSON("pol1", "renamed", "e2"))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}, sandbox.WithClientConcurrencyChecks())
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	if err := policy.Update(context.Background(), sandbox.PolicyPatch{DisplayName: "renamed"}); err != nil {
		t.Fatal(err)
	}
	if err := policy.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}

	requests := log.all()
	if got := requests[1].header.Get("If-Match"); got != `"e1"` {
		t.Fatalf("If-Match of update = %q, want the ETag of the read", got)
	}
	if got := requests[2]; got.method != http.MethodDelete || got.header.Get("If-Match") != `"e2"` {
		t.Fatalf("delete = %+v, want If-Match of the ETag of the update's answer", got)
	}
}

func TestPolicyUpdateAndDeleteSendNoIfMatchWithoutClientConcurrencyChecks(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, servePolicy("e1"))
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	if err := policy.Update(context.Background(), sandbox.PolicyPatch{DisplayName: "renamed"}); err != nil {
		t.Fatal(err)
	}
	if err := policy.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}

	for _, r := range log.all()[1:] {
		if r.header.Get("If-Match") != "" {
			t.Fatalf("%v sent If-Match %q", r, r.header.Get("If-Match"))
		}
	}
}

func TestPolicyUpdateUnderClientConcurrencyChecksRefusesAHandleWithoutAnETag(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, servePolicy(""), sandbox.WithClientConcurrencyChecks())
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	err = policy.Update(context.Background(), sandbox.PolicyPatch{DisplayName: "renamed"})

	if err == nil || !strings.Contains(err.Error(), "no ETag") || len(log.all()) != 1 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestPolicyUpdateWithAStaleETagMatchesErrFailedPrecondition(t *testing.T) {
	client, _ := policiesClient(t, policiesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "e1"))
			return
		}
		writeJSON(w, http.StatusPreconditionFailed, errorEnvelope("failed_precondition", ""))
	}, sandbox.WithClientConcurrencyChecks())
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	err = policy.Update(context.Background(), sandbox.PolicyPatch{DisplayName: "renamed"})

	if !errors.Is(err, sandbox.ErrFailedPrecondition) || policy.Info().ETag != "e1" {
		t.Fatalf("err = %v, ETag = %q", err, policy.Info().ETag)
	}
}

func TestPoliciesDeleteByIDNeverSendsIfMatch(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, servePolicy("e1"), sandbox.WithClientConcurrencyChecks())

	if err := client.Policies.Delete(context.Background(), "pol1"); err != nil {
		t.Fatal(err)
	}

	got := lastRequest(log)
	if got.method != http.MethodDelete || got.path != "/v0/policies/pol1" || got.header.Get("If-Match") != "" || got.header.Get("Idempotency-Key") != "" {
		t.Fatalf("request = %+v", got)
	}
}

func TestPoliciesDeleteTreatsAGonePolicyAsDeleted(t *testing.T) {
	client, _ := policiesClient(t, policiesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, policyJSON("pol1", "ci-egress", "e1"))
			return
		}
		writeJSON(w, http.StatusNotFound, errorEnvelope("not_found", ""))
	})
	policy, err := client.Policies.Get(context.Background(), "pol1")
	if err != nil {
		t.Fatal(err)
	}

	if err := client.Policies.Delete(context.Background(), "pol1"); err != nil {
		t.Fatalf("delete by id: %v", err)
	}
	if err := policy.Delete(context.Background()); err != nil {
		t.Fatalf("delete by handle: %v", err)
	}
}

func TestPoliciesDeleteRefusesAnEmptyIDBeforeAnyRequest(t *testing.T) {
	client, log := policiesClient(t, policiesFeaturesJSON, servePolicy("e1"))

	if err := client.Policies.Delete(context.Background(), ""); err == nil || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestPolicyCallsAreRefusedWhereTheActionIsNotServed(t *testing.T) {
	ctx := context.Background()
	none, noneLog := policiesClient(t, `{"etag":"r","actions":{"feature.get":{"served":true}},"_info":"Features."}`, servePolicy("e1"))
	calls := map[string]func() error{
		"create": func() error { _, err := none.Policies.Create(ctx, "ci-egress"); return err },
		"get":    func() error { _, err := none.Policies.Get(ctx, "pol1"); return err },
		"list": func() error {
			for _, err := range none.Policies.List(ctx, sandbox.ListPoliciesOptions{}) {
				return err
			}
			return nil
		},
		"delete": func() error { return none.Policies.Delete(ctx, "pol1") },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, sandbox.ErrNotSupported) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if len(noneLog.all()) != 0 {
		t.Fatalf("requests = %v", noneLog.lines())
	}

	getOnly, getOnlyLog := policiesClient(t, `{"etag":"r","actions":{"feature.get":{"served":true},"policy.get":{"served":true}},"_info":"Features."}`, servePolicy("e1", ruleDenyExample))
	policy, err := getOnly.Policies.Get(ctx, "pol1")
	if err != nil {
		t.Fatal(err)
	}
	handleCalls := map[string]func() error{
		"update":      func() error { return policy.Update(ctx, sandbox.PolicyPatch{DisplayName: "renamed"}) },
		"delete":      func() error { return policy.Delete(ctx) },
		"add rules":   func() error { return policy.AddRules(ctx, allowRule("a.com")) },
		"remove rule": func() error { return policy.RemoveRule(ctx, "r2") },
	}
	for name, call := range handleCalls {
		if err := call(); !errors.Is(err, sandbox.ErrNotSupported) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if len(getOnlyLog.all()) != 1 {
		t.Fatalf("requests = %v, want the get alone", getOnlyLog.lines())
	}
}
