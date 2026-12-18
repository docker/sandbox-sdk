package sandbox_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const networkPolicyFeaturesJSON = `{"etag":"rev-1","actions":{` +
	`"feature.get":{"served":true},"sandbox.get":{"served":true},` +
	`"networkpolicy.get":{"served":true},"networkpolicy.list_sandbox_policy_logs":{"served":true},"networkpolicy.list_policy_logs":{"served":true}},` +
	`"_info":"Features of this deployment."}`

func featuresWithout(action string) string {
	actions := []string{"networkpolicy.get", "networkpolicy.list_sandbox_policy_logs", "networkpolicy.list_policy_logs"}
	var served []string
	for _, a := range actions {
		if a != action {
			served = append(served, `"`+a+`":{"served":true}`)
		}
	}
	return `{"etag":"rev-1","actions":{"feature.get":{"served":true},"sandbox.get":{"served":true},` + strings.Join(served, ",") + `},"_info":"Features."}`
}

// policyClient is a client on a fake that answers sandbox sbx1's read and passes every other request to handler;
// box is a handle to sbx1 and the requests of the log are the ones after the sandbox's read.
func policyClient(t *testing.T, features string, handler http.HandlerFunc) (client *sandbox.Client, box *sandbox.Sandbox, log *requestLog) {
	t.Helper()
	api, log := newSandboxAPIWithFeatures(t, features, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/sandboxes/sbx1" {
			writeJSON(w, http.StatusOK, sandboxJSON("sbx1", "running", "e1"))
			return
		}
		handler(w, r)
	})
	client = newClient(t, api, withToken("t"))
	box, err := client.Sandboxes.Get(context.Background(), "sbx1")
	if err != nil {
		t.Fatal(err)
	}
	return client, box, log
}

func requestsAfterTheSandboxRead(log *requestLog) []loggedRequest { return log.all()[1:] }

const networkPolicyJSON = `{"effective":{"mode":"allow_all",` +
	`"allow_networks":[{"network":"github.com","layer":"attached"},{"network":"*.example.org","layer":"owner"}],` +
	`"deny_networks":[{"network":"10.0.0.0/8","layer":"org"}]},` +
	`"exact":{"nodes":[{"constant":"true"},{"destination":{"kind":"domain","value":"github.com","port":443},"source":{"id":"p1","origin":"attached"}},{"all":[0,1]},{"not":1},{"any":[2,3]}],` +
	`"revision":"r7","selector_version":"v2"},"_info":"Network policy."}`

func TestNetworkPolicyDecodesTheModeTheRulesWithTheirLayersAndTheETagHeader(t *testing.T) {
	_, box, _ := policyClient(t, networkPolicyFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"np-1"`)
		writeJSON(w, http.StatusOK, networkPolicyJSON)
	})

	policy, err := box.NetworkPolicy(context.Background())

	want := sandbox.NetworkPolicy{
		ETag: "np-1",
		Effective: sandbox.NetworkPolicyEffective{
			Mode: sandbox.NetworkPolicyEffectiveModeAllowAll,
			AllowNetworks: []sandbox.NetworkPolicyRule{
				{Network: "github.com", Layer: sandbox.NetworkPolicyRuleLayerAttached},
				{Network: "*.example.org", Layer: sandbox.NetworkPolicyRuleLayerOwner},
			},
			DenyNetworks: []sandbox.NetworkPolicyRule{{Network: "10.0.0.0/8", Layer: sandbox.NetworkPolicyRuleLayerOrg}},
		},
	}
	if err != nil || !reflect.DeepEqual(policy, want) {
		t.Fatalf("policy = %+v, err = %v", policy, err)
	}
}

func TestNetworkPolicyPrefersTheETagOfTheBodyToTheHeader(t *testing.T) {
	_, box, _ := policyClient(t, networkPolicyFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"from-header"`)
		writeJSON(w, http.StatusOK, `{"etag":"from-body","effective":{"mode":"deny_all","allow_networks":[],"deny_networks":[]}}`)
	})

	policy, err := box.NetworkPolicy(context.Background())

	if err != nil || policy.ETag != "from-body" {
		t.Fatalf("policy = %+v, err = %v", policy, err)
	}
}

func TestNetworkPolicyWithoutAReportedModeDecodesToTheZeroMode(t *testing.T) {
	_, box, _ := policyClient(t, networkPolicyFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"effective":{"mode":"","allow_networks":[],"deny_networks":[]},"_info":"Network policy."}`)
	})

	policy, err := box.NetworkPolicy(context.Background())

	if err != nil || policy.Effective.Mode != "" || len(policy.Effective.AllowNetworks) != 0 || len(policy.Effective.DenyNetworks) != 0 {
		t.Fatalf("policy = %+v, err = %v", policy, err)
	}
}

func TestNetworkPolicySendsAGetWithoutQueryParameters(t *testing.T) {
	_, box, log := policyClient(t, networkPolicyFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, networkPolicyJSON)
	})

	if _, err := box.NetworkPolicy(context.Background()); err != nil {
		t.Fatal(err)
	}

	requests := requestsAfterTheSandboxRead(log)
	if len(requests) != 1 {
		t.Fatalf("requests = %v", requests)
	}
	request := requests[0]
	if request.method != http.MethodGet || request.path != "/v0/sandboxes/sbx1/network-policy" || request.query != "" || request.header.Get("If-None-Match") != "" {
		t.Fatalf("request = %v query %q header %v", request, request.query, request.header)
	}
}

func TestNetworkPolicyAcceptsAnExactViewOfAShapeTheSDKDoesNotKnow(t *testing.T) {
	_, box, _ := policyClient(t, networkPolicyFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"effective":{"mode":"allow_all","allow_networks":[],"deny_networks":[]},`+
			`"exact":{"nodes":[{"all":"not a list","novel":{"deep":[1]}}],"revision":7,"future":true},"_info":"Network policy."}`)
	})

	policy, err := box.NetworkPolicy(context.Background())

	if err != nil || policy.Effective.Mode != sandbox.NetworkPolicyEffectiveModeAllowAll {
		t.Fatalf("policy = %+v, err = %v", policy, err)
	}
}

func TestNetworkPolicyOfADeletedSandboxMatchesErrNotFound(t *testing.T) {
	_, box, _ := policyClient(t, networkPolicyFeaturesJSON, serveError(http.StatusNotFound, "", errorEnvelope("not_found", "")))

	_, err := box.NetworkPolicy(context.Background())

	if !errors.Is(err, sandbox.ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestNetworkPolicyIsRefusedWhereItsActionIsNotServed(t *testing.T) {
	_, box, log := policyClient(t, featuresWithout("networkpolicy.get"), func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, networkPolicyJSON)
	})

	_, err := box.NetworkPolicy(context.Background())

	if !errors.Is(err, sandbox.ErrNotSupported) || !strings.Contains(err.Error(), "networkpolicy.get") {
		t.Fatalf("err = %v", err)
	}
	if requests := requestsAfterTheSandboxRead(log); len(requests) != 0 {
		t.Fatalf("requests = %v", requests)
	}
}
