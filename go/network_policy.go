package sandbox

import (
	"context"
	"net/http"
	"strings"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

type NetworkPolicyEffectiveMode string

// The API sends an empty mode when no effective policy is reported; it decodes to the zero value.
const (
	NetworkPolicyEffectiveModeUnspecified NetworkPolicyEffectiveMode = "unspecified"
	NetworkPolicyEffectiveModeAllowAll    NetworkPolicyEffectiveMode = "allow_all"
	NetworkPolicyEffectiveModeDenyAll     NetworkPolicyEffectiveMode = "deny_all"
)

type NetworkPolicyRuleLayer string

const (
	NetworkPolicyRuleLayerUnspecified NetworkPolicyRuleLayer = "unspecified"
	NetworkPolicyRuleLayerOrg         NetworkPolicyRuleLayer = "org"
	NetworkPolicyRuleLayerOwner       NetworkPolicyRuleLayer = "owner"
	NetworkPolicyRuleLayerKit         NetworkPolicyRuleLayer = "kit"
	NetworkPolicyRuleLayerAttached    NetworkPolicyRuleLayer = "attached"
	NetworkPolicyRuleLayerGateway     NetworkPolicyRuleLayer = "gateway"
	NetworkPolicyRuleLayerDefault     NetworkPolicyRuleLayer = "default"
)

// NetworkPolicy is the network policy a sandbox is governed by.
// Only the effective view is exposed.
type NetworkPolicy struct {
	ETag      string
	Effective NetworkPolicyEffective
}

type NetworkPolicyEffective struct {
	Mode          NetworkPolicyEffectiveMode
	AllowNetworks []NetworkPolicyRule
	DenyNetworks  []NetworkPolicyRule
}

// NetworkPolicyRule is one network the effective policy allows or denies, and the policy layer it comes from.
type NetworkPolicyRule struct {
	Network string
	Layer   NetworkPolicyRuleLayer
}

func networkPolicyRulesOf(rules []wire.NetworkPolicyRule) []NetworkPolicyRule {
	var out []NetworkPolicyRule
	for _, r := range rules {
		out = append(out, NetworkPolicyRule{Network: r.Network, Layer: NetworkPolicyRuleLayer(r.Layer)})
	}
	return out
}

// networkPolicyResponse holds the members of the response the SDK exposes; the exact view is deliberately not decoded.
type networkPolicyResponse struct {
	Etag      *string                     `json:"etag"`
	Effective wire.NetworkPolicyEffective `json:"effective"`
}

// NetworkPolicy reads the network policy the sandbox is governed by.
func (s *Sandbox) NetworkPolicy(ctx context.Context) (NetworkPolicy, error) {
	resp, err := s.action(ctx, "networkpolicy.get", request{method: http.MethodGet, path: sandboxPath(s.id) + "/network-policy"})
	if err != nil {
		return NetworkPolicy{}, err
	}
	var w networkPolicyResponse
	if err := resp.decode(&w); err != nil {
		return NetworkPolicy{}, err
	}
	policy := NetworkPolicy{
		ETag: valueOf(w.Etag),
		Effective: NetworkPolicyEffective{
			Mode:          NetworkPolicyEffectiveMode(w.Effective.Mode),
			AllowNetworks: networkPolicyRulesOf(w.Effective.AllowNetworks),
			DenyNetworks:  networkPolicyRulesOf(w.Effective.DenyNetworks),
		},
	}
	if policy.ETag == "" {
		policy.ETag = strings.Trim(resp.header.Get("ETag"), `"`)
	}
	return policy, nil
}
