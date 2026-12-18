package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

type PolicyAppliesTo string

const (
	PolicyAppliesToAttachedSandboxes PolicyAppliesTo = "attached_sandboxes"
	PolicyAppliesToAllSandboxes      PolicyAppliesTo = "all_sandboxes"
)

type PolicyApproval string

const (
	PolicyApprovalNone        PolicyApproval = "none"
	PolicyApprovalPersistent  PolicyApproval = "persistent"
	PolicyApprovalPerRequest  PolicyApproval = "per_request"
	PolicyApprovalUnspecified PolicyApproval = "unspecified"
)

type PolicyRuleDecision string

const (
	PolicyRuleDecisionAllow       PolicyRuleDecision = "allow"
	PolicyRuleDecisionDeny        PolicyRuleDecision = "deny"
	PolicyRuleDecisionUnspecified PolicyRuleDecision = "unspecified"
)

type PolicyManagedBy string

const (
	PolicyManagedByOwner       PolicyManagedBy = "owner"
	PolicyManagedBySandbox     PolicyManagedBy = "sandbox"
	PolicyManagedByUnspecified PolicyManagedBy = "unspecified"
)

type PolicyAction string

const (
	PolicyActionConnectTCP  PolicyAction = "connect_tcp"
	PolicyActionConnectUDP  PolicyAction = "connect_udp"
	PolicyActionMountRead   PolicyAction = "mount_read"
	PolicyActionMountWrite  PolicyAction = "mount_write"
	PolicyActionHTTPGet     PolicyAction = "http_get"
	PolicyActionHTTPPost    PolicyAction = "http_post"
	PolicyActionHTTPPut     PolicyAction = "http_put"
	PolicyActionHTTPDelete  PolicyAction = "http_delete"
	PolicyActionHTTPPatch   PolicyAction = "http_patch"
	PolicyActionHTTPHead    PolicyAction = "http_head"
	PolicyActionHTTPOptions PolicyAction = "http_options"
	PolicyActionHTTPConnect PolicyAction = "http_connect"
	PolicyActionHTTPTrace   PolicyAction = "http_trace"
	PolicyActionUnspecified PolicyAction = "unspecified"
)

type PolicyOrder string

const (
	PolicyOrderCreatedAtAsc  PolicyOrder = "created_at asc"
	PolicyOrderCreatedAtDesc PolicyOrder = "created_at desc"
)

type PolicyHTTPQueryParameter struct {
	Name         string
	ValuePattern string
}

// PolicyHTTPTarget is an HTTP destination of a rule; a zero Port stands for every port.
type PolicyHTTPTarget struct {
	Host            string
	Port            int
	Path            string
	QueryParameters []PolicyHTTPQueryParameter
}

// PolicyRule is a rule of a policy as the API reports it.
type PolicyRule struct {
	ID              string
	DisplayName     string
	Decision        PolicyRuleDecision
	Actions         []PolicyAction
	Targets         []string
	HTTPTargets     []PolicyHTTPTarget
	ExcludedTargets []string
}

// PolicyRuleWrite is a rule as a policy is written; a non-empty ID keeps the rule of that ID, any other rule gets a new one.
type PolicyRuleWrite struct {
	ID          string
	DisplayName string
	Decision    PolicyRuleDecision
	Actions     []PolicyAction
	Targets     []string
	HTTPTargets []PolicyHTTPTarget
}

type PolicyInfo struct {
	ID          string
	ETag        string
	DisplayName string
	Description string
	AppliesTo   PolicyAppliesTo
	Enabled     bool
	ManagedBy   PolicyManagedBy
	BuiltIn     bool
	Approval    PolicyApproval
	Rules       []PolicyRule
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func cloneHTTPTargets(targets []PolicyHTTPTarget) []PolicyHTTPTarget {
	targets = slices.Clone(targets)
	for i := range targets {
		targets[i].QueryParameters = slices.Clone(targets[i].QueryParameters)
	}
	return targets
}

func (r PolicyRule) clone() PolicyRule {
	r.Actions = slices.Clone(r.Actions)
	r.Targets = slices.Clone(r.Targets)
	r.HTTPTargets = cloneHTTPTargets(r.HTTPTargets)
	r.ExcludedTargets = slices.Clone(r.ExcludedTargets)
	return r
}

func (r PolicyRuleWrite) clone() PolicyRuleWrite {
	r.Actions = slices.Clone(r.Actions)
	r.Targets = slices.Clone(r.Targets)
	r.HTTPTargets = cloneHTTPTargets(r.HTTPTargets)
	return r
}

func (i PolicyInfo) clone() PolicyInfo {
	rules := make([]PolicyRule, len(i.Rules))
	for n, rule := range i.Rules {
		rules[n] = rule.clone()
	}
	i.Rules = rules
	return i
}

func ruleWriteOf(r PolicyRule) PolicyRuleWrite {
	return PolicyRuleWrite{
		ID: r.ID, DisplayName: r.DisplayName, Decision: r.Decision,
		Actions: r.Actions, Targets: r.Targets, HTTPTargets: r.HTTPTargets,
	}.clone()
}

func wireHTTPTargets(targets []PolicyHTTPTarget) *[]wire.PolicyHttpTarget {
	if len(targets) == 0 {
		return nil
	}
	out := make([]wire.PolicyHttpTarget, len(targets))
	for i, t := range targets {
		out[i] = wire.PolicyHttpTarget{Host: t.Host, Path: nonEmpty(t.Path)}
		if t.Port != 0 {
			port := int32(t.Port)
			out[i].Port = &port
		}
		if len(t.QueryParameters) > 0 {
			params := make([]wire.PolicyHttpQueryParameter, len(t.QueryParameters))
			for n, p := range t.QueryParameters {
				params[n] = wire.PolicyHttpQueryParameter{Name: p.Name, ValuePattern: p.ValuePattern}
			}
			out[i].QueryParameters = &params
		}
	}
	return &out
}

func wireRuleWrites(rules []PolicyRuleWrite) []wire.PolicyRuleWrite {
	out := make([]wire.PolicyRuleWrite, len(rules))
	for i, r := range rules {
		actions := make([]wire.PolicyRuleWriteAction, len(r.Actions))
		for n, action := range r.Actions {
			actions[n] = wire.PolicyRuleWriteAction(action)
		}
		out[i] = wire.PolicyRuleWrite{
			Id:          nonEmpty(r.ID),
			DisplayName: nonEmpty(r.DisplayName),
			Decision:    wire.PolicyRuleWriteDecision(r.Decision),
			Actions:     actions,
			HttpTargets: wireHTTPTargets(r.HTTPTargets),
		}
		if len(r.Targets) > 0 {
			targets := slices.Clone(r.Targets)
			out[i].Targets = &targets
		}
	}
	return out
}

func policyHTTPTargetsOf(targets []wire.PolicyHttpTarget) []PolicyHTTPTarget {
	out := make([]PolicyHTTPTarget, len(targets))
	for i, t := range targets {
		out[i] = PolicyHTTPTarget{Host: t.Host, Port: int(valueOf(t.Port)), Path: valueOf(t.Path)}
		for _, p := range valueOf(t.QueryParameters) {
			out[i].QueryParameters = append(out[i].QueryParameters, PolicyHTTPQueryParameter{Name: p.Name, ValuePattern: p.ValuePattern})
		}
	}
	return out
}

func policyRuleOf(r wire.PolicyRule) PolicyRule {
	rule := PolicyRule{
		ID:              r.Id,
		DisplayName:     valueOf(r.DisplayName),
		Decision:        PolicyRuleDecision(r.Decision),
		Targets:         slices.Clone(valueOf(r.Targets)),
		ExcludedTargets: slices.Clone(valueOf(r.ExcludedTargets)),
	}
	for _, action := range r.Actions {
		rule.Actions = append(rule.Actions, PolicyAction(action))
	}
	if targets := valueOf(r.HttpTargets); len(targets) > 0 {
		rule.HTTPTargets = policyHTTPTargetsOf(targets)
	}
	return rule
}

// policyInfoOf reads a policy; wire.Policy and wire.PolicySummary differ only by the advisory _info, which is not read.
func policyInfoOf(p wire.PolicySummary) PolicyInfo {
	info := PolicyInfo{
		ID: p.Id, ETag: p.Etag, DisplayName: p.DisplayName, Description: valueOf(p.Description),
		AppliesTo: PolicyAppliesTo(p.AppliesTo), Enabled: p.Enabled, ManagedBy: PolicyManagedBy(p.ManagedBy),
		BuiltIn: p.BuiltIn, Approval: PolicyApproval(p.Approval), CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
		Rules: make([]PolicyRule, len(p.Rules)),
	}
	for i, rule := range p.Rules {
		info.Rules[i] = policyRuleOf(rule)
	}
	return info
}

type policyCreate struct {
	description string
	appliesTo   PolicyAppliesTo
	rules       []PolicyRuleWrite
	approval    PolicyApproval
}

// PolicyOption is accepted by Policies.Create.
type PolicyOption func(*policyCreate)

func WithPolicyDescription(description string) PolicyOption {
	return func(c *policyCreate) { c.description = description }
}

// WithPolicyAppliesTo sets which sandboxes the policy governs; the default is PolicyAppliesToAttachedSandboxes, the sandboxes that
// attach it at creation. PolicyAppliesToAllSandboxes makes the policy govern every sandbox of the account that attaches no policy,
// including sandboxes created outside the SDK, from the moment it is written.
func WithPolicyAppliesTo(appliesTo PolicyAppliesTo) PolicyOption {
	return func(c *policyCreate) { c.appliesTo = appliesTo }
}

func WithPolicyRules(rules ...PolicyRuleWrite) PolicyOption {
	return func(c *policyCreate) {
		c.rules = make([]PolicyRuleWrite, len(rules))
		for i, rule := range rules {
			c.rules[i] = rule.clone()
		}
	}
}

// WithPolicyApproval sets the approval gate; only PolicyApprovalNone and PolicyApprovalPersistent can be written, the other values are read-only.
func WithPolicyApproval(approval PolicyApproval) PolicyOption {
	return func(c *policyCreate) { c.approval = approval }
}

// ListPoliciesOptions filters and orders Policies.List; the API does not paginate this list.
type ListPoliciesOptions struct {
	DisplayName string
	ManagedBy   PolicyManagedBy
	OrderBy     PolicyOrder
}

func (o ListPoliciesOptions) query() (url.Values, error) {
	for _, value := range []string{o.DisplayName, string(o.ManagedBy)} {
		if strings.Contains(value, ",") {
			return nil, fmt.Errorf("sandbox: filter value %q contains a comma", value)
		}
	}
	query := url.Values{}
	var terms []string
	if o.DisplayName != "" {
		terms = append(terms, "display_name="+o.DisplayName)
	}
	if o.ManagedBy != "" {
		terms = append(terms, "managed_by="+string(o.ManagedBy))
	}
	if len(terms) > 0 {
		query.Set("filter", strings.Join(terms, ","))
	}
	if o.OrderBy != "" {
		query.Set("order_by", string(o.OrderBy))
	}
	return query, nil
}

// PolicyPatch is a merge patch of a policy: a zero field is left as it is.
type PolicyPatch struct {
	DisplayName string
	// Description is left as it is when nil and cleared when it points to an empty string.
	Description *string
	AppliesTo   PolicyAppliesTo
	// Rules replaces the whole list; nil leaves it as it is and an empty list removes every rule. A rule with the ID of an existing rule keeps it.
	Rules []PolicyRuleWrite
	// Approval is left as it is when empty; only PolicyApprovalNone and PolicyApprovalPersistent can be written, the other values are read-only.
	Approval PolicyApproval
}

func (p PolicyPatch) wire() (wire.PolicyPatch, error) {
	if p.DisplayName == "" && p.Description == nil && p.AppliesTo == "" && p.Rules == nil && p.Approval == "" {
		return wire.PolicyPatch{}, errors.New("sandbox: Policy.Update needs a patch that changes a field")
	}
	patch := wire.PolicyPatch{DisplayName: nonEmpty(p.DisplayName), Description: p.Description}
	if p.AppliesTo != "" {
		appliesTo := wire.PolicyAppliesTo(p.AppliesTo)
		patch.AppliesTo = &appliesTo
	}
	if p.Approval != "" {
		approval := wire.PolicyApprovalWrite(p.Approval)
		patch.Approval = &approval
	}
	if p.Rules != nil {
		rules := wireRuleWrites(p.Rules)
		patch.Rules = &rules
	}
	return patch, nil
}

type PoliciesClient struct {
	tr                *transport
	features          *FeaturesClient
	concurrencyChecks bool
}

// Policy is a handle to a policy; safe for concurrent use.
type Policy struct {
	client *PoliciesClient
	id     string
	state  handleState[PolicyInfo]
}

func (p *Policy) ID() string { return p.id }

func (p *Policy) DisplayName() string { return p.state.current().DisplayName }

func (p *Policy) Info() PolicyInfo { return p.state.current().clone() }

func (p *Policy) String() string {
	info, ok := p.state.load()
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s %q", p.id, info.DisplayName)
}

func (p *Policy) storeAnswer(resp *response) error {
	info, err := decodePolicyInfo(resp)
	if err != nil {
		return err
	}
	p.state.storeAnswer(info)
	return nil
}

func (c *PoliciesClient) handle(info PolicyInfo) *Policy {
	p := &Policy{client: c, id: info.ID}
	p.state.init(info)
	return p
}

func policyPath(id string) string { return "/v0/policies/" + url.PathEscape(id) }

func decodePolicyInfo(resp *response) (PolicyInfo, error) {
	var p wire.PolicySummary
	if err := resp.decode(&p); err != nil {
		return PolicyInfo{}, err
	}
	if p.Etag == "" {
		p.Etag = strings.Trim(resp.header.Get("ETag"), `"`)
	}
	return policyInfoOf(p), nil
}

func (c *PoliciesClient) read(ctx context.Context, id string) (PolicyInfo, error) {
	if err := c.features.require(ctx, "policy.get"); err != nil {
		return PolicyInfo{}, err
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodGet, path: policyPath(id)})
	if err != nil {
		return PolicyInfo{}, err
	}
	return decodePolicyInfo(resp)
}

// Create creates a policy with the given displayName.
func (c *PoliciesClient) Create(ctx context.Context, displayName string, opts ...PolicyOption) (*Policy, error) {
	if displayName == "" {
		return nil, errors.New("sandbox: Policies.Create needs a display name")
	}
	var create policyCreate
	for _, opt := range opts {
		opt(&create)
	}
	if err := c.features.require(ctx, "policy.create"); err != nil {
		return nil, err
	}
	payload := wire.PolicyCreateRequest{DisplayName: displayName, Description: nonEmpty(create.description)}
	if create.appliesTo != "" {
		appliesTo := wire.PolicyAppliesTo(create.appliesTo)
		payload.AppliesTo = &appliesTo
	}
	if create.approval != "" {
		approval := wire.PolicyApprovalWrite(create.approval)
		payload.Approval = &approval
	}
	if create.rules != nil {
		rules := wireRuleWrites(create.rules)
		payload.Rules = &rules
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("sandbox: encode policy: %w", err)
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodPost, path: "/v0/policies", body: body})
	if err != nil {
		return nil, err
	}
	info, err := decodePolicyInfo(resp)
	if err != nil {
		return nil, err
	}
	return c.handle(info), nil
}

// Get fetches a policy by id.
func (c *PoliciesClient) Get(ctx context.Context, id string) (*Policy, error) {
	info, err := c.read(ctx, id)
	if err != nil {
		return nil, err
	}
	return c.handle(info), nil
}

func (c *PoliciesClient) list(ctx context.Context, opts ListPoliciesOptions) ([]*Policy, error) {
	if err := c.features.require(ctx, "policy.list"); err != nil {
		return nil, err
	}
	query, err := opts.query()
	if err != nil {
		return nil, err
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodGet, path: "/v0/policies", query: query})
	if err != nil {
		return nil, err
	}
	var list wire.PolicyList
	if err := resp.decode(&list); err != nil {
		return nil, err
	}
	policies := make([]*Policy, len(list.Policies))
	for i, p := range list.Policies {
		policies[i] = c.handle(policyInfoOf(p))
	}
	return policies, nil
}

// List lazily iterates over matching policies; the API answers with all of them at once.
func (c *PoliciesClient) List(ctx context.Context, opts ListPoliciesOptions) iter.Seq2[*Policy, error] {
	return pages(ctx, func(ctx context.Context, _ string) (Page[*Policy], error) {
		items, err := c.list(ctx, opts)
		return Page[*Policy]{Items: items}, err
	})
}

func (c *PoliciesClient) patch(ctx context.Context, id string, patch wire.PolicyPatch, ifMatch string) (*response, error) {
	body, err := json.Marshal(patch)
	if err != nil {
		return nil, fmt.Errorf("sandbox: encode policy patch: %w", err)
	}
	return c.tr.do(ctx, request{
		method: http.MethodPatch, path: policyPath(id), body: body, contentType: "application/merge-patch+json", ifMatch: ifMatch,
	})
}

func (c *PoliciesClient) delete(ctx context.Context, id, ifMatch string) error {
	if err := c.features.require(ctx, "policy.delete"); err != nil {
		return err
	}
	_, err := c.tr.do(ctx, request{method: http.MethodDelete, path: policyPath(id), ifMatch: ifMatch})
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// Delete deletes a policy by id without If-Match; an already-deleted policy succeeds.
func (c *PoliciesClient) Delete(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("sandbox: Policies.Delete needs a policy id")
	}
	return c.delete(ctx, id, "")
}

func (p *Policy) precondition() (string, error) {
	if !p.client.concurrencyChecks {
		return "", nil
	}
	etag := p.state.current().ETag
	if etag == "" {
		return "", fmt.Errorf("sandbox: the handle of policy %s has no ETag; call Refresh first", p.id)
	}
	return quoted(etag), nil
}

// Refresh reloads the policy state from the API.
func (p *Policy) Refresh(ctx context.Context) error {
	ticket := p.state.ticket()
	info, err := p.client.read(ctx, p.id)
	if err != nil {
		return err
	}
	p.state.store(ticket, info)
	return nil
}

// Update patches the policy; it fails with ErrPolicyManagedBySandbox for a policy that belongs to a sandbox.
func (p *Policy) Update(ctx context.Context, patch PolicyPatch) error {
	body, err := patch.wire()
	if err != nil {
		return err
	}
	ifMatch, err := p.precondition()
	if err != nil {
		return err
	}
	if err := p.client.features.require(ctx, "policy.update"); err != nil {
		return err
	}
	resp, err := p.client.patch(ctx, p.id, body, ifMatch)
	if err != nil {
		return err
	}
	return p.storeAnswer(resp)
}

// replaceRules reads the policy, replaces its rules by those change returns and sends them with the ETag it read, whatever the
// client's concurrency checks: a concurrent change fails with ErrFailedPrecondition and is not retried.
func (p *Policy) replaceRules(ctx context.Context, change func(current PolicyInfo) ([]PolicyRuleWrite, error)) error {
	if err := p.client.features.require(ctx, "policy.update"); err != nil {
		return err
	}
	current, err := p.client.read(ctx, p.id)
	if err != nil {
		return err
	}
	if current.ETag == "" {
		return fmt.Errorf("sandbox: the API sent no ETag for policy %s", p.id)
	}
	rules, err := change(current)
	if err != nil {
		return err
	}
	patchedRules := wireRuleWrites(rules)
	resp, err := p.client.patch(ctx, p.id, wire.PolicyPatch{Rules: &patchedRules}, quoted(current.ETag))
	if err != nil {
		return err
	}
	return p.storeAnswer(resp)
}

func ruleWritesOf(rules []PolicyRule) []PolicyRuleWrite {
	writes := make([]PolicyRuleWrite, len(rules))
	for i, rule := range rules {
		writes[i] = ruleWriteOf(rule)
	}
	return writes
}

// AddRules appends rules to the policy's list. It reads the policy and writes the list back with the ETag it read, so a concurrent
// change fails with ErrFailedPrecondition instead of being overwritten; the existing rules keep their IDs.
// The existing rules are sent back as read: the read-only ExcludedTargets of a rule are not carried, and a policy holding a rule
// the API reports with an unspecified decision or action cannot be changed through AddRules or RemoveRule, because the API refuses
// the write. When a write fails, the handle is left as it was.
func (p *Policy) AddRules(ctx context.Context, rules ...PolicyRuleWrite) error {
	if len(rules) == 0 {
		return errors.New("sandbox: Policy.AddRules needs at least one rule")
	}
	return p.replaceRules(ctx, func(current PolicyInfo) ([]PolicyRuleWrite, error) {
		added := make([]PolicyRuleWrite, len(rules))
		for i, rule := range rules {
			added[i] = rule.clone()
		}
		return append(ruleWritesOf(current.Rules), added...), nil
	})
}

// RemoveRule removes the rule with the given ID, under the same ETag check and with the same limits as AddRules; a policy without
// that rule fails with ErrNotFound and nothing is written. When a write fails, the handle is left as it was.
func (p *Policy) RemoveRule(ctx context.Context, ruleID string) error {
	return p.replaceRules(ctx, func(current PolicyInfo) ([]PolicyRuleWrite, error) {
		kept := make([]PolicyRuleWrite, 0, len(current.Rules))
		for _, rule := range current.Rules {
			if rule.ID != ruleID {
				kept = append(kept, ruleWriteOf(rule))
			}
		}
		if len(kept) == len(current.Rules) {
			return nil, fmt.Errorf("sandbox: policy %s has no rule %q: %w", p.id, ruleID, ErrNotFound)
		}
		return kept, nil
	})
}

// Delete deletes the policy; an already-deleted policy succeeds.
func (p *Policy) Delete(ctx context.Context) error {
	ifMatch, err := p.precondition()
	if err != nil {
		return err
	}
	return p.client.delete(ctx, p.id, ifMatch)
}
