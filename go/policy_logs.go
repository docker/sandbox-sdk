package sandbox

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

type PolicyLogEntryDecision string

const (
	PolicyLogEntryDecisionUnspecified PolicyLogEntryDecision = "unspecified"
	PolicyLogEntryDecisionAllowed     PolicyLogEntryDecision = "allowed"
	PolicyLogEntryDecisionBlocked     PolicyLogEntryDecision = "blocked"
)

type PolicyLogEntryDomain string

const (
	PolicyLogEntryDomainUnspecified PolicyLogEntryDomain = "unspecified"
	PolicyLogEntryDomainNetwork     PolicyLogEntryDomain = "network"
)

// PolicyLogEntry is one aggregated decision of the policy engine about a resource.
// The time fields are zero and Count is 0 when the API does not report them.
type PolicyLogEntry struct {
	Resource    string
	Decision    PolicyLogEntryDecision
	ProxyType   string
	Rule        string
	Reason      string
	Domain      PolicyLogEntryDomain
	SandboxID   string
	FirstSeenAt time.Time
	LastSeenAt  time.Time
	Count       int64
}

const (
	policyLogPageSize              = 100
	policyLogFollowWindow          = 5 * time.Minute
	defaultPolicyLogFollowInterval = 10 * time.Second
)

// ListPolicyLogsOptions filters the policy log reads. LastSeenAtFrom is inclusive and LastSeenAtBefore exclusive; a zero field is not sent.
type ListPolicyLogsOptions struct {
	Domain           PolicyLogEntryDomain
	LastSeenAtFrom   time.Time
	LastSeenAtBefore time.Time
}

func (o ListPolicyLogsOptions) filter() string {
	var terms []string
	if o.Domain != "" {
		terms = append(terms, "domain="+string(o.Domain))
	}
	if !o.LastSeenAtFrom.IsZero() {
		terms = append(terms, "last_seen_at>="+o.LastSeenAtFrom.UTC().Format(time.RFC3339Nano))
	}
	if !o.LastSeenAtBefore.IsZero() {
		terms = append(terms, "last_seen_at<"+o.LastSeenAtBefore.UTC().Format(time.RFC3339Nano))
	}
	return strings.Join(terms, ",")
}

func (o ListPolicyLogsOptions) query(pageCursor string) (url.Values, error) {
	if strings.Contains(string(o.Domain), ",") {
		return nil, fmt.Errorf("sandbox: filter value %q contains a comma", o.Domain)
	}
	query := url.Values{"limit": {strconv.Itoa(policyLogPageSize)}}
	if filter := o.filter(); filter != "" {
		query.Set("filter", filter)
	}
	if pageCursor != "" {
		query.Set("page_cursor", pageCursor)
	}
	return query, nil
}

func policyLogEntryOf(w wire.PolicyLogEntry) PolicyLogEntry {
	return PolicyLogEntry{
		Resource:    w.Resource,
		Decision:    PolicyLogEntryDecision(w.Decision),
		ProxyType:   valueOf(w.ProxyType),
		Rule:        valueOf(w.Rule),
		Reason:      valueOf(w.Reason),
		Domain:      PolicyLogEntryDomain(w.Domain),
		SandboxID:   valueOf(w.SandboxId),
		FirstSeenAt: valueOf(w.FirstSeenAt),
		LastSeenAt:  valueOf(w.LastSeenAt),
		Count:       valueOf(w.Count),
	}
}

type policyLogPageFetcher func(ctx context.Context, query url.Values) (*response, error)

func readPolicyLogs(ctx context.Context, opts ListPolicyLogsOptions, fetch policyLogPageFetcher) ([]PolicyLogEntry, error) {
	var entries []PolicyLogEntry
	pageCursor := ""
	for {
		query, err := opts.query(pageCursor)
		if err != nil {
			return nil, err
		}
		resp, err := fetch(ctx, query)
		if err != nil {
			return nil, err
		}
		var list wire.PolicyLogList
		if err := resp.decode(&list); err != nil {
			return nil, err
		}
		for _, entry := range list.PolicyLogs {
			entries = append(entries, policyLogEntryOf(entry))
		}
		pageCursor = valueOf(list.NextPageCursor)
		if pageCursor == "" {
			return entries, nil
		}
	}
}

type followPolicyLogsOptions struct {
	interval time.Duration
	since    time.Time
}

// FollowPolicyLogsOption is accepted by Sandbox.FollowPolicyLogs and PoliciesClient.FollowLogs.
type FollowPolicyLogsOption func(*followPolicyLogsOptions)

// WithFollowPolicyLogsInterval sets the wait between two reads of the log (default 10s); it must be positive.
func WithFollowPolicyLogsInterval(interval time.Duration) FollowPolicyLogsOption {
	return func(o *followPolicyLogsOptions) { o.interval = interval }
}

// WithFollowPolicyLogsSince sets the time from which entries are reported (default: the time of the call, read on the caller's clock).
// Set it a little earlier if that clock may run ahead of the server's. A follow never looks further back than the last 5 minutes, whatever the time given.
func WithFollowPolicyLogsSince(since time.Time) FollowPolicyLogsOption {
	return func(o *followPolicyLogsOptions) { o.since = since }
}

type policyLogKey struct {
	sandboxID   string
	domain      PolicyLogEntryDomain
	resource    string
	decision    PolicyLogEntryDecision
	proxyType   string
	rule        string
	reason      string
	firstSeenAt int64
}

type policyLogState struct {
	count      int64
	lastSeenAt time.Time
}

func policyLogKeyOf(e PolicyLogEntry) policyLogKey {
	return policyLogKey{e.SandboxID, e.Domain, e.Resource, e.Decision, e.ProxyType, e.Rule, e.Reason, e.FirstSeenAt.UnixNano()}
}

func followPolicyLogs(ctx context.Context, opts []FollowPolicyLogsOption, fetch policyLogPageFetcher) iter.Seq2[PolicyLogEntry, error] {
	o := followPolicyLogsOptions{interval: defaultPolicyLogFollowInterval, since: time.Now()}
	for _, opt := range opts {
		opt(&o)
	}
	return func(yield func(PolicyLogEntry, error) bool) {
		if o.interval <= 0 {
			yield(PolicyLogEntry{}, errors.New("sandbox: WithFollowPolicyLogsInterval needs a positive duration"))
			return
		}
		emitted := map[policyLogKey]policyLogState{}
		for {
			bound := o.since
			if windowStart := time.Now().Add(-policyLogFollowWindow); windowStart.After(bound) {
				bound = windowStart
			}
			read, err := readPolicyLogs(ctx, ListPolicyLogsOptions{LastSeenAtFrom: bound}, fetch)
			if err != nil {
				if ctxErr := ctx.Err(); ctxErr != nil {
					err = ctxErr
				}
				yield(PolicyLogEntry{}, err)
				return
			}
			for _, entry := range changedPolicyLogs(read, emitted) {
				emitted[policyLogKeyOf(entry)] = policyLogState{entry.Count, entry.LastSeenAt}
				if !yield(entry, nil) {
					return
				}
			}
			for key, state := range emitted {
				if state.lastSeenAt.Before(bound) {
					delete(emitted, key)
				}
			}
			if err := sleep(ctx, o.interval); err != nil {
				yield(PolicyLogEntry{}, err)
				return
			}
		}
	}
}

// latestPerPolicyLog keeps one entry per identity, the latest seen: the log can shift between two pages of one read and repeat an entry.
func latestPerPolicyLog(read []PolicyLogEntry) []PolicyLogEntry {
	var latest []PolicyLogEntry
	position := map[policyLogKey]int{}
	for _, entry := range read {
		key := policyLogKeyOf(entry)
		i, repeated := position[key]
		switch {
		case !repeated:
			position[key] = len(latest)
			latest = append(latest, entry)
		case entry.LastSeenAt.After(latest[i].LastSeenAt), entry.LastSeenAt.Equal(latest[i].LastSeenAt) && entry.Count > latest[i].Count:
			latest[i] = entry
		}
	}
	return latest
}

func changedPolicyLogs(read []PolicyLogEntry, emitted map[policyLogKey]policyLogState) []PolicyLogEntry {
	var changed []PolicyLogEntry
	for _, entry := range latestPerPolicyLog(read) {
		state, seen := emitted[policyLogKeyOf(entry)]
		if !seen || state.count != entry.Count || !state.lastSeenAt.Equal(entry.LastSeenAt) {
			changed = append(changed, entry)
		}
	}
	slices.SortStableFunc(changed, func(a, b PolicyLogEntry) int { return a.LastSeenAt.Compare(b.LastSeenAt) })
	return changed
}

func (c *PoliciesClient) fetchLogPage(ctx context.Context, query url.Values) (*response, error) {
	if err := c.features.require(ctx, "networkpolicy.list_policy_logs"); err != nil {
		return nil, err
	}
	return c.tr.do(ctx, request{method: http.MethodGet, path: "/v0/policy-logs", query: query})
}

// Logs returns the policy log entries of every sandbox of the account that match opts, most recently seen first, reading every page.
// Without LastSeenAtFrom it returns the whole retained log, which can be large. An entry shows up about a minute after the traffic it records.
func (c *PoliciesClient) Logs(ctx context.Context, opts ListPolicyLogsOptions) ([]PolicyLogEntry, error) {
	return readPolicyLogs(ctx, opts, c.fetchLogPage)
}

// FollowLogs yields the new and the changed policy log entries of every sandbox of the account, until the loop is left, ctx ends or a read fails.
// Nothing is requested before the loop starts, and the sequence starts no goroutine. The sequence ends after yielding one error: ctx's error once ctx ends, otherwise the error of the first read that failed, which is not retried.
// It reads the log immediately, then every interval, and yields an entry again when its count or last-seen time changed; within one read the oldest last-seen time comes first.
// An entry shows up about a minute after the traffic it records, so a read looks back 5 minutes at most. Ranging over the sequence again starts a new follow.
func (c *PoliciesClient) FollowLogs(ctx context.Context, opts ...FollowPolicyLogsOption) iter.Seq2[PolicyLogEntry, error] {
	return followPolicyLogs(ctx, opts, c.fetchLogPage)
}

func (s *Sandbox) fetchPolicyLogPage(ctx context.Context, query url.Values) (*response, error) {
	return s.action(ctx, "networkpolicy.list_sandbox_policy_logs", request{method: http.MethodGet, path: sandboxPath(s.id) + "/policy-logs", query: query})
}

// PolicyLogs returns the sandbox's policy log entries that match opts, most recently seen first, reading every page.
// Without LastSeenAtFrom it returns the whole retained log, which can be large. An entry shows up about a minute after the traffic it records.
func (s *Sandbox) PolicyLogs(ctx context.Context, opts ListPolicyLogsOptions) ([]PolicyLogEntry, error) {
	return readPolicyLogs(ctx, opts, s.fetchPolicyLogPage)
}

// FollowPolicyLogs is PoliciesClient.FollowLogs for the policy log of the sandbox.
func (s *Sandbox) FollowPolicyLogs(ctx context.Context, opts ...FollowPolicyLogsOption) iter.Seq2[PolicyLogEntry, error] {
	return followPolicyLogs(ctx, opts, s.fetchPolicyLogPage)
}
