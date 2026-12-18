package sandbox_test

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const (
	tinyFollowInterval = time.Millisecond
	followTestTimeout  = 10 * time.Second
)

func followedEntryJSON(resource string, count int, lastSeenAt time.Time) string {
	return fmt.Sprintf(`{"resource":%q,"decision":"allowed","domain":"network","sandbox_id":"sbx1","first_seen_at":"2026-12-01T10:00:00Z","last_seen_at":%q,"count":%d}`,
		resource, lastSeenAt.UTC().Format(time.RFC3339Nano), count)
}

// policyLogFeed serves the log by poll: the n-th request without a page cursor is poll n.
type policyLogFeed struct {
	mu     sync.Mutex
	polls  int
	bounds []time.Time
	terms  [][]string
	served []time.Time
	// body returns the page for the poll and cursor
	body   func(poll int, pageCursor string) string
	onPoll func(poll int)
}

func (f *policyLogFeed) handler(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	pageCursor := query.Get("page_cursor")
	f.mu.Lock()
	if pageCursor == "" {
		f.polls++
		f.served = append(f.served, time.Now())
		f.bounds = append(f.bounds, lowerBoundOf(query))
		f.terms = append(f.terms, strings.Split(query.Get("filter"), ","))
	}
	poll := f.polls
	f.mu.Unlock()
	if f.onPoll != nil && pageCursor == "" {
		f.onPoll(poll)
	}
	writeJSON(w, http.StatusOK, f.body(poll, pageCursor))
}

func (f *policyLogFeed) pollCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.polls
}

func lowerBoundOf(query url.Values) time.Time {
	for term := range strings.SplitSeq(query.Get("filter"), ",") {
		if value, ok := strings.CutPrefix(term, "last_seen_at>="); ok {
			bound, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return time.Time{}
			}
			return bound
		}
	}
	return time.Time{}
}

func pollsOf(bodies ...[]string) func(poll int, pageCursor string) string {
	return func(poll int, _ string) string {
		if poll > len(bodies) {
			poll = len(bodies)
		}
		return policyLogPageJSON("", bodies[poll-1]...)
	}
}

// recentTime is later than any time the follow starts from, as the server only returns entries seen after the lower bound.
func recentTime(secondsAgo int) time.Time {
	return time.Now().Add(time.Minute - time.Duration(secondsAgo)*time.Second)
}

// followUntilPoll follows the log with a tiny interval, stops it when the poll after lastPoll arrives, and returns what was yielded and how the sequence ended.
func followUntilPoll(t *testing.T, call policyLogCall, feed *policyLogFeed, lastPoll int, opts ...sandbox.FollowPolicyLogsOption) ([]sandbox.PolicyLogEntry, error) {
	t.Helper()
	client, box, _ := policyClient(t, networkPolicyFeaturesJSON, feed.handler)
	ctx, cancel := context.WithTimeout(context.Background(), followTestTimeout)
	defer cancel()
	feed.onPoll = func(poll int) {
		if poll == lastPoll+1 {
			cancel()
		}
	}

	return collectPolicyLogs(call.follow(ctx, client, box, append([]sandbox.FollowPolicyLogsOption{sandbox.WithFollowPolicyLogsInterval(tinyFollowInterval)}, opts...)...))
}

// collectPolicyLogs ranges over the sequence until it ends, and returns the entries yielded before the error that ended it.
func collectPolicyLogs(follow iter.Seq2[sandbox.PolicyLogEntry, error]) ([]sandbox.PolicyLogEntry, error) {
	var collected []sandbox.PolicyLogEntry
	for entry, err := range follow {
		if err != nil {
			return collected, err
		}
		collected = append(collected, entry)
	}
	return collected, nil
}

func firstOf(follow iter.Seq2[sandbox.PolicyLogEntry, error]) (sandbox.PolicyLogEntry, error) {
	for entry, err := range follow {
		return entry, err
	}
	return sandbox.PolicyLogEntry{}, nil
}

func resourcesAndCounts(entries []sandbox.PolicyLogEntry) []string {
	var described []string
	for _, entry := range entries {
		described = append(described, fmt.Sprintf("%s x%d", entry.Resource, entry.Count))
	}
	return described
}

func expectEmitted(t *testing.T, entries []sandbox.PolicyLogEntry, want ...string) {
	t.Helper()
	got := resourcesAndCounts(entries)
	if strings.Join(got, ", ") != strings.Join(want, ", ") {
		t.Fatalf("emitted = %v, want %v", got, want)
	}
}

func TestFollowPolicyLogsEmitsTheNewEntriesOfAPollOldestLastSeenFirst(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf([]string{
				followedEntryJSON("middle.example", 1, recentTime(5)),
				followedEntryJSON("newest.example", 1, recentTime(1)),
				followedEntryJSON("oldest.example", 1, recentTime(9)),
			})}

			emitted, err := followUntilPoll(t, call, feed, 1)

			if !errors.Is(err, context.Canceled) {
				t.Fatalf("err = %v", err)
			}
			expectEmitted(t, emitted, "oldest.example x1", "middle.example x1", "newest.example x1")
		})
	}
}

func TestFollowPolicyLogsEmitsAnEntryThatFirstShowsUpInALaterPoll(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			a, b := followedEntryJSON("a.example", 1, recentTime(9)), followedEntryJSON("b.example", 1, recentTime(2))
			feed := &policyLogFeed{body: pollsOf([]string{a}, []string{b, a})}

			emitted, _ := followUntilPoll(t, call, feed, 2)

			expectEmitted(t, emitted, "a.example x1", "b.example x1")
		})
	}
}

func TestFollowPolicyLogsDoesNotEmitAnUnchangedEntryAgain(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			entry := followedEntryJSON("a.example", 3, recentTime(9))
			feed := &policyLogFeed{body: pollsOf([]string{entry}, []string{entry}, []string{entry})}

			emitted, _ := followUntilPoll(t, call, feed, 3)

			expectEmitted(t, emitted, "a.example x3")
		})
	}
}

func TestFollowPolicyLogsEmitsAnEntryAgainWhenOnlyItsCountChanged(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			lastSeen := recentTime(9)
			feed := &policyLogFeed{body: pollsOf(
				[]string{followedEntryJSON("a.example", 1, lastSeen)},
				[]string{followedEntryJSON("a.example", 2, lastSeen)},
			)}

			emitted, _ := followUntilPoll(t, call, feed, 2)

			expectEmitted(t, emitted, "a.example x1", "a.example x2")
		})
	}
}

func TestFollowPolicyLogsEmitsAnEntryAgainWhenOnlyItsLastSeenChanged(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf(
				[]string{followedEntryJSON("a.example", 1, recentTime(9))},
				[]string{followedEntryJSON("a.example", 1, recentTime(4))},
			)}

			emitted, _ := followUntilPoll(t, call, feed, 2)

			expectEmitted(t, emitted, "a.example x1", "a.example x1")
		})
	}
}

func TestFollowPolicyLogsTellsEntriesApartByEveryAggregationField(t *testing.T) {
	variants := map[string]string{
		"resource":      `{"resource":"other.example","decision":"allowed","domain":"network","sandbox_id":"sbx1","first_seen_at":"2026-12-01T10:00:00Z","last_seen_at":"%s","count":1}`,
		"decision":      `{"resource":"a.example","decision":"blocked","domain":"network","sandbox_id":"sbx1","first_seen_at":"2026-12-01T10:00:00Z","last_seen_at":"%s","count":1}`,
		"sandbox":       `{"resource":"a.example","decision":"allowed","domain":"network","sandbox_id":"sbx2","first_seen_at":"2026-12-01T10:00:00Z","last_seen_at":"%s","count":1}`,
		"proxy type":    `{"resource":"a.example","decision":"allowed","domain":"network","sandbox_id":"sbx1","proxy_type":"forward","first_seen_at":"2026-12-01T10:00:00Z","last_seen_at":"%s","count":1}`,
		"rule":          `{"resource":"a.example","decision":"allowed","domain":"network","sandbox_id":"sbx1","rule":"r1","first_seen_at":"2026-12-01T10:00:00Z","last_seen_at":"%s","count":1}`,
		"reason":        `{"resource":"a.example","decision":"allowed","domain":"network","sandbox_id":"sbx1","reason":"why","first_seen_at":"2026-12-01T10:00:00Z","last_seen_at":"%s","count":1}`,
		"first seen at": `{"resource":"a.example","decision":"allowed","domain":"network","sandbox_id":"sbx1","first_seen_at":"2026-12-01T11:00:00Z","last_seen_at":"%s","count":1}`,
	}
	lastSeen := recentTime(9)

	for name, variant := range variants {
		t.Run(name, func(t *testing.T) {
			base := followedEntryJSON("a.example", 1, lastSeen)
			feed := &policyLogFeed{body: pollsOf(
				[]string{base},
				[]string{base, fmt.Sprintf(variant, lastSeen.UTC().Format(time.RFC3339Nano))},
			)}

			emitted, _ := followUntilPoll(t, policyLogCalls[0], feed, 2)

			if len(emitted) != 2 {
				t.Fatalf("emitted = %v", resourcesAndCounts(emitted))
			}
		})
	}
}

func TestFollowPolicyLogsReadsEveryPageOfAPoll(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: func(_ int, pageCursor string) string {
				if pageCursor == "" {
					return policyLogPageJSON("c2", followedEntryJSON("a.example", 1, recentTime(2)))
				}
				return policyLogPageJSON("", followedEntryJSON("b.example", 1, recentTime(8)))
			}}

			emitted, _ := followUntilPoll(t, call, feed, 1)

			expectEmitted(t, emitted, "b.example x1", "a.example x1")
		})
	}
}

func TestFollowPolicyLogsEmitsOnceAnEntryThatAPageRepeatsOnTheNextPage(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			a := followedEntryJSON("a.example", 1, recentTime(2))
			feed := &policyLogFeed{body: func(_ int, pageCursor string) string {
				if pageCursor == "" {
					return policyLogPageJSON("c2", a)
				}
				return policyLogPageJSON("", a, followedEntryJSON("b.example", 1, recentTime(8)))
			}}

			emitted, _ := followUntilPoll(t, call, feed, 1)

			expectEmitted(t, emitted, "b.example x1", "a.example x1")
		})
	}
}

func TestFollowPolicyLogsEmitsOnlyTheLatestStateOfAnEntryThatAPageRepeatsChanged(t *testing.T) {
	tied, older, newer := recentTime(5), recentTime(7), recentTime(3)
	page1 := []string{
		followedEntryJSON("tie-count-first.example", 2, tied),
		followedEntryJSON("tie-count-second.example", 1, tied),
		followedEntryJSON("later-second.example", 1, older),
		followedEntryJSON("later-first.example", 1, newer),
	}
	page2 := []string{
		followedEntryJSON("tie-count-first.example", 1, tied),
		followedEntryJSON("tie-count-second.example", 2, tied),
		followedEntryJSON("later-second.example", 2, newer),
		followedEntryJSON("later-first.example", 3, older),
	}

	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: func(_ int, pageCursor string) string {
				if pageCursor == "" {
					return policyLogPageJSON("c2", page1...)
				}
				return policyLogPageJSON("", page2...)
			}}

			emitted, _ := followUntilPoll(t, call, feed, 1)

			expectEmitted(t, emitted, "tie-count-first.example x2", "tie-count-second.example x2", "later-second.example x2", "later-first.example x1")
		})
	}
}

func TestFollowPolicyLogsEmitsOnceAnEntryAlreadySeenThatStaysInsideTheWindow(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			entry := followedEntryJSON("a.example", 1, time.Now().Add(-time.Minute))
			feed := &policyLogFeed{body: pollsOf([]string{entry})}

			emitted, _ := followUntilPoll(t, call, feed, 3, sandbox.WithFollowPolicyLogsSince(time.Now().Add(-2*time.Minute)))

			expectEmitted(t, emitted, "a.example x1")
		})
	}
}

func TestFollowPolicyLogsForgetsAnEntryOnceItIsOlderThanTheWindow(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			stale := followedEntryJSON("stale.example", 1, time.Now().Add(-10*time.Minute))
			feed := &policyLogFeed{body: pollsOf([]string{stale})}

			emitted, _ := followUntilPoll(t, call, feed, 3)

			expectEmitted(t, emitted, "stale.example x1", "stale.example x1", "stale.example x1")
		})
	}
}

func TestFollowPolicyLogsForgetsAnEntryOlderThanTheWindowEvenWhenSinceIsOlderStill(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			stale := followedEntryJSON("stale.example", 1, time.Now().Add(-10*time.Minute))
			feed := &policyLogFeed{body: pollsOf([]string{stale})}

			emitted, _ := followUntilPoll(t, call, feed, 2, sandbox.WithFollowPolicyLogsSince(time.Now().Add(-time.Hour)))

			expectEmitted(t, emitted, "stale.example x1", "stale.example x1")
		})
	}
}

func TestFollowPolicyLogsReadsFromTheSinceTimeWhenItIsWithinTheWindow(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			since := time.Now().Add(-time.Minute)
			feed := &policyLogFeed{body: pollsOf(nil)}

			if _, err := followUntilPoll(t, call, feed, 1, sandbox.WithFollowPolicyLogsSince(since)); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}

			if !feed.bounds[0].Equal(since) {
				t.Fatalf("lower bound = %v, want %v", feed.bounds[0], since)
			}
		})
	}
}

func TestFollowPolicyLogsNeverLooksFurtherBackThanTheWindow(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf(nil)}
			before := time.Now()

			if _, err := followUntilPoll(t, call, feed, 1, sandbox.WithFollowPolicyLogsSince(before.Add(-time.Hour))); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}

			if bound := feed.bounds[0]; bound.Before(before.Add(-5*time.Minute)) || bound.After(feed.served[0].Add(-5*time.Minute)) {
				t.Fatalf("lower bound = %v, called at %v and served at %v", bound, before, feed.served[0])
			}
		})
	}
}

func TestFollowPolicyLogsFiltersOnTheLowerBoundOnly(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf(nil)}

			if _, err := followUntilPoll(t, call, feed, 1); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}

			if terms := feed.terms[0]; len(terms) != 1 || !strings.HasPrefix(terms[0], "last_seen_at>=") {
				t.Fatalf("filter terms = %v", terms)
			}
		})
	}
}

func TestFollowPolicyLogsStartsAtTheTimeOfTheCallByDefault(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf(nil)}
			before := time.Now()

			if _, err := followUntilPoll(t, call, feed, 1); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}

			if bound := feed.bounds[0]; bound.Before(before) || bound.After(feed.served[0]) {
				t.Fatalf("lower bound = %v, called at %v and served at %v", bound, before, feed.served[0])
			}
		})
	}
}

func TestFollowPolicyLogsRequestsNothingBeforeTheLoopStarts(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf(nil)}
			client, box, log := policyClient(t, networkPolicyFeaturesJSON, feed.handler)

			_ = call.follow(context.Background(), client, box)
			time.Sleep(50 * time.Millisecond)

			if polls, requests := feed.pollCount(), requestsAfterTheSandboxRead(log); polls != 0 || len(requests) != 0 {
				t.Fatalf("polls = %d, requests = %v", polls, requests)
			}
		})
	}
}

func TestFollowPolicyLogsStartsAtTheTimeOfTheCallNotOfTheLoop(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf(nil)}
			client, box, _ := policyClient(t, networkPolicyFeaturesJSON, feed.handler)
			ctx, cancel := context.WithTimeout(context.Background(), followTestTimeout)
			defer cancel()
			feed.onPoll = func(int) { cancel() }
			beforeTheCall := time.Now()

			follow := call.follow(ctx, client, box)
			time.Sleep(100 * time.Millisecond)
			_, _ = collectPolicyLogs(follow)

			if bound := feed.bounds[0]; bound.Before(beforeTheCall) || bound.After(beforeTheCall.Add(50*time.Millisecond)) {
				t.Fatalf("lower bound = %v, called at %v", bound, beforeTheCall)
			}
		})
	}
}

func TestFollowPolicyLogsReadsImmediatelyThenOnEveryInterval(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf([]string{followedEntryJSON("a.example", 1, recentTime(3))})}
			client, box, _ := policyClient(t, networkPolicyFeaturesJSON, feed.handler)
			ctx, cancel := context.WithTimeout(context.Background(), followTestTimeout)
			defer cancel()

			entry, err := firstOf(call.follow(ctx, client, box, sandbox.WithFollowPolicyLogsInterval(time.Hour)))

			if err != nil || entry.Resource != "a.example" {
				t.Fatalf("entry = %+v, err = %v", entry, err)
			}
			if polls := feed.pollCount(); polls != 1 {
				t.Fatalf("polls = %d", polls)
			}
		})
	}
}

func TestFollowPolicyLogsWaitsLongBetweenReadsByDefault(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf(nil)}
			client, box, _ := policyClient(t, networkPolicyFeaturesJSON, feed.handler)
			ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
			defer cancel()

			_, _ = collectPolicyLogs(call.follow(ctx, client, box))

			if polls := feed.pollCount(); polls != 1 {
				t.Fatalf("polls = %d", polls)
			}
		})
	}
}

func TestFollowPolicyLogsKeepsPollingUntilTheContextEnds(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf(nil)}

			_, err := followUntilPoll(t, call, feed, 5)

			if !errors.Is(err, context.Canceled) || feed.pollCount() < 6 {
				t.Fatalf("err = %v after %d polls", err, feed.pollCount())
			}
		})
	}
}

func TestFollowPolicyLogsYieldsTheContextErrorItselfOnceAndEnds(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf(nil)}
			client, box, _ := policyClient(t, networkPolicyFeaturesJSON, feed.handler)
			ctx, cancel := context.WithTimeout(context.Background(), followTestTimeout)
			defer cancel()
			feed.onPoll = func(poll int) {
				if poll == 2 {
					cancel()
				}
			}

			var errs []error
			for _, err := range call.follow(ctx, client, box, sandbox.WithFollowPolicyLogsInterval(tinyFollowInterval)) {
				errs = append(errs, err)
			}

			if len(errs) != 1 || errs[0] != context.Canceled {
				t.Fatalf("errors = %#v, want context.Canceled itself once", errs)
			}
		})
	}
}

func TestFollowPolicyLogsYieldsTheDeadlineErrorWhenTheContextTimesOut(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf(nil)}
			client, box, _ := policyClient(t, networkPolicyFeaturesJSON, feed.handler)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer cancel()

			_, err := collectPolicyLogs(call.follow(ctx, client, box, sandbox.WithFollowPolicyLogsInterval(time.Hour)))

			if err != context.DeadlineExceeded {
				t.Fatalf("err = %#v, want context.DeadlineExceeded itself", err)
			}
		})
	}
}

func TestFollowPolicyLogsYieldsTheErrorOfTheFirstFailedReadOnceWithoutRetrying(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			var reads int
			var mu sync.Mutex
			client, box, _ := policyClient(t, networkPolicyFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
				mu.Lock()
				reads++
				read := reads
				mu.Unlock()
				if read == 1 {
					writeJSON(w, http.StatusOK, policyLogPageJSON("", followedEntryJSON("a.example", 1, recentTime(3))))
					return
				}
				serveError(http.StatusBadRequest, "", errorEnvelope("invalid_argument", ""))(w, nil)
			})
			ctx, cancel := context.WithTimeout(context.Background(), followTestTimeout)
			defer cancel()

			var entries []sandbox.PolicyLogEntry
			var errs []error
			for entry, err := range call.follow(ctx, client, box, sandbox.WithFollowPolicyLogsInterval(tinyFollowInterval)) {
				if err != nil {
					errs = append(errs, err)
					continue
				}
				entries = append(entries, entry)
			}

			var apiErr *sandbox.Error
			if len(errs) != 1 || !errors.As(errs[0], &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
				t.Fatalf("errors = %v", errs)
			}
			expectEmitted(t, entries, "a.example x1")
			mu.Lock()
			defer mu.Unlock()
			if reads != 2 {
				t.Fatalf("reads = %d, want 2", reads)
			}
		})
	}
}

func TestFollowPolicyLogsRefuseANonPositiveIntervalBeforeAnyRequest(t *testing.T) {
	for _, call := range policyLogCalls {
		for _, interval := range []time.Duration{0, -time.Second} {
			t.Run(fmt.Sprintf("%s/%v", call.name, interval), func(t *testing.T) {
				client, box, log := policyClient(t, networkPolicyFeaturesJSON, serveAnEmptyPolicyLog)

				entries, err := collectPolicyLogs(call.follow(context.Background(), client, box, sandbox.WithFollowPolicyLogsInterval(interval)))

				if err == nil || !strings.Contains(err.Error(), "positive") || len(entries) != 0 || len(requestsAfterTheSandboxRead(log)) != 0 {
					t.Fatalf("err = %v, entries = %v, requests = %v", err, entries, requestsAfterTheSandboxRead(log))
				}
			})
		}
	}
}

func TestFollowPolicyLogsLeavingTheLoopStopsEveryRequestAndLeavesNoGoroutine(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf([]string{followedEntryJSON("a.example", 1, recentTime(3))})}
			client, box, _ := policyClient(t, networkPolicyFeaturesJSON, feed.handler)
			ctx, cancel := context.WithTimeout(context.Background(), followTestTimeout)
			defer cancel()

			if _, err := firstOf(call.follow(ctx, client, box, sandbox.WithFollowPolicyLogsInterval(tinyFollowInterval))); err != nil {
				t.Fatal(err)
			}
			pollsAtExit := feed.pollCount()
			time.Sleep(50 * time.Millisecond)

			if polls := feed.pollCount(); polls != pollsAtExit {
				t.Fatalf("polls = %d after leaving the loop at %d", polls, pollsAtExit)
			}
			stacks := make([]byte, 1<<20)
			stacks = stacks[:runtime.Stack(stacks, true)]
			for _, frame := range []string{"sdk/go.followPolicyLogs", "sdk/go.(*Sandbox).FollowPolicyLogs", "sdk/go.(*PoliciesClient).FollowLogs"} {
				if strings.Contains(string(stacks), frame) {
					t.Fatalf("a goroutine still runs %s:\n%s", frame, stacks)
				}
			}
		})
	}
}

func TestFollowPolicyLogsRangingAgainStartsANewFollow(t *testing.T) {
	for _, call := range policyLogCalls {
		t.Run(call.name, func(t *testing.T) {
			feed := &policyLogFeed{body: pollsOf([]string{followedEntryJSON("a.example", 1, recentTime(3))})}
			client, box, _ := policyClient(t, networkPolicyFeaturesJSON, feed.handler)
			ctx, cancel := context.WithTimeout(context.Background(), followTestTimeout)
			defer cancel()
			follow := call.follow(ctx, client, box, sandbox.WithFollowPolicyLogsInterval(tinyFollowInterval))

			first, errFirst := firstOf(follow)
			second, errSecond := firstOf(follow)

			if errFirst != nil || errSecond != nil || first.Resource != "a.example" || second.Resource != "a.example" || feed.pollCount() != 2 {
				t.Fatalf("first = %+v (%v), second = %+v (%v), polls = %d", first, errFirst, second, errSecond, feed.pollCount())
			}
		})
	}
}
