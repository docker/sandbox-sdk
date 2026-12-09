package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

// SecretApprovedDomains is the set of domains a token or oauth_refresh secret is approved to be injected into, when it was read;
// Domains is sorted, and ETag is the set's revision without quotes.
type SecretApprovedDomains struct {
	Domains []string
	ETag    string
}

// approveDomainsAttempts bounds the rounds of read and conditional replace of ApproveDomains while other writers change the set.
const approveDomainsAttempts = 3

func approvedDomainsPath(secretID string) string { return secretPath(secretID) + "/approved-domains" }

func decodeApprovedDomains(resp *response) (SecretApprovedDomains, error) {
	var answer wire.SecretApprovedDomains
	if err := resp.decode(&answer); err != nil {
		return SecretApprovedDomains{}, err
	}
	etag := answer.Etag
	if etag == "" {
		etag = strings.Trim(resp.header.Get("ETag"), `"`)
	}
	return SecretApprovedDomains{Domains: answer.Domains, ETag: etag}, nil
}

// ApprovedDomains reads the domains the secret is approved to be injected into.
// A custom secret is refused with an error that matches ErrUnsupported; a deployment that does not serve the action, such as the hosted API,
// fails the call before any request with ErrNotSupported.
func (c *SecretsClient) ApprovedDomains(ctx context.Context, secretID string) (SecretApprovedDomains, error) {
	if err := c.features.require(ctx, "secretapproveddomain.get"); err != nil {
		return SecretApprovedDomains{}, err
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodGet, path: approvedDomainsPath(secretID)})
	if err != nil {
		return SecretApprovedDomains{}, err
	}
	return decodeApprovedDomains(resp)
}

// ReplaceApprovedDomains replaces the whole set of the secret's approved domains with domains, sent as given, and returns the set stored;
// no domain approves nothing. It never sends If-Match, even under WithConcurrencyChecks, so the last writer wins: to add domains, use ApproveDomains.
// A host may keep one set for all the secrets of a service; there, replacing it through one secret replaces it for the others.
func (c *SecretsClient) ReplaceApprovedDomains(ctx context.Context, secretID string, domains []string) (SecretApprovedDomains, error) {
	return c.replaceApprovedDomains(ctx, secretID, domains, "")
}

func (c *SecretsClient) replaceApprovedDomains(ctx context.Context, secretID string, domains []string, ifMatch string) (SecretApprovedDomains, error) {
	if err := c.features.require(ctx, "secretapproveddomain.replace"); err != nil {
		return SecretApprovedDomains{}, err
	}
	body, err := json.Marshal(wire.SecretApprovedDomainsWrite{Domains: append([]string{}, domains...)})
	if err != nil {
		return SecretApprovedDomains{}, fmt.Errorf("sandbox: encode approved domains: %w", err)
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodPut, path: approvedDomainsPath(secretID), body: body, ifMatch: ifMatch})
	if err != nil {
		return SecretApprovedDomains{}, err
	}
	return decodeApprovedDomains(resp)
}

// ApproveDomains adds domains to the secret's approved domains and returns the resulting set: the call to make when a sandbox create
// is refused with ErrBindingApprovalRequired, before retrying the create. It reads the set and, unless every domain is in it already,
// replaces it with the union under If-Match, whatever WithConcurrencyChecks says. When another writer changed the set in between,
// it reads and tries again, 3 attempts in all, then returns the error, which matches ErrFailedPrecondition.
// Domains are compared and sent as given, never lowercased: the host refuses an entry with an uppercase letter.
// A host may keep one set for all the secrets of a service; there, approving through one secret approves for the others.
func (c *SecretsClient) ApproveDomains(ctx context.Context, secretID string, domains ...string) (SecretApprovedDomains, error) {
	for attempt := 1; ; attempt++ {
		approved, err := c.approveMissingDomains(ctx, secretID, domains)
		if attempt == approveDomainsAttempts || !errors.Is(err, ErrFailedPrecondition) {
			return approved, err
		}
	}
}

func (c *SecretsClient) approveMissingDomains(ctx context.Context, secretID string, domains []string) (SecretApprovedDomains, error) {
	current, err := c.ApprovedDomains(ctx, secretID)
	if err != nil {
		return SecretApprovedDomains{}, err
	}
	missing := slices.DeleteFunc(slices.Clone(domains), func(domain string) bool { return slices.Contains(current.Domains, domain) })
	if len(missing) == 0 {
		return current, nil
	}
	if current.ETag == "" {
		return SecretApprovedDomains{}, fmt.Errorf("sandbox: the approved domains of secret %s were read without an ETag, so they cannot be replaced under If-Match", secretID)
	}
	union := slices.Concat(current.Domains, missing)
	slices.Sort(union)
	return c.replaceApprovedDomains(ctx, secretID, slices.Compact(union), quoted(current.ETag))
}
