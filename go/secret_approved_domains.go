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

// ApprovedDomains returns the domains a token or OAuth secret is approved to be injected into.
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

// ReplaceApprovedDomains unconditionally replaces the secret's approved domains (last writer wins; use ApproveDomains to add).
func (c *SecretsClient) ReplaceApprovedDomains(ctx context.Context, secretID string, domains []string) (SecretApprovedDomains, error) {
	return c.replaceApprovedDomains(ctx, secretID, domains, "")
}

func (c *SecretsClient) replaceApprovedDomains(ctx context.Context, secretID string, domains []string, ifMatch string) (SecretApprovedDomains, error) {
	if err := c.features.require(ctx, "secretapproveddomain.replace"); err != nil {
		return SecretApprovedDomains{}, err
	}
	if domains == nil {
		// The API wants [], not null, for no domains.
		domains = []string{}
	}
	body, err := json.Marshal(wire.SecretApprovedDomainsWrite{Domains: domains})
	if err != nil {
		return SecretApprovedDomains{}, fmt.Errorf("sandbox: encode approved domains: %w", err)
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodPut, path: approvedDomainsPath(secretID), body: body, ifMatch: ifMatch})
	if err != nil {
		return SecretApprovedDomains{}, err
	}
	return decodeApprovedDomains(resp)
}

// ApproveDomains adds domains to the secret's approved set using conditional read-modify-write (up to 3 attempts).
// Domains must be lowercase.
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
