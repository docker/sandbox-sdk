package sandbox

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

type declaredCredential struct {
	service, serviceType string
	acceptedTypes        []string
}

// BindDefaultSecrets resolves now the bindings Create sends for a spec that binds no credential: each credential its kits declare bound to its service's
// default secret. The spec it returns without an error is final: a create from it resolves nothing again, even on a deployment that starts serving the
// lookups later, so its replays under one Idempotency-Key send the same request. A spec that binds a credential or carries WithoutAutomaticBinding is returned as it is.
func (c *SandboxesClient) BindDefaultSecrets(ctx context.Context, spec SandboxSpec) (SandboxSpec, error) {
	if spec.withoutAutomaticBinding || len(spec.credentials) > 0 {
		return spec, nil
	}
	served, err := c.servesAutomaticBinding(ctx)
	if err != nil {
		return SandboxSpec{}, err
	}
	resolved := []SpecOption{WithoutAutomaticBinding()}
	if !served {
		return spec.with(resolved), nil
	}
	composition, err := c.kits.Resolve(ctx, spec)
	if err != nil {
		return SandboxSpec{}, fmt.Errorf("sandbox: automatic binding of default secrets: kit preview: %w", err)
	}
	declared := declaredCredentials(composition)
	if len(declared) == 0 {
		return spec.with(resolved), nil
	}
	defaults, err := c.secrets.defaultsByServiceType(ctx)
	if err != nil {
		return SandboxSpec{}, fmt.Errorf("sandbox: automatic binding of default secrets: secret list: %w", err)
	}
	for _, credential := range declared {
		secret, ok := defaults[credential.serviceType]
		if ok && slices.Contains(credential.acceptedTypes, string(secret.Type)) {
			resolved = append(resolved, WithCredential(credential.service, secret.ID))
		}
	}
	return spec.with(resolved), nil
}

func (c *SandboxesClient) servesAutomaticBinding(ctx context.Context) (bool, error) {
	err := c.features.require(ctx, "sandbox.create", "bindings.credentials")
	if err == nil {
		err = c.features.require(ctx, "kit.resolve")
	}
	if err == nil {
		err = c.features.require(ctx, "secret.list")
	}
	if errors.Is(err, ErrNotSupported) {
		return false, nil
	}
	return err == nil, err
}

// declaredCredentials are the credentials of the composition a stored secret answers, one per service in the composition's order,
// each accepting only the secret types every declaration of its service accepts.
func declaredCredentials(composition KitComposition) []declaredCredential {
	var declared []declaredCredential
	for _, capability := range composition.Capabilities {
		binding := capability.Binding
		if capability.Support != CapabilitySupportNeedsBinding || binding == nil || binding.Kind != BindingKindSecret {
			continue
		}
		service := capability.Instance.Service
		i := slices.IndexFunc(declared, func(d declaredCredential) bool { return d.service == service })
		if i < 0 {
			declared = append(declared, declaredCredential{service: service, serviceType: binding.ServiceType, acceptedTypes: slices.Clone(binding.AcceptedSecretTypes)})
			continue
		}
		declared[i].acceptedTypes = slices.DeleteFunc(declared[i].acceptedTypes, func(secretType string) bool {
			return !slices.Contains(binding.AcceptedSecretTypes, secretType)
		})
	}
	return declared
}

func (c *SecretsClient) defaultsByServiceType(ctx context.Context) (map[string]SecretInfo, error) {
	defaults := map[string]SecretInfo{}
	for secret, err := range c.List(ctx, SecretListOptions{}) {
		if err != nil {
			return nil, err
		}
		if info := secret.state.current(); info.Default {
			defaults[info.ServiceType] = info
		}
	}
	return defaults, nil
}
