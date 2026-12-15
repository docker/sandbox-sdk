package sandbox

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

type OnTimeout string

const (
	OnTimeoutDelete  OnTimeout = "delete"
	OnTimeoutStop    OnTimeout = "stop"
	OnTimeoutRestart OnTimeout = "restart"
)

// StorageRole is the role a host path takes in the sandbox.
type StorageRole string

const (
	StorageRoleWorkspace  StorageRole = "workspace"
	StorageRoleAttachment StorageRole = "attachment"
)

// StorageMount mounts an absolute host path, unique within one create, into the sandbox.
type StorageMount struct {
	Role     StorageRole
	HostPath string
	ReadOnly bool
}

type kitSpec struct {
	ref  string
	args map[string]string
}

type credentialSpec struct {
	service, secretID string
	secret            *InlineSecret
}

type volumeSpec struct{ path, volumeID string }

// SandboxSpec is an immutable sandbox specification built by NewSpec.
type SandboxSpec struct {
	kits                    []kitSpec
	credentials             []credentialSpec
	volumes                 []volumeSpec
	storageMounts           []StorageMount
	policyIDs               []string
	platformOS              string
	platformArch            string
	environment             map[string]string
	labels                  map[string]string
	cpus                    int
	memoryMiB               int
	size                    Size
	timeout                 time.Duration
	onTimeout               OnTimeout
	withoutAutomaticBinding bool
}

// SpecOption is accepted by NewSpec and by every call that takes a CreateOption.
type SpecOption func(*SandboxSpec)

// NewSpec builds a SandboxSpec; omitting kits selects the deployment's default workload.
func NewSpec(opts ...SpecOption) SandboxSpec { return SandboxSpec{}.with(opts) }

// with returns a copy of the spec with the options applied; the copy shares no backing array the options append to.
func (s SandboxSpec) with(opts []SpecOption) SandboxSpec {
	s.kits = slices.Clip(s.kits)
	s.credentials = slices.Clip(s.credentials)
	s.volumes = slices.Clip(s.volumes)
	s.storageMounts = slices.Clip(s.storageMounts)
	s.policyIDs = slices.Clip(s.policyIDs)
	for _, opt := range opts {
		opt(&s)
	}
	return s
}

func WithSpecKit(ref string) SpecOption { return WithSpecKitArgs(ref, nil) }

func WithSpecKitArgs(ref string, args map[string]string) SpecOption {
	return func(s *SandboxSpec) { s.kits = append(s.kits, kitSpec{ref: ref, args: maps.Clone(args)}) }
}

// WithSpecCredential binds a stored secret to a kit-declared credential.
func WithSpecCredential(service, secretID string) SpecOption {
	return func(s *SandboxSpec) {
		s.credentials = append(s.credentials, credentialSpec{service: service, secretID: secretID})
	}
}

// WithSpecInlineSecret creates a sandbox-scoped secret and binds it to a kit-declared credential.
func WithSpecInlineSecret(service string, secret InlineSecret) SpecOption {
	return func(s *SandboxSpec) {
		s.credentials = append(s.credentials, credentialSpec{service: service, secret: &secret})
	}
}

// WithoutSpecAutomaticBinding disables automatic binding of the account's default secrets on Create.
func WithoutSpecAutomaticBinding() SpecOption {
	return func(s *SandboxSpec) { s.withoutAutomaticBinding = true }
}

// InlineSecret holds secret material for WithSpecInlineSecret (construct with InlineToken).
// Always formats, logs, and marshals as [REDACTED].
type InlineSecret struct {
	// token is a pointer because fmt prints the unexported fields of a spec without calling Format: it shows an address, not the material.
	token *string
}

func InlineToken(value string) InlineSecret { return InlineSecret{token: &value} }

const redacted = "[REDACTED]"

func (InlineSecret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

func (InlineSecret) LogValue() slog.Value { return slog.StringValue(redacted) }

func (InlineSecret) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

func WithSpecVolume(path, volumeID string) SpecOption {
	return func(s *SandboxSpec) { s.volumes = append(s.volumes, volumeSpec{path, volumeID}) }
}

// WithSpecStorageMount mounts a host path into the sandbox; it is accepted only where the deployment lists the sandbox.create input storage.host_path, and the mounts must include exactly one writable StorageRoleWorkspace.
func WithSpecStorageMount(mount StorageMount) SpecOption {
	return func(s *SandboxSpec) { s.storageMounts = append(s.storageMounts, mount) }
}

func WithSpecPolicyIDs(ids ...string) SpecOption {
	return func(s *SandboxSpec) { s.policyIDs = append(s.policyIDs, ids...) }
}

func WithSpecPlatform(os, architecture string) SpecOption {
	return func(s *SandboxSpec) { s.platformOS, s.platformArch = os, architecture }
}

// WithSpecEnvironment merges environment variables; later calls win on duplicate keys.
func WithSpecEnvironment(environment map[string]string) SpecOption {
	return func(s *SandboxSpec) { s.environment = merged(s.environment, environment) }
}

// WithSpecLabels merges labels; later calls win on duplicate keys.
func WithSpecLabels(labels map[string]string) SpecOption {
	return func(s *SandboxSpec) { s.labels = merged(s.labels, labels) }
}

// WithSpecCPUs sets the CPU count; mutually exclusive with WithSpecSize.
func WithSpecCPUs(cpus int) SpecOption { return func(s *SandboxSpec) { s.cpus = cpus } }

// WithSpecMemoryMiB sets memory in MiB; mutually exclusive with WithSpecSize.
func WithSpecMemoryMiB(memoryMiB int) SpecOption {
	return func(s *SandboxSpec) { s.memoryMiB = memoryMiB }
}

// Size is a preset CPU/memory pair supported by the hosted API.
type Size int

// SizeXXL requires account enablement.
const (
	SizeMicro  Size = iota + 1 // 1 CPU, 2048 MiB
	SizeSmall                  // 2 CPUs, 4096 MiB
	SizeMedium                 // 4 CPUs, 8192 MiB
	SizeLarge                  // 8 CPUs, 16384 MiB
	SizeXL                     // 16 CPUs, 32768 MiB
	SizeXXL                    // 32 CPUs, 65536 MiB
)

type sizeOf struct {
	name            string
	cpus, memoryMiB int
}

var sizes = map[Size]sizeOf{
	SizeMicro:  {"micro", 1, 2048},
	SizeSmall:  {"small", 2, 4096},
	SizeMedium: {"medium", 4, 8192},
	SizeLarge:  {"large", 8, 16384},
	SizeXL:     {"xl", 16, 32768},
	SizeXXL:    {"xxl", 32, 65536},
}

func (s Size) CPUs() int { return sizes[s].cpus }

func (s Size) MemoryMiB() int { return sizes[s].memoryMiB }

func (s Size) String() string {
	if size, ok := sizes[s]; ok {
		return size.name
	}
	return fmt.Sprintf("Size(%d)", int(s))
}

// WithSpecSize sets both CPUs and memory; mutually exclusive with WithSpecCPUs and WithSpecMemoryMiB.
func WithSpecSize(size Size) SpecOption {
	return func(s *SandboxSpec) {
		if size != 0 {
			s.size = size
		}
	}
}

// WithSpecTimeout sets the sandbox lifetime, rounded up to whole seconds.
func WithSpecTimeout(timeout time.Duration) SpecOption {
	return func(s *SandboxSpec) { s.timeout = timeout }
}

func WithSpecOnTimeout(action OnTimeout) SpecOption {
	return func(s *SandboxSpec) { s.onTimeout = action }
}

func merged(base, more map[string]string) map[string]string {
	out := maps.Clone(base)
	if out == nil {
		out = make(map[string]string, len(more))
	}
	maps.Copy(out, more)
	return out
}

func seconds(d time.Duration) int32 {
	if d <= 0 {
		return 0
	}
	whole := d / time.Second
	if d%time.Second != 0 {
		whole++
	}
	return int32(min(whole, math.MaxInt32))
}

func nilIfEmpty[T any](items []T) *[]T {
	if len(items) == 0 {
		return nil
	}
	return &items
}

func nilIfNoEntries(m map[string]string) *map[string]string {
	if len(m) == 0 {
		return nil
	}
	return new(maps.Clone(m))
}

func (s SandboxSpec) wireKits() []wire.SandboxCreateKit {
	kits := make([]wire.SandboxCreateKit, 0, len(s.kits))
	for _, kit := range s.kits {
		kits = append(kits, wire.SandboxCreateKit{Ref: kit.ref, Args: nilIfNoEntries(kit.args)})
	}
	return kits
}

func (s SandboxSpec) wireStorage() []wire.SandboxCreateStorageMount {
	storage := make([]wire.SandboxCreateStorageMount, 0, len(s.storageMounts))
	for _, mount := range s.storageMounts {
		wireMount := wire.SandboxCreateStorageMount{
			Role:   wire.SandboxCreateStorageMountRole(mount.Role),
			Source: wire.SandboxCreateStorageSource{Type: wire.HostPath, HostPath: new(mount.HostPath)},
		}
		if mount.ReadOnly {
			wireMount.ReadOnly = new(true)
		}
		storage = append(storage, wireMount)
	}
	return storage
}

func (s SandboxSpec) createRequest(displayName string) wire.SandboxCreateRequest {
	req := wire.SandboxCreateRequest{
		Kits:        nilIfEmpty(s.wireKits()),
		Environment: (*wire.SandboxEnvironment)(nilIfNoEntries(s.environment)),
		Labels:      nilIfNoEntries(s.labels),
		Storage:     nilIfEmpty(s.wireStorage()),
	}
	if displayName != "" {
		req.DisplayName = &displayName
	}
	if bindings := s.bindings(); bindings != nil {
		req.Bindings = bindings
	}
	if len(s.policyIDs) > 0 {
		req.PolicyIds = &s.policyIDs
	}
	if s.platformOS != "" || s.platformArch != "" {
		req.Platform = &wire.SandboxCreatePlatform{Os: s.platformOS, Architecture: s.platformArch}
	}
	cpus, memoryMiB := s.cpus, s.memoryMiB
	if s.size != 0 {
		cpus, memoryMiB = s.size.CPUs(), s.size.MemoryMiB()
	}
	if cpus != 0 || memoryMiB != 0 {
		resources := wire.SandboxCreateResources{}
		if cpus != 0 {
			resources.Cpus = &cpus
		}
		if memoryMiB != 0 {
			wireMemoryMiB := int64(memoryMiB)
			resources.MemoryMib = &wireMemoryMiB
		}
		req.Resources = &resources
	}
	if s.timeout > 0 {
		timeout := seconds(s.timeout)
		req.TimeoutSeconds = &timeout
	}
	if s.onTimeout != "" {
		action := wire.SandboxOnTimeout(s.onTimeout)
		req.OnTimeout = &action
	}
	return req
}

func (s SandboxSpec) bindings() *wire.SandboxCreateBindings {
	if len(s.credentials) == 0 && len(s.volumes) == 0 {
		return nil
	}
	bindings := &wire.SandboxCreateBindings{}
	if len(s.credentials) > 0 {
		credentials := make(wire.SandboxCredentialBindings, 0, len(s.credentials))
		for _, c := range s.credentials {
			credentials = append(credentials, c.binding())
		}
		bindings.Credentials = &credentials
	}
	if len(s.volumes) > 0 {
		volumes := make([]wire.SandboxCreateVolumeBinding, 0, len(s.volumes))
		for _, v := range s.volumes {
			volumes = append(volumes, wire.SandboxCreateVolumeBinding{Path: v.path, VolumeId: v.volumeID})
		}
		bindings.Volumes = &volumes
	}
	return bindings
}

func (c credentialSpec) binding() wire.SandboxCreateCredentialBinding {
	if c.secret != nil {
		return wire.SandboxCreateCredentialBinding{Service: c.service, Secret: &wire.SandboxCreateInlineSecret{Token: &wire.SecretTokenInput{Value: c.secret.token}}}
	}
	return wire.SandboxCreateCredentialBinding{Service: c.service, SecretId: new(c.secretID)}
}

func (s SandboxSpec) inputs() []string {
	var inputs []string
	if len(s.credentials) > 0 {
		inputs = append(inputs, "bindings.credentials")
	}
	if len(s.inlineSecretTypes()) > 0 {
		inputs = append(inputs, "bindings.credentials.secret")
	}
	if len(s.volumes) > 0 {
		inputs = append(inputs, "bindings.volumes")
	}
	if s.onTimeout != "" {
		inputs = append(inputs, "on_timeout")
	}
	if len(s.policyIDs) > 0 {
		inputs = append(inputs, "policy_ids")
	}
	if len(s.storageMounts) > 0 {
		inputs = append(inputs, "storage.host_path")
	}
	return inputs
}

// inlineSecretTypes are the secret types of the spec's inline secrets, as secret_types names them.
func (s SandboxSpec) inlineSecretTypes() []string {
	if slices.ContainsFunc(s.credentials, func(c credentialSpec) bool { return c.secret != nil }) {
		return []string{"token"}
	}
	return nil
}

// inlineSecretValues are the tokens of the spec's inline secrets.
func (s SandboxSpec) inlineSecretValues() []string {
	var values []string
	for _, c := range s.credentials {
		if c.secret != nil && c.secret.token != nil {
			values = append(values, *c.secret.token)
		}
	}
	return values
}

func (s SandboxSpec) checkSize() error {
	if s.size == 0 {
		return nil
	}
	if _, ok := sizes[s.size]; !ok {
		return fmt.Errorf("sandbox: WithSpecSize: %s is not one of the sizes SizeMicro to SizeXXL", s.size)
	}
	if s.cpus != 0 || s.memoryMiB != 0 {
		return fmt.Errorf("sandbox: WithSpecSize(%s) sets the CPUs and the memory, so it cannot be combined with WithSpecCPUs or WithSpecMemoryMiB; use either the size or the two options", s.size)
	}
	return nil
}

func (s SandboxSpec) checkInlineSecrets() error {
	for _, c := range s.credentials {
		if c.secret != nil && c.secret.token == nil {
			return fmt.Errorf("sandbox: an InlineSecret is built by InlineToken; the one bound to service %s is the zero value", c.service)
		}
	}
	return nil
}
