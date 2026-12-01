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

// OnTimeout is the action a sandbox takes when its deadline passes.
type OnTimeout string

// The actions the API documents.
const (
	OnTimeoutDelete  OnTimeout = "delete"
	OnTimeoutStop    OnTimeout = "stop"
	OnTimeoutRestart OnTimeout = "restart"
)

type kitSpec struct {
	ref  string
	args map[string]string
}

type credentialSpec struct {
	service, secretID string
	secret            *InlineSecret
}

type volumeSpec struct{ path, volumeID string }

// SandboxSpec describes a sandbox to create or to preview; it is an immutable value built by NewSpec, and Create takes it as an option.
type SandboxSpec struct {
	kits                    []kitSpec
	credentials             []credentialSpec
	volumes                 []volumeSpec
	policyIDs               []string
	mcpRequested            bool
	mcpServers              []string
	mcpStatic               bool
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

// SpecOption sets one aspect of a sandbox, in a SandboxSpec or given directly to Create.
type SpecOption func(*SandboxSpec)

// NewSpec builds a spec from its options; a spec without a kit selects the deployment's default workload.
func NewSpec(opts ...SpecOption) SandboxSpec { return SandboxSpec{}.with(opts) }

// with returns a copy of the spec with the options applied; the copy shares no backing array the options append to.
func (s SandboxSpec) with(opts []SpecOption) SandboxSpec {
	s.kits = slices.Clip(s.kits)
	s.credentials = slices.Clip(s.credentials)
	s.volumes = slices.Clip(s.volumes)
	s.policyIDs = slices.Clip(s.policyIDs)
	for _, opt := range opts {
		opt(&s)
	}
	return s
}

// WithKit adds a kit by reference; kits are sent in the order they were added, and the descriptor of each makes it the workload or a mixin.
func WithKit(ref string) SpecOption { return WithKitArgs(ref, nil) }

// WithKitArgs adds a kit with its create-time arguments, in order as WithKit does.
func WithKitArgs(ref string, args map[string]string) SpecOption {
	return func(s *SandboxSpec) { s.kits = append(s.kits, kitSpec{ref: ref, args: maps.Clone(args)}) }
}

// WithCredential binds a stored secret to the credential a kit declares for a service.
func WithCredential(service, secretID string) SpecOption {
	return func(s *SandboxSpec) {
		s.credentials = append(s.credentials, credentialSpec{service: service, secretID: secretID})
	}
}

// WithInlineSecret binds a new secret that belongs to the sandbox to the credential a kit declares for a service: the secret is created with the sandbox and deleted with it.
func WithInlineSecret(service string, secret InlineSecret) SpecOption {
	return func(s *SandboxSpec) {
		s.credentials = append(s.credentials, credentialSpec{service: service, secret: &secret})
	}
}

// WithoutAutomaticBinding keeps Create from binding the account's default secrets to the credentials the kits declare.
func WithoutAutomaticBinding() SpecOption {
	return func(s *SandboxSpec) { s.withoutAutomaticBinding = true }
}

// InlineSecret is the material of a new secret, built by InlineToken (Create refuses the zero value); fmt, log/slog and encoding/json show it as [REDACTED], never as its material.
type InlineSecret struct {
	// token is a pointer because fmt prints the unexported fields of a spec without calling Format: it shows an address, not the material.
	token *string
}

// InlineToken is the material of a new secret of type token, whose service type is the service it is bound to.
func InlineToken(value string) InlineSecret { return InlineSecret{token: &value} }

const redacted = "[REDACTED]"

// Format writes [REDACTED] for every verb.
func (InlineSecret) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue logs [REDACTED].
func (InlineSecret) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON encodes [REDACTED].
func (InlineSecret) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }

// WithVolume attaches a managed volume at a volume path a kit declares.
func WithVolume(path, volumeID string) SpecOption {
	return func(s *SandboxSpec) { s.volumes = append(s.volumes, volumeSpec{path, volumeID}) }
}

// WithPolicyIDs attaches existing policies by id.
func WithPolicyIDs(ids ...string) SpecOption {
	return func(s *SandboxSpec) { s.policyIDs = append(s.policyIDs, ids...) }
}

// WithMCPServers asks for a managed MCP gateway starting with the given Docker MCP Catalog servers; without servers, the gateway starts empty.
func WithMCPServers(servers ...string) SpecOption {
	return func(s *SandboxSpec) { s.mcpRequested, s.mcpServers = true, slices.Clone(servers) }
}

// WithMCPStatic makes the MCP gateway serve exactly the requested servers, so the workload cannot extend the set; it implies a gateway.
func WithMCPStatic() SpecOption {
	return func(s *SandboxSpec) { s.mcpRequested, s.mcpStatic = true, true }
}

// WithPlatform asks for a platform, by operating system and architecture, such as "linux" and "arm64".
func WithPlatform(os, architecture string) SpecOption {
	return func(s *SandboxSpec) { s.platformOS, s.platformArch = os, architecture }
}

// WithEnvironment adds environment variables; calls merge, the later value of a name winning.
func WithEnvironment(environment map[string]string) SpecOption {
	return func(s *SandboxSpec) { s.environment = merged(s.environment, environment) }
}

// WithLabels adds labels; calls merge, the later value of a key winning.
func WithLabels(labels map[string]string) SpecOption {
	return func(s *SandboxSpec) { s.labels = merged(s.labels, labels) }
}

// WithCPUs sets the number of CPUs; zero leaves it to the kit, then to the deployment. Create refuses it beside WithSize.
func WithCPUs(cpus int) SpecOption { return func(s *SandboxSpec) { s.cpus = cpus } }

// WithMemoryMiB sets the memory in MiB; zero leaves it to the kit, then to the deployment. Create refuses it beside WithSize.
func WithMemoryMiB(memoryMiB int) SpecOption { return func(s *SandboxSpec) { s.memoryMiB = memoryMiB } }

// Size is one of the pairs of CPUs and memory that the hosted API launches as it is: SizeMicro to SizeXL, or SizeXXL.
// The hosted API launches no other pair, and given one dimension it picks the smallest size that holds it; the local daemon takes any pair.
// The zero Size is no size; any other value than the constants is refused by Create before any request.
type Size int

// The sizes of the hosted API, each with 2 GiB of memory per CPU. SizeXXL is launched only for the accounts it is enabled for.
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

// CPUs is the number of CPUs of the size; 0 for a value that is not one of the constants.
func (s Size) CPUs() int { return sizes[s].cpus }

// MemoryMiB is the memory of the size in MiB; 0 for a value that is not one of the constants.
func (s Size) MemoryMiB() int { return sizes[s].memoryMiB }

// String is the name of the size, such as "small"; "Size(n)" for a value that is not one of the constants.
func (s Size) String() string {
	if size, ok := sizes[s]; ok {
		return size.name
	}
	return fmt.Sprintf("Size(%d)", int(s))
}

// WithSize sets the CPUs and the memory of the size. Create refuses it beside a non-zero WithCPUs or WithMemoryMiB, whatever their order:
// a size is its pair, and those options are for any other pair. The zero Size changes nothing, so an unset Size keeps what earlier options set.
func WithSize(size Size) SpecOption {
	return func(s *SandboxSpec) {
		if size != 0 {
			s.size = size
		}
	}
}

// WithTimeout sets the deadline of the sandbox from its creation, rounded up to whole seconds.
func WithTimeout(timeout time.Duration) SpecOption {
	return func(s *SandboxSpec) { s.timeout = timeout }
}

// WithOnTimeout chooses what the sandbox does when its deadline passes.
func WithOnTimeout(action OnTimeout) SpecOption { return func(s *SandboxSpec) { s.onTimeout = action } }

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

func (s SandboxSpec) createRequest(displayName string) wire.SandboxCreateRequest {
	req := wire.SandboxCreateRequest{
		Kits:        nilIfEmpty(s.wireKits()),
		Environment: (*wire.SandboxEnvironment)(nilIfNoEntries(s.environment)),
		Labels:      nilIfNoEntries(s.labels),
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
	if s.mcpRequested {
		mcp := wire.SandboxCreateMcp{Servers: nilIfEmpty(slices.Clone(s.mcpServers))}
		if s.mcpStatic {
			mcp.Static = &s.mcpStatic
		}
		req.Mcp = &mcp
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
	if s.mcpRequested {
		inputs = append(inputs, "mcp")
	}
	if len(s.policyIDs) > 0 {
		inputs = append(inputs, "policy_ids")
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
		return fmt.Errorf("sandbox: WithSize: %s is not one of the sizes SizeMicro to SizeXXL", s.size)
	}
	if s.cpus != 0 || s.memoryMiB != 0 {
		return fmt.Errorf("sandbox: WithSize(%s) sets the CPUs and the memory, so it cannot be combined with WithCPUs or WithMemoryMiB; use either the size or the two options", s.size)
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
