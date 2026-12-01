package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

// CapabilitySupport says whether a capability a kit declares is met; values the SDK does not know are kept as received.
type CapabilitySupport string

// The values the API documents.
const (
	CapabilitySupportProvided     CapabilitySupport = "provided"
	CapabilitySupportNeedsBinding CapabilitySupport = "needs_binding"
)

// KitCompositionKit is a kit of a composition.
type KitCompositionKit struct {
	Ref     string
	Digest  string
	Kind    KitKind
	Name    string
	Version string
}

// KitCapabilityInstance tells two declarations of one capability type apart; unused fields are zero.
type KitCapabilityInstance struct {
	Service string
	Phase   string
	Path    string
	Port    int
}

// BindingKind is the Kind of a KitCapabilityBinding, what a capability can be bound to; values the SDK does not know are kept as received.
type BindingKind string

// The values the API documents.
const (
	// BindingKindSecret is a stored secret, which answers a capability that needs a binding.
	BindingKindSecret BindingKind = "secret"
	// BindingKindVolume is a managed volume, which can persist a volume the kit provides.
	BindingKindVolume BindingKind = "volume"
)

// KitCapabilityBinding is what a capability can be bound to: a stored secret, with the ServiceType and the AcceptedSecretTypes it must have,
// or a managed volume, which carries nothing else.
type KitCapabilityBinding struct {
	Kind                BindingKind
	ServiceType         string
	AcceptedSecretTypes []string
}

// KitCapability is a capability a kit of the composition declares.
type KitCapability struct {
	Type       string
	DeclaredBy string
	Optional   bool
	Support    CapabilitySupport
	Instance   KitCapabilityInstance
	Binding    *KitCapabilityBinding
}

// KitCompositionWarning is a warning about a composition.
type KitCompositionWarning struct {
	Code    string
	KitRef  string
	Message string
}

// KitCompositionSessions are the session commands of the agent-sessions kit capability.
// Each verb is a complete command for a process start; {{.Prompt}} and {{.SessionID}} are returned verbatim, for the caller to replace with the raw value inside that argument, without shell quoting.
// A verb the kits do not declare is nil.
type KitCompositionSessions struct {
	// Prompt runs one prompt; it holds {{.Prompt}}.
	Prompt []string
	// Resume resumes a session; it holds {{.SessionID}}.
	Resume []string
	// Continue continues the latest session.
	Continue []string
	// List lists the sessions, as declared; it does not start with Entrypoint.
	List []string
}

// KitCompositionInteractiveSessions are the session commands of the agent-interactive-sessions kit capability, started with a pty except List.
// Each verb is a complete command for a process start; {{.Prompt}} and {{.SessionID}} are returned verbatim, for the caller to replace with the raw value inside that argument, without shell quoting.
// A verb the kits do not declare is nil.
type KitCompositionInteractiveSessions struct {
	// Prompt opens a session with a prompt; it holds {{.Prompt}}.
	Prompt []string
	// Resume resumes a session; it holds {{.SessionID}}.
	Resume []string
	// Continue continues the latest session.
	Continue []string
	// NewSession opens a new session; it is always set when the KitCompositionInteractiveSessions is not nil.
	NewSession []string
	// SessionPicker opens the session picker.
	SessionPicker []string
	// List lists the sessions, as declared; it does not start with Entrypoint.
	List []string
}

// KitCompositionCommands is what the kits declare to run the workload: each command is complete for a process start.
type KitCompositionCommands struct {
	// Entrypoint is the image entrypoint followed by its cmd; it is started without a pty.
	Entrypoint []string
	// Interactive is the command of a terminal session, started with a pty; nil when none is reported.
	Interactive []string
	// User is the user of the image config, verbatim; empty when the image sets none.
	User string
	// WorkingDir is the working directory of the image config, verbatim; empty when the image sets none.
	WorkingDir string
	// Sessions are the agent-sessions verbs, started without a pty; nil when no kit declares them.
	Sessions *KitCompositionSessions
	// InteractiveSessions are the agent-interactive-sessions verbs; nil when no kit declares them.
	InteractiveSessions *KitCompositionInteractiveSessions
}

// KitComposition is what the kits of a spec compose to.
type KitComposition struct {
	Kits         []KitCompositionKit
	Capabilities []KitCapability
	Warnings     []KitCompositionWarning
	Commands     KitCompositionCommands
}

// KitsClient works on kits.
type KitsClient struct {
	tr       *transport
	features *FeaturesClient
}

// Resolve previews the composition of the kits of the spec without creating anything, by POST /v0/kits/resolve; only the kits of the spec are sent.
func (c *KitsClient) Resolve(ctx context.Context, spec SandboxSpec) (KitComposition, error) {
	if err := c.features.require(ctx, "kit.resolve"); err != nil {
		return KitComposition{}, err
	}
	body, err := json.Marshal(wire.KitCompositionRequest{Kits: nilIfEmpty(spec.wireKits())})
	if err != nil {
		return KitComposition{}, fmt.Errorf("sandbox: encode kit composition request: %w", err)
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodPost, path: "/v0/kits/resolve", body: body})
	if err != nil {
		return KitComposition{}, err
	}
	var answer wire.KitComposition
	if err := resp.decode(&answer); err != nil {
		return KitComposition{}, err
	}
	return kitComposition(answer), nil
}

func kitComposition(w wire.KitComposition) KitComposition {
	composition := KitComposition{Commands: compositionCommands(w.Commands)}
	for _, kit := range w.Kits {
		composition.Kits = append(composition.Kits, KitCompositionKit{Ref: kit.Ref, Digest: kit.Digest, Kind: KitKind(kit.Kind), Name: kit.Name, Version: valueOf(kit.Version)})
	}
	for _, c := range w.Capabilities {
		capability := KitCapability{Type: c.Type, DeclaredBy: c.DeclaredBy, Optional: c.Optional, Support: CapabilitySupport(c.Support)}
		if i := c.Instance; i != nil {
			capability.Instance = KitCapabilityInstance{Service: valueOf(i.Service), Phase: string(valueOf(i.Phase)), Path: valueOf(i.Path), Port: valueOf(i.Port)}
		}
		if b := c.Binding; b != nil {
			binding := &KitCapabilityBinding{Kind: BindingKind(b.Kind), ServiceType: valueOf(b.ServiceType)}
			for _, secretType := range valueOf(b.AcceptedSecretTypes) {
				binding.AcceptedSecretTypes = append(binding.AcceptedSecretTypes, string(secretType))
			}
			capability.Binding = binding
		}
		composition.Capabilities = append(composition.Capabilities, capability)
	}
	for _, warning := range w.Warnings {
		composition.Warnings = append(composition.Warnings, KitCompositionWarning{Code: string(warning.Code), KitRef: valueOf(warning.KitRef), Message: warning.Message})
	}
	return composition
}

func compositionCommands(w wire.KitCompositionCommands) KitCompositionCommands {
	commands := KitCompositionCommands{
		Entrypoint:  slices.Clone(w.Entrypoint),
		Interactive: slices.Clone(valueOf(w.Interactive)),
		User:        valueOf(w.User),
		WorkingDir:  valueOf(w.WorkingDir),
	}
	if s := w.Sessions; s != nil {
		commands.Sessions = &KitCompositionSessions{
			Prompt:   slices.Clone(valueOf(s.Prompt)),
			Resume:   slices.Clone(valueOf(s.Resume)),
			Continue: slices.Clone(valueOf(s.Continue)),
			List:     slices.Clone(valueOf(s.List)),
		}
	}
	if s := w.InteractiveSessions; s != nil {
		commands.InteractiveSessions = &KitCompositionInteractiveSessions{
			Prompt:        slices.Clone(valueOf(s.Prompt)),
			Resume:        slices.Clone(valueOf(s.Resume)),
			Continue:      slices.Clone(valueOf(s.Continue)),
			NewSession:    slices.Clone(s.NewSession),
			SessionPicker: slices.Clone(valueOf(s.SessionPicker)),
			List:          slices.Clone(valueOf(s.List)),
		}
	}
	return commands
}
