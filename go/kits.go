package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

type CapabilitySupport string

const (
	CapabilitySupportProvided     CapabilitySupport = "provided"
	CapabilitySupportNeedsBinding CapabilitySupport = "needs_binding"
)

type KitCompositionKit struct {
	Ref     string
	Digest  string
	Kind    KitKind
	Name    string
	Version string
}

type KitCapabilityInstance struct {
	Service string
	Phase   string
	Path    string
	Port    int
}

type BindingKind string

const (
	BindingKindSecret BindingKind = "secret"
	BindingKindVolume BindingKind = "volume"
)

type KitCapabilityBinding struct {
	Kind                BindingKind
	ServiceType         string
	AcceptedSecretTypes []string
}

type KitCapability struct {
	Type       string
	DeclaredBy string
	Optional   bool
	Support    CapabilitySupport
	Instance   KitCapabilityInstance
	Binding    *KitCapabilityBinding
}

type KitCompositionWarning struct {
	Code    string
	KitRef  string
	Message string
}

// KitCompositionSessions holds agent-sessions commands; {{.Prompt}} and {{.SessionID}} are returned verbatim.
type KitCompositionSessions struct {
	Prompt   []string
	Resume   []string
	Continue []string
	List     []string
}

// KitCompositionInteractiveSessions holds PTY agent-interactive-sessions commands (except List); {{.Prompt}} and {{.SessionID}} are returned verbatim.
type KitCompositionInteractiveSessions struct {
	Prompt        []string
	Resume        []string
	Continue      []string
	NewSession    []string
	SessionPicker []string
	List          []string
}

type KitCompositionCommands struct {
	Entrypoint          []string
	Interactive         []string
	User                string
	WorkingDir          string
	Sessions            *KitCompositionSessions
	InteractiveSessions *KitCompositionInteractiveSessions
}

type KitComposition struct {
	Kits         []KitCompositionKit
	Capabilities []KitCapability
	Warnings     []KitCompositionWarning
	Commands     KitCompositionCommands
}

type KitsClient struct {
	tr       *transport
	features *FeaturesClient
}

// Resolve previews the kit composition for spec without creating a sandbox.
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
