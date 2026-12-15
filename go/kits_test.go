package sandbox_test

import (
	"context"
	"net/http"
	"reflect"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const compositionJSON = `{"kits":[{"ref":"oci://docker.io/acme/agent:1","digest":"sha256:aa","kind":"workload","name":"agent","version":"1.0"},` +
	`{"ref":"oci://docker.io/acme/tools:2","digest":"sha256:bb","kind":"mixin","name":"tools"}],` +
	`"capabilities":[{"type":"credential","declared_by":"oci://docker.io/acme/agent:1","optional":false,"support":"needs_binding",` +
	`"instance":{"service":"github","phase":"runtime"},"binding":{"kind":"secret","service_type":"github","accepted_secret_types":["github"]}}],` +
	`"warnings":[{"code":"kit_ignored","kit_ref":"oci://docker.io/acme/tools:2","message":"ignored"},` +
	`{"code":"commands","kit_ref":"oci://docker.io/acme/agent:1","message":"not reflected"}],` +
	`"commands":{"entrypoint":["/entry","run"],"interactive":["/entry","--tty"],"user":"agent","working_dir":"/home/agent",` +
	`"sessions":{"prompt":["/entry","-p","{{.Prompt}}"],"resume":["/entry","--resume","{{.SessionID}}"],"continue":["/entry","--continue"],"list":["sh","-c","ls"]},` +
	`"interactive_sessions":{"prompt":["/entry","{{.Prompt}}"],"resume":["/entry","-r","{{.SessionID}}"],"continue":["/entry","-c"],"new_session":["/entry"],"session_picker":["/entry","--pick"],"list":["sh","-c","ls"]}},` +
	`"_info":"A composition."}`

func TestKitsResolveSendsTheSpecKitsAndReturnsTheComposition(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, compositionJSON) })
	spec := sandbox.NewSpec(sandbox.WithSpecKit("docker.io/acme/agent:1"),
		sandbox.WithSpecKitArgs("docker.io/acme/tools:2", map[string]string{"level": "3"}),
		sandbox.WithSpecLabels(map[string]string{"team": "sdk"}))

	got, err := client.Kits.Resolve(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}

	request := log.all()[0]
	wantBody := decodeBody(t, `{"kits":[{"ref":"docker.io/acme/agent:1"},{"ref":"docker.io/acme/tools:2","args":{"level":"3"}}]}`)
	if request.method != http.MethodPost || request.path != "/v0/kits/resolve" || request.header.Get("Idempotency-Key") != "" ||
		!reflect.DeepEqual(decodeBody(t, request.body), wantBody) {
		t.Fatalf("request = %+v", request)
	}
	want := sandbox.KitComposition{
		Kits: []sandbox.KitCompositionKit{
			{Ref: "oci://docker.io/acme/agent:1", Digest: "sha256:aa", Kind: sandbox.KitKindWorkload, Name: "agent", Version: "1.0"},
			{Ref: "oci://docker.io/acme/tools:2", Digest: "sha256:bb", Kind: sandbox.KitKindMixin, Name: "tools"},
		},
		Capabilities: []sandbox.KitCapability{{
			Type: "credential", DeclaredBy: "oci://docker.io/acme/agent:1", Support: sandbox.CapabilitySupportNeedsBinding,
			Instance: sandbox.KitCapabilityInstance{Service: "github", Phase: "runtime"},
			Binding:  &sandbox.KitCapabilityBinding{Kind: sandbox.BindingKindSecret, ServiceType: "github", AcceptedSecretTypes: []string{"github"}},
		}},
		Warnings: []sandbox.KitCompositionWarning{
			{Code: "kit_ignored", KitRef: "oci://docker.io/acme/tools:2", Message: "ignored"},
			{Code: "commands", KitRef: "oci://docker.io/acme/agent:1", Message: "not reflected"},
		},
		Commands: sandbox.KitCompositionCommands{
			Entrypoint: []string{"/entry", "run"}, Interactive: []string{"/entry", "--tty"}, User: "agent", WorkingDir: "/home/agent",
			Sessions: &sandbox.KitCompositionSessions{
				Prompt:   []string{"/entry", "-p", "{{.Prompt}}"},
				Resume:   []string{"/entry", "--resume", "{{.SessionID}}"},
				Continue: []string{"/entry", "--continue"},
				List:     []string{"sh", "-c", "ls"},
			},
			InteractiveSessions: &sandbox.KitCompositionInteractiveSessions{
				Prompt:        []string{"/entry", "{{.Prompt}}"},
				Resume:        []string{"/entry", "-r", "{{.SessionID}}"},
				Continue:      []string{"/entry", "-c"},
				NewSession:    []string{"/entry"},
				SessionPicker: []string{"/entry", "--pick"},
				List:          []string{"sh", "-c", "ls"},
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("composition = %+v, want %+v", got, want)
	}
}

func TestKitsResolveOfTheDefaultWorkloadSendsAnEmptyObject(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, compositionJSON) })

	if _, err := client.Kits.Resolve(context.Background(), sandbox.NewSpec()); err != nil {
		t.Fatal(err)
	}

	if body := log.all()[0].body; body != "{}" {
		t.Fatalf("body = %q, want {}", body)
	}
}

func TestKitsResolveWithoutSessionsLeavesThemNil(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"kits":[],"capabilities":[],"warnings":[],"commands":{"entrypoint":["/entry"]},"_info":"A composition."}`)
	})

	got, err := client.Kits.Resolve(context.Background(), sandbox.NewSpec())
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(got.Commands.Entrypoint, []string{"/entry"}) || got.Commands.Interactive != nil || got.Commands.Sessions != nil || got.Commands.InteractiveSessions != nil {
		t.Fatalf("commands = %+v", got.Commands)
	}
}

func TestPreviewedSpecIsCreatedUnchanged(t *testing.T) {
	client, log := sandboxClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/kits/resolve" {
			writeJSON(w, http.StatusOK, compositionJSON)
			return
		}
		createdAs201(w, r)
	})
	options := []sandbox.SpecOption{
		sandbox.WithSpecKit("docker.io/acme/agent:1"),
		sandbox.WithSpecKitArgs("docker.io/acme/tools:2", map[string]string{"level": "3"}),
		sandbox.WithSpecLabels(map[string]string{"team": "sdk"}),
	}
	spec := sandbox.NewSpec(options...)
	direct := make([]sandbox.CreateOption, 0, len(options))
	for _, option := range options {
		direct = append(direct, option)
	}

	if _, err := client.Kits.Resolve(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sandboxes.Create(context.Background(), sandbox.WithCreateDisplayName("demo"), spec); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sandboxes.Create(context.Background(), append([]sandbox.CreateOption{sandbox.WithCreateDisplayName("demo")}, direct...)...); err != nil {
		t.Fatal(err)
	}

	preview := decodeBody(t, log.all()[0].body)
	creates := createBodies(t, log)
	if len(creates) != 2 || !reflect.DeepEqual(creates[0], creates[1]) || !reflect.DeepEqual(creates[0]["kits"], preview["kits"]) {
		t.Fatalf("preview = %v, creates = %v", preview, creates)
	}
}

func TestKitsResolveReadsEachBindingKindAndKeepsAnUnknownOneAsReceived(t *testing.T) {
	client, _ := sandboxClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"kits":[],"capabilities":[`+
			`{"type":"com.docker.sandbox/volume@1","declared_by":"k","optional":true,"support":"provided","instance":{"path":"/data"},"binding":{"kind":"volume"}},`+
			`{"type":"com.docker.sandbox/credential@1","declared_by":"k","optional":false,"support":"needs_binding","binding":{"kind":"secret","service_type":"github"}},`+
			`{"type":"com.docker.sandbox/future@1","declared_by":"k","optional":false,"support":"needs_binding","binding":{"kind":"future"}},`+
			`{"type":"com.docker.sandbox/egress@1","declared_by":"k","optional":false,"support":"provided"}],`+
			`"warnings":[],"commands":{},"_info":"A composition."}`)
	})

	got, err := client.Kits.Resolve(context.Background(), sandbox.NewSpec())
	if err != nil {
		t.Fatal(err)
	}

	var kinds []sandbox.BindingKind
	for _, capability := range got.Capabilities {
		if capability.Binding == nil {
			kinds = append(kinds, "")
			continue
		}
		kinds = append(kinds, capability.Binding.Kind)
	}
	want := []sandbox.BindingKind{sandbox.BindingKindVolume, sandbox.BindingKindSecret, "future", ""}
	if !reflect.DeepEqual(kinds, want) {
		t.Fatalf("binding kinds = %q, want %q", kinds, want)
	}
}
