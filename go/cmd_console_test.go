package sandbox_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func startedProcessSandbox(t *testing.T) (*sandbox.Sandbox, *requestLog) {
	t.Helper()
	return processSandbox(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusCreated, processJSON("p1", "running", "pe1"))
	})
}

func startBody(t *testing.T, log *requestLog) map[string]any {
	t.Helper()
	sent := processRequests(log)
	if len(sent) != 1 || sent[0].String() != "POST /v0/sandboxes/sbx1/processes" {
		t.Fatalf("requests = %v", log.lines())
	}
	return decodeBody(t, sent[0].body)
}

func TestStartOnAPTYSendsTermXterm256colorBesideEnvAndLeavesTheCmdUnchanged(t *testing.T) {
	handle, log := startedProcessSandbox(t)
	cmd := handle.Command("sh")
	cmd.Env = []string{"LANG=C.UTF-8"}

	if _, err := cmd.Start(context.Background(), sandbox.WithProcessPTY(sandbox.ProcessTerminalSize{Rows: 24, Cols: 80})); err != nil {
		t.Fatal(err)
	}

	if got, want := startBody(t, log)["env"], map[string]any{"LANG": "C.UTF-8", "TERM": "xterm-256color"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("env = %v, want %v", got, want)
	}
	if want := []string{"LANG=C.UTF-8"}; !reflect.DeepEqual(cmd.Env, want) {
		t.Fatalf("Cmd.Env = %v, want it unchanged", cmd.Env)
	}
}

func TestStartOnAPTYSendsTheTermThatEnvSets(t *testing.T) {
	handle, log := startedProcessSandbox(t)
	cmd := handle.Command("sh")
	cmd.Env = []string{"TERM=vt100"}

	if _, err := cmd.Start(context.Background(), sandbox.WithProcessPTY(sandbox.ProcessTerminalSize{Rows: 24, Cols: 80})); err != nil {
		t.Fatal(err)
	}

	if got, want := startBody(t, log)["env"], map[string]any{"TERM": "vt100"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("env = %v, want %v", got, want)
	}
}

func TestStartWithoutAPTYSendsNoTerm(t *testing.T) {
	handle, log := startedProcessSandbox(t)

	if _, err := handle.Command("sh").Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	if env, sent := startBody(t, log)["env"]; sent {
		t.Fatalf("env = %v, want none", env)
	}
}

func TestCallsOfACmdWhoseFieldsDoNotFitAreRefusedBeforeAnyRequestWithInvalidArgument(t *testing.T) {
	handle, log := processSandbox(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	})
	console := newScriptedConsole(t)
	var writer bytes.Buffer
	ctx := context.Background()
	command := func(console sandbox.Console, stdout, stderr *bytes.Buffer) *sandbox.Cmd {
		cmd := handle.Command("sh")
		cmd.Console = console
		if stdout != nil {
			cmd.Stdout = stdout
		}
		if stderr != nil {
			cmd.Stderr = stderr
		}
		return cmd
	}
	calls := []struct {
		name string
		call func() error
	}{
		{"Run with Console and Stdin", func() error {
			cmd := command(console, nil, nil)
			cmd.Stdin = &writer
			return cmd.Run(ctx)
		}},
		{"Start with Console and Stdin", func() error {
			cmd := command(console, nil, nil)
			cmd.Stdin = &writer
			_, err := cmd.Start(ctx)
			return err
		}},
		{"Run with Console and Stdout", func() error { return command(console, &writer, nil).Run(ctx) }},
		{"Run with Console and Stderr", func() error { return command(console, nil, &writer).Run(ctx) }},
		{"Start with Console and Stdout", func() error { _, err := command(console, &writer, nil).Start(ctx); return err }},
		{"Start with Console and Stderr", func() error { _, err := command(console, nil, &writer).Start(ctx); return err }},
		{"Output with Console", func() error { _, err := command(console, nil, nil).Output(ctx); return err }},
		{"CombinedOutput with Console", func() error { _, err := command(console, nil, nil).CombinedOutput(ctx); return err }},
		{"Output with Stdout", func() error { _, err := command(nil, &writer, nil).Output(ctx); return err }},
		{"CombinedOutput with Stdout", func() error { _, err := command(nil, &writer, nil).CombinedOutput(ctx); return err }},
		{"CombinedOutput with Stderr", func() error { _, err := command(nil, nil, &writer).CombinedOutput(ctx); return err }},
		{"Start with a Console that is not comparable", func() error {
			_, err := command(uncomparableConsole{scriptedConsole: console}, nil, nil).Start(ctx)
			return err
		}},
		{"Run with a Console that is not comparable", func() error {
			return command(uncomparableConsole{scriptedConsole: console}, nil, nil).Run(ctx)
		}},
	}
	for _, c := range calls {
		if err := c.call(); !errors.Is(err, sandbox.ErrInvalidArgument) {
			t.Errorf("%s: err = %v, want one matching ErrInvalidArgument", c.name, err)
		}
	}
	if sent := processRequests(log); len(sent) != 0 {
		t.Fatalf("requests = %v", log.lines())
	}
}
