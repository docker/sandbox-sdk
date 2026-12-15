package sandbox

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// KitCommands builds *Cmd values for the commands declared by a sandbox's kits.
// Undeclared commands still return a *Cmd that fails with ErrNotDeclared when executed.
type KitCommands struct {
	Session            Sessions
	InteractiveSession InteractiveSessions

	commands declaredCommands
}

// Sessions builds agent-sessions commands.
type Sessions struct {
	commands declaredCommands
}

// InteractiveSessions builds agent-interactive-sessions commands (all except List require a PTY).
type InteractiveSessions struct {
	commands declaredCommands
}

type declaredCommands struct {
	sandbox  *Sandbox
	declared KitCompositionCommands
}

type placeholderValue struct {
	placeholder string
	name        string
	value       string
}

// KitCommands resolves the sandbox's installed kits and returns their declared commands.
// Returns ErrConflict if the installed revision cannot be verified; use Kits.Resolve with KitCommandsFrom as a fallback.
func (s *Sandbox) KitCommands(ctx context.Context) (*KitCommands, error) {
	if s.createdFrom == nil {
		return s.reportedKitCommands(ctx)
	}
	installed, err := s.installedKits(ctx)
	if err != nil {
		return nil, err
	}
	pinned, err := pinnedToInstalled(s.createdFrom.kits, installed)
	if err != nil {
		return nil, s.notTiedToInstalled(err)
	}
	var spec SandboxSpec
	for _, kit := range pinned {
		spec.kits = append(spec.kits, kit.spec)
	}
	composition, err := s.client.kits.Resolve(ctx, spec)
	if err != nil {
		return nil, err
	}
	if err := resolvedAsInstalled(composition.Kits, pinned, installed); err != nil {
		return nil, s.notTiedToInstalled(err)
	}
	return s.KitCommandsFrom(composition.Commands), nil
}

func (s *Sandbox) reportedKitCommands(ctx context.Context) (*KitCommands, error) {
	reported := s.Info().Kits
	pinned, err := pinnedAsReported(reported)
	if err != nil {
		return nil, s.notTiedToInstalled(err)
	}
	var spec SandboxSpec
	for _, kit := range pinned {
		spec.kits = append(spec.kits, kit.spec)
	}
	composition, err := s.client.kits.Resolve(ctx, spec)
	if err != nil {
		return nil, fmt.Errorf("sandbox: Sandbox.KitCommands: preview the kits sandbox %s reports: %w", s.id, err)
	}
	if err := resolvedAsInstalled(composition.Kits, pinned, reported); err != nil {
		return nil, s.notTiedToInstalled(err)
	}
	return s.KitCommandsFrom(composition.Commands), nil
}

func (s *Sandbox) installedKits(ctx context.Context) ([]SandboxKit, error) {
	kits := s.Info().Kits
	if len(kits) > 0 && !slices.ContainsFunc(kits, func(k SandboxKit) bool { return k.Digest == "" }) {
		return kits, nil
	}
	if err := s.Refresh(ctx); err != nil {
		return nil, err
	}
	return s.Info().Kits, nil
}

func (s *Sandbox) notTiedToInstalled(reason error) error {
	return fmt.Errorf("sandbox: Sandbox.KitCommands: %v, so its commands cannot be tied to the revision installed in sandbox %s: resolve the kits with Kits.Resolve and pass the composition's Commands to KitCommandsFrom: %w", reason, s.id, ErrConflict)
}

// KitCommandsFrom builds KitCommands from commands returned by Kits.Resolve.
func (s *Sandbox) KitCommandsFrom(commands KitCompositionCommands) *KitCommands {
	declared := declaredCommands{sandbox: s, declared: cloneCommands(commands)}
	return &KitCommands{Session: Sessions{declared}, InteractiveSession: InteractiveSessions{declared}, commands: declared}
}

// Entrypoint returns the declared entrypoint command.
func (k *KitCommands) Entrypoint() *Cmd {
	return k.commands.command("commands.entrypoint", k.commands.declared.Entrypoint, false)
}

// Interactive returns the declared interactive command (requires a PTY).
func (k *KitCommands) Interactive() *Cmd {
	return k.commands.command("commands.interactive", k.commands.declared.Interactive, true)
}

// Prompt returns the command for a single prompt.
func (s Sessions) Prompt(prompt string) *Cmd {
	return s.commands.substituted("commands.sessions.prompt", s.verbs().Prompt, false, placeholderValue{"{{.Prompt}}", "prompt", prompt})
}

// Resume returns the command to resume sessionID.
func (s Sessions) Resume(sessionID string) *Cmd {
	return s.commands.substituted("commands.sessions.resume", s.verbs().Resume, false, placeholderValue{"{{.SessionID}}", "session id", sessionID})
}

// Continue returns the command to continue the latest session.
func (s Sessions) Continue() *Cmd {
	return s.commands.command("commands.sessions.continue", s.verbs().Continue, false)
}

// List runs the list command and returns session IDs in kit order.
func (s Sessions) List(ctx context.Context) ([]string, error) {
	return s.commands.list(ctx, "commands.sessions.list", s.verbs().List)
}

func (s Sessions) verbs() KitCompositionSessions {
	if s.commands.declared.Sessions == nil {
		return KitCompositionSessions{}
	}
	return *s.commands.declared.Sessions
}

// Prompt returns the interactive command for a prompt (requires a PTY).
func (s InteractiveSessions) Prompt(prompt string) *Cmd {
	return s.commands.substituted("commands.interactive_sessions.prompt", s.verbs().Prompt, true, placeholderValue{"{{.Prompt}}", "prompt", prompt})
}

// Resume returns the interactive command to resume sessionID (requires a PTY).
func (s InteractiveSessions) Resume(sessionID string) *Cmd {
	return s.commands.substituted("commands.interactive_sessions.resume", s.verbs().Resume, true, placeholderValue{"{{.SessionID}}", "session id", sessionID})
}

// Continue returns the interactive command to continue the latest session (requires a PTY).
func (s InteractiveSessions) Continue() *Cmd {
	return s.commands.command("commands.interactive_sessions.continue", s.verbs().Continue, true)
}

// New returns the command to start a new interactive session (requires a PTY).
func (s InteractiveSessions) New() *Cmd {
	return s.commands.command("commands.interactive_sessions.new_session", s.verbs().NewSession, true)
}

// Picker returns the command to open the interactive session picker (requires a PTY).
func (s InteractiveSessions) Picker() *Cmd {
	return s.commands.command("commands.interactive_sessions.session_picker", s.verbs().SessionPicker, true)
}

// List runs the list command and returns session IDs in kit order.
func (s InteractiveSessions) List(ctx context.Context) ([]string, error) {
	return s.commands.list(ctx, "commands.interactive_sessions.list", s.verbs().List)
}

func (s InteractiveSessions) verbs() KitCompositionInteractiveSessions {
	if s.commands.declared.InteractiveSessions == nil {
		return KitCompositionInteractiveSessions{}
	}
	return *s.commands.declared.InteractiveSessions
}

func (c declaredCommands) command(field string, argv []string, needsTerminal bool) *Cmd {
	cmd := &Cmd{Args: argv, Dir: c.declared.WorkingDir, User: c.declared.User, sandbox: c.sandbox, needsTerminal: needsTerminal}
	if len(argv) == 0 {
		cmd.err = fmt.Errorf("%s: %w", field, ErrNotDeclared)
	}
	return cmd
}

func (c declaredCommands) substituted(field string, argv []string, needsTerminal bool, value placeholderValue) *Cmd {
	cmd := c.command(field, argv, needsTerminal)
	if cmd.err != nil {
		return cmd
	}
	args, err := substitute(argv, value)
	if err != nil {
		cmd.err = fmt.Errorf("%s: %w", field, err)
		return cmd
	}
	cmd.Args = args
	return cmd
}

func (c declaredCommands) list(ctx context.Context, field string, argv []string) ([]string, error) {
	out, err := c.command(field, argv, false).Output(ctx)
	if err != nil {
		return nil, err
	}
	var ids []string
	for line := range strings.Lines(string(out)) {
		if id := strings.TrimSpace(line); id != "" {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// substitute replaces the placeholder inside each argument that holds it; the value stays inside that one argument and no shell reads it.
func substitute(argv []string, value placeholderValue) ([]string, error) {
	args := make([]string, len(argv))
	for i, arg := range argv {
		if strings.Contains(arg, value.placeholder) {
			if err := checkPlaceholderValue(argv[:i], arg, value); err != nil {
				return nil, err
			}
		}
		args[i] = strings.ReplaceAll(arg, value.placeholder, value.value)
	}
	return args, nil
}

func checkPlaceholderValue(before []string, arg string, value placeholderValue) error {
	switch {
	case strings.TrimSpace(value.value) == "":
		return fmt.Errorf("the %s is blank: %w", value.name, ErrInvalidArgument)
	case strings.ContainsRune(value.value, 0):
		return fmt.Errorf("the %s holds a NUL byte: %w", value.name, ErrInvalidArgument)
	case arg == value.placeholder && strings.HasPrefix(value.value, "-") && !slices.Contains(before, "--"):
		return fmt.Errorf("the %s starts with %q and fills a whole argument with no %q before it, so the command would read it as an option: %w", value.name, "-", "--", ErrInvalidArgument)
	}
	return nil
}

func errNeedsTerminal(method string) error {
	return fmt.Errorf("sandbox: %s: the command needs a pseudo-terminal: pass WithProcessConsole to Start or Run (or set Console), or pass WithProcessPTY to Start, Run, Output or CombinedOutput: %w", method, ErrNoPTY)
}

func (c *Cmd) checkTerminal(method string, opts []ProcessOption) error {
	if err := c.check(method); err != nil {
		return err
	}
	if c.needsTerminal && !startsOnPTY(opts) {
		return errNeedsTerminal(method)
	}
	return nil
}

func startsOnPTY(opts []ProcessOption) bool {
	var process startOptions
	for _, opt := range opts {
		opt.applyStart(&process)
	}
	return process.pty != nil
}

func cloneCommands(commands KitCompositionCommands) KitCompositionCommands {
	clone := commands
	clone.Entrypoint = slices.Clone(commands.Entrypoint)
	clone.Interactive = slices.Clone(commands.Interactive)
	if s := commands.Sessions; s != nil {
		clone.Sessions = &KitCompositionSessions{
			Prompt: slices.Clone(s.Prompt), Resume: slices.Clone(s.Resume), Continue: slices.Clone(s.Continue), List: slices.Clone(s.List),
		}
	}
	if s := commands.InteractiveSessions; s != nil {
		clone.InteractiveSessions = &KitCompositionInteractiveSessions{
			Prompt: slices.Clone(s.Prompt), Resume: slices.Clone(s.Resume), Continue: slices.Clone(s.Continue),
			NewSession: slices.Clone(s.NewSession), SessionPicker: slices.Clone(s.SessionPicker), List: slices.Clone(s.List),
		}
	}
	return clone
}
