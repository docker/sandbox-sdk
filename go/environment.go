package sandbox

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
)

// EnvironmentVariables names the environment variables NewClientFromEnvironment reads: each field is the name of a variable the application chooses, and an empty field is not read.
type EnvironmentVariables struct {
	// LocalDaemon is a boolean, as strconv.ParseBool reads it; true targets the local daemon at its default address.
	LocalDaemon string
	// SocketPath targets the local daemon at this socket or named pipe, as WithSocketPath takes it.
	SocketPath string
	// APIBaseURL is the hosted API's base URL, as WithEndpoints takes it; unset means production.
	APIBaseURL string
	// HubLoginURL is the Hub login URL, as WithEndpoints takes it, needed for a PAT outside production.
	HubLoginURL string
	// CommandToken is a command that prints a token, split on whitespace and run without a shell, as CommandToken takes it.
	CommandToken string
	// StaticToken is a token, as StaticToken takes it.
	StaticToken string
	// PATUsername is the username PATAuth exchanges with the PAT variable's PAT.
	PATUsername string
	// PAT is the personal access token PATAuth exchanges with the PATUsername variable's username.
	PAT string
}

// NewClientFromEnvironment builds a client from the environment variables that variables names: of the local daemon at the SocketPath variable's address, else at its default one when the LocalDaemon variable is true, reading no credential; else of the hosted API, with the first credential set of CommandToken, StaticToken, and PATUsername with PAT, at the endpoints APIBaseURL and HubLoginURL give, or production when neither is set.
// An unset or empty variable is not set, and an error names the variables, never their values. WithHTTPClient applies only to the hosted API.
func NewClientFromEnvironment(variables EnvironmentVariables, opts ...EnvironmentOption) (*Client, error) {
	if socketPath := environmentValue(variables.SocketPath); socketPath != "" {
		address, err := requireDaemonAddress(runtime.GOOS, socketPath, variables.SocketPath)
		if err != nil {
			return nil, fmt.Errorf("sandbox: %s must be %s", variables.SocketPath, daemonAddressForm(runtime.GOOS))
		}
		return newLocalClientFromEnvironment(address, opts)
	}
	local, err := variables.localDaemon()
	if err != nil {
		return nil, err
	}
	if !local {
		return newCloudClientFromEnvironment(variables, opts)
	}
	address, err := localDaemonAddress(options{}, currentLocalHost())
	if errors.Is(err, errNoHomeDirectory) {
		return nil, variables.noHomeDirectory()
	}
	if err != nil {
		return nil, err
	}
	return newLocalClientFromEnvironment(address, opts)
}

func daemonAddressForm(goos string) string {
	switch goos {
	case "windows":
		return `a named pipe, \\.\pipe\<name> or //./pipe/<name>, whose name is not empty and has no separator`
	case "linux", "darwin":
		return "the absolute path of a Unix socket"
	}
	return "unset: on " + goos + " the SDK does not connect to a local daemon"
}

func (v EnvironmentVariables) noHomeDirectory() error {
	if v.SocketPath == "" {
		return errNoHomeDirectory
	}
	return fmt.Errorf("%w; set %s to the daemon's socket instead", errNoHomeDirectory, v.SocketPath)
}

func newLocalClientFromEnvironment(address string, opts []EnvironmentOption) (*Client, error) {
	o := newEnvironmentOptions(opts, false)
	o.deployment = localDaemonDeployment(address)
	return newClient(o)
}

func newCloudClientFromEnvironment(variables EnvironmentVariables, opts []EnvironmentOption) (*Client, error) {
	auth, usesPAT, err := variables.auth()
	if err != nil {
		return nil, err
	}
	o := newEnvironmentOptions(opts, true)
	o.auth = auth
	if o.deployment, err = variables.deployment(usesPAT); err != nil {
		return nil, err
	}
	return newClient(o)
}

func environmentValue(name string) string {
	if name == "" {
		return ""
	}
	return os.Getenv(name)
}

func (v EnvironmentVariables) localDaemon() (bool, error) {
	value := environmentValue(v.LocalDaemon)
	if value == "" {
		return false, nil
	}
	local, err := strconv.ParseBool(value)
	if err != nil {
		return false, fmt.Errorf("sandbox: %s must be a boolean, such as 1, true, 0 or false", v.LocalDaemon)
	}
	return local, nil
}

func (v EnvironmentVariables) auth() (auth Auth, usesPAT bool, err error) {
	if command := environmentValue(v.CommandToken); command != "" {
		argv := strings.Fields(command)
		if len(argv) == 0 {
			return Auth{}, false, fmt.Errorf("sandbox: %s is set but holds no command", v.CommandToken)
		}
		return TokenAuth(CommandToken(argv[0], argv[1:]...)), false, nil
	}
	if token := environmentValue(v.StaticToken); token != "" {
		return TokenAuth(StaticToken(token)), false, nil
	}
	username, pat := environmentValue(v.PATUsername), environmentValue(v.PAT)
	switch {
	case username != "" && pat != "":
		return PATAuth(username, pat), true, nil
	case username != "":
		return Auth{}, false, setWithout(v.PATUsername, v.PAT, "PAT")
	case pat != "":
		return Auth{}, false, setWithout(v.PAT, v.PATUsername, "PAT username")
	}
	return Auth{}, false, v.noCredentials()
}

func (v EnvironmentVariables) noCredentials() error {
	var alternatives []string
	for _, name := range []string{v.CommandToken, v.StaticToken} {
		if name != "" {
			alternatives = append(alternatives, name)
		}
	}
	if v.PATUsername != "" && v.PAT != "" {
		alternatives = append(alternatives, v.PATUsername+" with "+v.PAT)
	}
	unpaired := v.unpairedPATVariable()
	switch {
	case len(alternatives) == 0 && unpaired == "":
		return errors.New("sandbox: no credentials: the application names no credential variable")
	case len(alternatives) == 0:
		return errors.New("sandbox: no credentials: " + unpaired + ", so none can be set")
	case unpaired != "":
		return errors.New("sandbox: no credentials: set " + oneOf(alternatives) + "; " + unpaired)
	}
	return errors.New("sandbox: no credentials: set " + oneOf(alternatives))
}

func (v EnvironmentVariables) unpairedPATVariable() string {
	switch {
	case v.PATUsername != "" && v.PAT == "":
		return v.PATUsername + " is named without a PAT variable"
	case v.PAT != "" && v.PATUsername == "":
		return v.PAT + " is named without a PAT username variable"
	}
	return ""
}

func oneOf(alternatives []string) string {
	last := len(alternatives) - 1
	switch last {
	case 0:
		return alternatives[0]
	case 1:
		return alternatives[0] + " or " + alternatives[1]
	}
	return strings.Join(alternatives[:last], ", ") + ", or " + alternatives[last]
}

func (v EnvironmentVariables) deployment(usesPAT bool) (deployment, error) {
	apiBaseURL, hubLoginURL := environmentValue(v.APIBaseURL), environmentValue(v.HubLoginURL)
	switch {
	case apiBaseURL == "" && hubLoginURL == "":
		return productionDeployment(), nil
	case apiBaseURL == "":
		return deployment{}, setWithout(v.HubLoginURL, v.APIBaseURL, "API base URL")
	case isLocalDaemonURL(apiBaseURL):
		return deployment{}, v.localDaemonURL()
	case usesPAT && hubLoginURL == "":
		return deployment{}, v.patWithoutHubLoginURL()
	}
	for _, endpoint := range []struct{ name, value string }{{v.APIBaseURL, apiBaseURL}, {v.HubLoginURL, hubLoginURL}} {
		if endpoint.value != "" && !isPlainHTTPSURL(endpoint.value) {
			return deployment{}, fmt.Errorf("sandbox: %s must be an absolute https URL without user info, query or fragment", endpoint.name)
		}
	}
	return httpsDeployment(apiBaseURL, hubLoginURL), nil
}

func (v EnvironmentVariables) patWithoutHubLoginURL() error {
	if v.HubLoginURL == "" {
		return fmt.Errorf("sandbox: a PAT from %s needs a Hub login URL when %s is set, and no Hub login URL variable is named", v.PAT, v.APIBaseURL)
	}
	return fmt.Errorf("sandbox: a PAT from %s needs %s when %s is set", v.PAT, v.HubLoginURL, v.APIBaseURL)
}

func (v EnvironmentVariables) localDaemonURL() error {
	const refused = "sandbox: %s names a local daemon, not the hosted API"
	switch {
	case v.LocalDaemon != "" && v.SocketPath != "":
		return fmt.Errorf(refused+": set %s, or %s to its socket or named pipe, instead", v.APIBaseURL, v.LocalDaemon, v.SocketPath)
	case v.LocalDaemon != "":
		return fmt.Errorf(refused+": set %s instead", v.APIBaseURL, v.LocalDaemon)
	case v.SocketPath != "":
		return fmt.Errorf(refused+": set %s to its socket or named pipe instead", v.APIBaseURL, v.SocketPath)
	}
	return fmt.Errorf(refused, v.APIBaseURL)
}

func setWithout(set, other, otherKind string) error {
	if other == "" {
		return fmt.Errorf("sandbox: %s is set but no %s variable is named", set, otherKind)
	}
	return fmt.Errorf("sandbox: %s is set but %s is not", set, other)
}
