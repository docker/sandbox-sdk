package sandbox_test

import (
	"net/http"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func TestEndpointsAndHTTPClientAreNotLocalOptions(t *testing.T) {
	cloudOnly := map[string]sandbox.CloudOption{
		"WithEndpoints":  sandbox.WithEndpoints("https://api.example.com", ""),
		"WithHTTPClient": sandbox.WithHTTPClient(&http.Client{}),
	}
	for name, option := range cloudOnly {
		if _, ok := option.(sandbox.LocalOption); ok {
			t.Errorf("%s is a LocalOption", name)
		}
	}
}

func TestWithSocketPathIsNotACloudOption(t *testing.T) {
	if _, ok := sandbox.WithSocketPath("/tmp/api.sock").(sandbox.CloudOption); ok {
		t.Fatal("WithSocketPath is a CloudOption")
	}
}

func TestEndpointsAndSocketPathAreNotEnvironmentOptions(t *testing.T) {
	others := map[string]any{
		"WithEndpoints":  sandbox.WithEndpoints("https://api.example.com", ""),
		"WithSocketPath": sandbox.WithSocketPath("/tmp/api.sock"),
	}
	for name, option := range others {
		if _, ok := option.(sandbox.EnvironmentOption); ok {
			t.Errorf("%s is an EnvironmentOption", name)
		}
	}
}

func TestHTTPClientIsAnEnvironmentOptionAndACloudOption(t *testing.T) {
	var option sandbox.CloudOption = sandbox.WithHTTPClient(&http.Client{})

	if _, ok := option.(sandbox.EnvironmentOption); !ok {
		t.Fatal("WithHTTPClient is not an EnvironmentOption")
	}
}

func TestSharedOptionsAreCloudLocalAndEnvironmentOptions(t *testing.T) {
	shared := map[string]sandbox.Option{
		"WithRetryPolicy":       sandbox.WithRetryPolicy(sandbox.DefaultRetryPolicy()),
		"WithPollInterval":      sandbox.WithPollInterval(time.Second),
		"WithFeaturesMaxAge":    sandbox.WithFeaturesMaxAge(time.Minute),
		"WithConcurrencyChecks": sandbox.WithConcurrencyChecks(),
	}
	for name, option := range shared {
		if _, ok := any(option).(sandbox.CloudOption); !ok {
			t.Errorf("%s is not a CloudOption", name)
		}
		if _, ok := any(option).(sandbox.LocalOption); !ok {
			t.Errorf("%s is not a LocalOption", name)
		}
		if _, ok := any(option).(sandbox.EnvironmentOption); !ok {
			t.Errorf("%s is not an EnvironmentOption", name)
		}
	}
}
