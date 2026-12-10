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

func TestSharedOptionsAreCloudAndLocalOptions(t *testing.T) {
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
	}
}
