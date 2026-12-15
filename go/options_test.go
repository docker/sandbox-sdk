package sandbox_test

import (
	"net/http"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func TestEndpointsAndHTTPClientAreNotLocalOptions(t *testing.T) {
	cloudOnly := map[string]sandbox.CloudOption{
		"WithCloudEndpoints":  sandbox.WithCloudEndpoints("https://api.example.com", ""),
		"WithCloudHTTPClient": sandbox.WithCloudHTTPClient(&http.Client{}),
	}
	for name, option := range cloudOnly {
		if _, ok := option.(sandbox.LocalOption); ok {
			t.Errorf("%s is a LocalOption", name)
		}
	}
}

func TestWithLocalSocketPathIsNotACloudOption(t *testing.T) {
	if _, ok := sandbox.WithLocalSocketPath("/tmp/api.sock").(sandbox.CloudOption); ok {
		t.Fatal("WithLocalSocketPath is a CloudOption")
	}
}

func TestSharedOptionsAreCloudAndLocalOptions(t *testing.T) {
	shared := map[string]sandbox.ClientOption{
		"WithClientRetryPolicy":       sandbox.WithClientRetryPolicy(sandbox.DefaultRetryPolicy()),
		"WithClientPollInterval":      sandbox.WithClientPollInterval(time.Second),
		"WithClientFeaturesMaxAge":    sandbox.WithClientFeaturesMaxAge(time.Minute),
		"WithClientConcurrencyChecks": sandbox.WithClientConcurrencyChecks(),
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
