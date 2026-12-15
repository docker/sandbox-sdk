package sandbox_test

import (
	"context"
	"net/http"
	"reflect"
	"testing"
)

func TestFeaturesGetReturnsActionsFromTheAPI(t *testing.T) {
	var method, path string
	api := newAPI(t, func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		serveFeatures(w, r)
	})

	features, err := newClient(t, api, withToken("t")).Features.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if method != http.MethodGet || path != "/v0/features" {
		t.Fatalf("request = %s %s", method, path)
	}
	if features.ETag != "rev-1" || len(features.Actions) != 3 {
		t.Fatalf("features = %+v", features)
	}
	if got := features.Actions["feature.get"]; !got.Served || got.Revisions != "optional" {
		t.Fatalf("feature.get = %+v", got)
	}
	list := features.Actions["sandbox.list"]
	if list.Filtering != "optional" || list.Ordering != "optional" || !reflect.DeepEqual(list.Pagination, []string{"cursor"}) || list.Limits.MaxPageSize != 100 {
		t.Fatalf("sandbox.list = %+v", list)
	}
	create := features.Actions["sandbox.create"]
	if create.Served || create.Replay != "optional" || !reflect.DeepEqual(create.Inputs, []string{"policy_ids"}) {
		t.Fatalf("sandbox.create = %+v", create)
	}
}

func TestFeaturesGetToleratesUnknownFieldsAndEnumValues(t *testing.T) {
	api := newAPI(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"etag":"r","future":{},"actions":{"widget.frob":{"served":true,"revisions":"sometimes","novel":1}},"_info":"x"}`))
	})

	features, err := newClient(t, api, withToken("t")).Features.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if got := features.Actions["widget.frob"]; !got.Served || got.Revisions != "sometimes" {
		t.Fatalf("widget.frob = %+v", got)
	}
}
