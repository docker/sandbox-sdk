package wire

import (
	"encoding/json"
	"testing"
)

func TestReadRetainedVolumeBinding(t *testing.T) {
	var binding SandboxVolumeBinding
	if err := json.Unmarshal([]byte(`{"path":"/data","outcome":"retained","declared_by":"oci://docker.io/acme/mix:3"}`), &binding); err != nil {
		t.Fatal(err)
	}
	if binding.Outcome != SandboxVolumeBindingOutcomeRetained || !binding.Outcome.Valid() || binding.VolumeId != nil {
		t.Errorf("binding = %+v, want a valid retained outcome with no volume ID", binding)
	}
}
