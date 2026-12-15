package sandbox_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	sandbox "github.com/docker/sandbox-sdk/go"
)

const volumesFeaturesJSON = `{"etag":"rev-1","actions":{` +
	`"feature.get":{"served":true},` +
	`"volume.create":{"served":true,"replay":"optional"},"volume.get":{"served":true},"volume.list":{"served":true},` +
	`"volume.update":{"served":true,"replay":"optional"},"volume.delete":{"served":true}},"_info":"Features of this deployment."}`

func volumeJSON(id, displayName, etag string) string {
	return fmt.Sprintf(`{"id":%q,"display_name":%q,"created_at":"2026-12-01T10:00:00Z","etag":%q,"_info":"A volume."}`, id, displayName, etag)
}

func volumesClient(t *testing.T, features string, handler http.HandlerFunc, opts ...sandbox.CloudOption) (*sandbox.Client, *requestLog) {
	t.Helper()
	api, log := newSandboxAPIWithFeatures(t, features, handler)
	return newClient(t, api, withToken("t"), opts...), log
}

func serveVolume(displayName, etag string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		case http.MethodPost:
			writeJSON(w, http.StatusCreated, volumeJSON("vol1", displayName, etag))
		default:
			writeJSON(w, http.StatusOK, volumeJSON("vol1", displayName, etag))
		}
	}
}

func TestVolumesCreateSendsTheDisplayNameWithAnIdempotencyKeyAndReturnsTheHandle(t *testing.T) {
	client, log := volumesClient(t, volumesFeaturesJSON, serveVolume("cache", "e1"))

	volume, err := client.Volumes.Create(context.Background(), "cache")
	if err != nil {
		t.Fatal(err)
	}

	got := log.all()[0]
	if got.method != http.MethodPost || got.path != "/v0/volumes" || got.header.Get("Idempotency-Key") == "" || got.header.Get("If-Match") != "" ||
		!reflect.DeepEqual(decodeBody(t, got.body), map[string]any{"display_name": "cache"}) {
		t.Fatalf("request = %+v", got)
	}
	want := sandbox.VolumeInfo{ID: "vol1", DisplayName: "cache", CreatedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), ETag: "e1"}
	if volume.ID() != "vol1" || volume.DisplayName() != "cache" || volume.Info() != want || volume.String() != `vol1 "cache"` {
		t.Fatalf("volume = %v, info = %+v", volume, volume.Info())
	}
}

func TestVolumesCreateSendsTheCallersIdempotencyKey(t *testing.T) {
	client, log := volumesClient(t, volumesFeaturesJSON, serveVolume("cache", "e1"))

	if _, err := client.Volumes.Create(context.Background(), "cache", sandbox.WithIdempotencyKey("key-1")); err != nil {
		t.Fatal(err)
	}

	if got := log.all()[0].header.Get("Idempotency-Key"); got != "key-1" {
		t.Fatalf("Idempotency-Key = %q", got)
	}
}

func TestVolumesCreateSendsNoIdempotencyKeyWhereReplayIsUnsupported(t *testing.T) {
	features := strings.Replace(volumesFeaturesJSON, `"volume.create":{"served":true,"replay":"optional"}`, `"volume.create":{"served":true,"replay":"unsupported"}`, 1)
	client, log := volumesClient(t, features, serveVolume("cache", "e1"))

	if _, err := client.Volumes.Create(context.Background(), "cache"); err != nil {
		t.Fatal(err)
	}
	_, err := client.Volumes.Create(context.Background(), "cache", sandbox.WithIdempotencyKey("key-1"))

	if got := log.all()[0].header.Get("Idempotency-Key"); got != "" || !errors.Is(err, sandbox.ErrNotSupported) || len(log.all()) != 1 {
		t.Fatalf("Idempotency-Key = %q, err of a given key = %v, requests = %v", got, err, log.lines())
	}
}

func TestVolumesCreateRefusesAnEmptyDisplayNameBeforeAnyRequest(t *testing.T) {
	client, log := volumesClient(t, volumesFeaturesJSON, serveVolume("cache", "e1"))

	_, err := client.Volumes.Create(context.Background(), "")

	if err == nil || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestVolumesCreateOfATakenDisplayNameMatchesErrNameInUse(t *testing.T) {
	client, _ := volumesClient(t, volumesFeaturesJSON, serveError(http.StatusConflict, "", errorEnvelope("already_exists", "NAME_IN_USE")))

	_, err := client.Volumes.Create(context.Background(), "cache")

	if !errors.Is(err, sandbox.ErrNameInUse) || !errors.Is(err, sandbox.ErrAlreadyExists) {
		t.Fatalf("err = %v", err)
	}
}

func TestVolumesGetReadsTheVolumeIntoANewHandle(t *testing.T) {
	client, log := volumesClient(t, volumesFeaturesJSON, serveVolume("cache", "e1"))

	volume, err := client.Volumes.Get(context.Background(), "vol 1")
	if err != nil {
		t.Fatal(err)
	}

	if got := log.all()[0]; got.method != http.MethodGet || (got.path != "/v0/volumes/vol 1" && got.path != "/v0/volumes/vol%201") {
		t.Fatalf("request = %+v", got)
	}
	if volume.Info().ETag != "e1" || volume.DisplayName() != "cache" {
		t.Fatalf("info = %+v", volume.Info())
	}
}

func TestVolumeTakesTheETagHeaderWhenTheBodyHasNone(t *testing.T) {
	client, _ := volumesClient(t, volumesFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("ETag", `"h1"`)
		writeJSON(w, http.StatusOK, volumeJSON("vol1", "cache", ""))
	})

	volume, err := client.Volumes.Get(context.Background(), "vol1")
	if err != nil {
		t.Fatal(err)
	}

	if volume.Info().ETag != "h1" {
		t.Fatalf("ETag = %q, want the header's without quotes", volume.Info().ETag)
	}
}

func TestVolumeRefreshReplacesTheState(t *testing.T) {
	etag := "e1"
	client, _ := volumesClient(t, volumesFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, volumeJSON("vol1", "cache-"+etag, etag))
	})
	volume, err := client.Volumes.Get(context.Background(), "vol1")
	if err != nil {
		t.Fatal(err)
	}
	etag = "e2"

	if err := volume.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	if volume.Info().ETag != "e2" || volume.DisplayName() != "cache-e2" {
		t.Fatalf("info = %+v", volume.Info())
	}
}

func TestVolumesListSendsFilterOrderAndLimitAndFollowsTheCursor(t *testing.T) {
	client, log := volumesClient(t, volumesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page_cursor") == "" {
			writeJSON(w, http.StatusOK, `{"volumes":[`+volumeJSON("vol1", "cache", "e1")+`],"next_page_cursor":"c2","total_count":2,"_info":"Volumes."}`)
			return
		}
		writeJSON(w, http.StatusOK, `{"volumes":[`+volumeJSON("vol2", "cache", "e2")+`],"total_count":2,"_info":"Volumes."}`)
	})
	opts := sandbox.ListVolumesOptions{DisplayName: "cache", OrderBy: sandbox.VolumeOrderIDAsc, Limit: 1}

	var ids []string
	for volume, err := range client.Volumes.List(context.Background(), opts) {
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, volume.ID())
	}

	requests := log.all()
	if !slices.Equal(ids, []string{"vol1", "vol2"}) || len(requests) != 2 {
		t.Fatalf("ids = %v, requests = %v", ids, log.lines())
	}
	if q := requests[0].query; q != "filter=display_name%3Dcache&limit=1&order_by=id+asc" {
		t.Fatalf("query = %q", q)
	}
	if q := requests[1].query; !strings.Contains(q, "page_cursor=c2") {
		t.Fatalf("second query = %q", q)
	}
}

func TestVolumesListPageReturnsTheCursorTotalAndItems(t *testing.T) {
	client, _ := volumesClient(t, volumesFeaturesJSON, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `{"volumes":[`+volumeJSON("vol1", "cache", "e1")+`],"next_page_cursor":"c2","total_count":2,"_info":"Volumes."}`)
	})

	page, err := client.Volumes.ListPage(context.Background(), sandbox.ListVolumesOptions{}, "")

	if err != nil || page.NextPageCursor != "c2" || page.TotalCount != 2 || len(page.Items) != 1 || page.Items[0].Info().ETag != "e1" {
		t.Fatalf("page = %+v, err = %v", page, err)
	}
}

func TestVolumesListRefusesAFilterValueWithAComma(t *testing.T) {
	client, log := volumesClient(t, volumesFeaturesJSON, serveVolume("cache", "e1"))

	_, err := client.Volumes.ListPage(context.Background(), sandbox.ListVolumesOptions{DisplayName: "a,b"}, "")

	if err == nil || !strings.Contains(err.Error(), "comma") || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestVolumeUpdateSendsAMergePatchWithoutIfMatchAndStoresTheAnswer(t *testing.T) {
	client, log := volumesClient(t, volumesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			writeJSON(w, http.StatusOK, volumeJSON("vol1", "renamed", "e2"))
			return
		}
		writeJSON(w, http.StatusOK, volumeJSON("vol1", "cache", "e1"))
	})
	volume, err := client.Volumes.Get(context.Background(), "vol1")
	if err != nil {
		t.Fatal(err)
	}

	if err := volume.Update(context.Background(), sandbox.VolumePatch{DisplayName: "renamed"}); err != nil {
		t.Fatal(err)
	}

	got := log.all()[1]
	if got.method != http.MethodPatch || got.path != "/v0/volumes/vol1" || got.header.Get("Content-Type") != "application/merge-patch+json" ||
		got.header.Get("If-Match") != "" || got.header.Get("Idempotency-Key") == "" ||
		!reflect.DeepEqual(decodeBody(t, got.body), map[string]any{"display_name": "renamed"}) {
		t.Fatalf("request = %+v", got)
	}
	if volume.DisplayName() != "renamed" || volume.Info().ETag != "e2" {
		t.Fatalf("info = %+v", volume.Info())
	}
}

func TestVolumeUpdateRefusesAnEmptyPatchBeforeAnyRequest(t *testing.T) {
	client, log := volumesClient(t, volumesFeaturesJSON, serveVolume("cache", "e1"))
	volume, err := client.Volumes.Get(context.Background(), "vol1")
	if err != nil {
		t.Fatal(err)
	}

	err = volume.Update(context.Background(), sandbox.VolumePatch{})

	if err == nil || len(log.all()) != 1 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestVolumeUpdateOfAnAttachedVolumeMatchesErrVolumeAttachedAndErrConflict(t *testing.T) {
	client, _ := volumesClient(t, volumesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			writeJSON(w, http.StatusConflict, errorEnvelope("conflict", "VOLUME_ATTACHED"))
			return
		}
		writeJSON(w, http.StatusOK, volumeJSON("vol1", "cache", "e1"))
	})
	volume, err := client.Volumes.Get(context.Background(), "vol1")
	if err != nil {
		t.Fatal(err)
	}

	err = volume.Update(context.Background(), sandbox.VolumePatch{DisplayName: "renamed"})

	if !errors.Is(err, sandbox.ErrVolumeAttached) || !errors.Is(err, sandbox.ErrConflict) || errors.Is(err, sandbox.ErrNameInUse) {
		t.Fatalf("err = %v", err)
	}
	if volume.DisplayName() != "cache" || volume.Info().ETag != "e1" {
		t.Fatalf("info = %+v after a refused update", volume.Info())
	}
}

func TestVolumeUpdateAndDeleteSendIfMatchUnderConcurrencyChecks(t *testing.T) {
	client, log := volumesClient(t, volumesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, volumeJSON("vol1", "cache", "e1"))
		case http.MethodPatch:
			writeJSON(w, http.StatusOK, volumeJSON("vol1", "renamed", "e2"))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}, sandbox.WithClientConcurrencyChecks())
	volume, err := client.Volumes.Get(context.Background(), "vol1")
	if err != nil {
		t.Fatal(err)
	}

	if err := volume.Update(context.Background(), sandbox.VolumePatch{DisplayName: "renamed"}); err != nil {
		t.Fatal(err)
	}
	if err := volume.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}

	requests := log.all()
	if got := requests[1].header.Get("If-Match"); got != `"e1"` {
		t.Fatalf("If-Match of update = %q, want the ETag of the read", got)
	}
	if del := requests[2]; del.method != http.MethodDelete || del.header.Get("If-Match") != `"e2"` || del.header.Get("Idempotency-Key") != "" {
		t.Fatalf("delete = %+v, want If-Match of the ETag of the update's answer", del)
	}
}

func TestVolumeUpdateUnderConcurrencyChecksRefusesAHandleWithoutAnETag(t *testing.T) {
	client, log := volumesClient(t, volumesFeaturesJSON, serveVolume("cache", ""), sandbox.WithClientConcurrencyChecks())
	volume, err := client.Volumes.Get(context.Background(), "vol1")
	if err != nil {
		t.Fatal(err)
	}

	err = volume.Update(context.Background(), sandbox.VolumePatch{DisplayName: "renamed"})

	if err == nil || !strings.Contains(err.Error(), "no ETag") || len(log.all()) != 1 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestVolumeUpdateWithAStaleETagMatchesErrFailedPrecondition(t *testing.T) {
	client, _ := volumesClient(t, volumesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, volumeJSON("vol1", "cache", "e1"))
			return
		}
		writeJSON(w, http.StatusPreconditionFailed, errorEnvelope("failed_precondition", ""))
	}, sandbox.WithClientConcurrencyChecks())
	volume, err := client.Volumes.Get(context.Background(), "vol1")
	if err != nil {
		t.Fatal(err)
	}

	err = volume.Update(context.Background(), sandbox.VolumePatch{DisplayName: "renamed"})

	if !errors.Is(err, sandbox.ErrFailedPrecondition) || volume.Info().ETag != "e1" {
		t.Fatalf("err = %v, ETag = %q", err, volume.Info().ETag)
	}
}

func TestVolumeDeleteTreatsAGoneVolumeAsDeleted(t *testing.T) {
	client, log := volumesClient(t, volumesFeaturesJSON, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, volumeJSON("vol1", "cache", "e1"))
			return
		}
		writeJSON(w, http.StatusNotFound, errorEnvelope("not_found", ""))
	})
	volume, err := client.Volumes.Get(context.Background(), "vol1")
	if err != nil {
		t.Fatal(err)
	}

	if err := volume.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}

	if got := log.all()[1]; got.method != http.MethodDelete || got.header.Get("If-Match") != "" || got.header.Get("Idempotency-Key") != "" {
		t.Fatalf("delete = %+v", got)
	}
}

func TestVolumesDeleteByIDNeverSendsIfMatch(t *testing.T) {
	client, log := volumesClient(t, volumesFeaturesJSON, serveVolume("cache", "e1"), sandbox.WithClientConcurrencyChecks())

	if err := client.Volumes.Delete(context.Background(), "vol1"); err != nil {
		t.Fatal(err)
	}

	if got := log.all()[0]; got.method != http.MethodDelete || got.path != "/v0/volumes/vol1" || got.header.Get("If-Match") != "" {
		t.Fatalf("delete = %+v", got)
	}
}

func TestVolumesDeleteRefusesAnEmptyID(t *testing.T) {
	client, log := volumesClient(t, volumesFeaturesJSON, serveVolume("cache", "e1"))

	if err := client.Volumes.Delete(context.Background(), ""); err == nil || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestVolumeCallsAreRefusedWhereTheActionIsNotServed(t *testing.T) {
	ctx := context.Background()
	none, noneLog := volumesClient(t, `{"etag":"r","actions":{"feature.get":{"served":true}},"_info":"Features."}`, serveVolume("cache", "e1"))
	calls := map[string]func() error{
		"create": func() error { _, err := none.Volumes.Create(ctx, "cache"); return err },
		"get":    func() error { _, err := none.Volumes.Get(ctx, "vol1"); return err },
		"list":   func() error { _, err := none.Volumes.ListPage(ctx, sandbox.ListVolumesOptions{}, ""); return err },
		"delete": func() error { return none.Volumes.Delete(ctx, "vol1") },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, sandbox.ErrNotSupported) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if len(noneLog.all()) != 0 {
		t.Fatalf("requests = %v", noneLog.lines())
	}

	getOnly, getOnlyLog := volumesClient(t, `{"etag":"r","actions":{"feature.get":{"served":true},"volume.get":{"served":true}},"_info":"Features."}`, serveVolume("cache", "e1"))
	volume, err := getOnly.Volumes.Get(ctx, "vol1")
	if err != nil {
		t.Fatal(err)
	}
	if err := volume.Update(ctx, sandbox.VolumePatch{DisplayName: "renamed"}); !errors.Is(err, sandbox.ErrNotSupported) {
		t.Errorf("update: err = %v", err)
	}
	if err := volume.Delete(ctx); !errors.Is(err, sandbox.ErrNotSupported) {
		t.Errorf("delete: err = %v", err)
	}
	if len(getOnlyLog.all()) != 1 {
		t.Fatalf("requests = %v, want the get alone", getOnlyLog.lines())
	}
}

func TestVolumesOfTheLocalDaemonAreReachedWithoutCredentials(t *testing.T) {
	var authorization []string
	socket := serveOnUnixSocket(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v0/features" {
			writeJSON(w, http.StatusOK, volumesFeaturesJSON)
			return
		}
		authorization = append(authorization, r.Header.Get("Authorization"))
		serveVolume("cache", "e1")(w, r)
	})
	client := localDaemonClient(t, socket)

	volume, err := client.Volumes.Create(context.Background(), "cache")
	if err != nil {
		t.Fatal(err)
	}
	if err := volume.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(authorization, []string{"", ""}) {
		t.Fatalf("Authorization headers = %q, want none", authorization)
	}
}

func TestZeroVolumeReadsAsZeroValues(t *testing.T) {
	var volume sandbox.Volume

	if volume.ID() != "" || volume.DisplayName() != "" || volume.Info() != (sandbox.VolumeInfo{}) || volume.String() != "" {
		t.Fatalf("zero volume = %q, info = %+v", volume.String(), volume.Info())
	}
}
