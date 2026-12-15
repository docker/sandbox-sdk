package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

type VolumeInfo struct {
	ID          string
	DisplayName string
	CreatedAt   time.Time
	ETag        string
}

type VolumeOrder string

const (
	VolumeOrderCreatedAtAsc  VolumeOrder = "created_at asc"
	VolumeOrderCreatedAtDesc VolumeOrder = "created_at desc"
	VolumeOrderIDAsc         VolumeOrder = "id asc"
	VolumeOrderIDDesc        VolumeOrder = "id desc"
)

type ListVolumesOptions struct {
	DisplayName string
	OrderBy     VolumeOrder
	Limit       int
}

func (o ListVolumesOptions) query(pageCursor string) (url.Values, error) {
	if strings.Contains(o.DisplayName, ",") {
		return nil, fmt.Errorf("sandbox: filter value %q contains a comma", o.DisplayName)
	}
	query := url.Values{}
	if o.DisplayName != "" {
		query.Set("filter", "display_name="+o.DisplayName)
	}
	if o.OrderBy != "" {
		query.Set("order_by", string(o.OrderBy))
	}
	if o.Limit > 0 {
		query.Set("limit", strconv.Itoa(o.Limit))
	}
	if pageCursor != "" {
		query.Set("page_cursor", pageCursor)
	}
	return query, nil
}

type VolumePatch struct {
	DisplayName string
}

type VolumesClient struct {
	tr                *transport
	features          *FeaturesClient
	concurrencyChecks bool
}

// Volume is a handle to a volume; safe for concurrent use.
type Volume struct {
	client *VolumesClient
	id     string
	state  handleState[VolumeInfo]
}

func (v *Volume) ID() string { return v.id }

func (v *Volume) DisplayName() string { return v.state.current().DisplayName }

func (v *Volume) Info() VolumeInfo { return v.state.current() }

func (v *Volume) String() string {
	info, ok := v.state.load()
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s %q", v.id, info.DisplayName)
}

func (v *Volume) storeAnswer(resp *response) error {
	info, err := decodeVolumeInfo(resp)
	if err != nil {
		return err
	}
	v.state.storeAnswer(info)
	return nil
}

func (c *VolumesClient) handle(info VolumeInfo) *Volume {
	v := &Volume{client: c, id: info.ID}
	v.state.init(info)
	return v
}

func volumePath(id string) string { return "/v0/volumes/" + url.PathEscape(id) }

func decodeVolumeInfo(resp *response) (VolumeInfo, error) {
	var v wire.Volume
	if err := resp.decode(&v); err != nil {
		return VolumeInfo{}, err
	}
	if v.Etag == "" {
		v.Etag = strings.Trim(resp.header.Get("ETag"), `"`)
	}
	return VolumeInfo{ID: v.Id, DisplayName: v.DisplayName, CreatedAt: v.CreatedAt, ETag: v.Etag}, nil
}

func (c *VolumesClient) read(ctx context.Context, id string) (VolumeInfo, error) {
	if err := c.features.require(ctx, "volume.get"); err != nil {
		return VolumeInfo{}, err
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodGet, path: volumePath(id)})
	if err != nil {
		return VolumeInfo{}, err
	}
	return decodeVolumeInfo(resp)
}

// Create creates a volume with the given displayName.
func (c *VolumesClient) Create(ctx context.Context, displayName string, opts ...CallOption) (*Volume, error) {
	if displayName == "" {
		return nil, errors.New("sandbox: Volumes.Create needs a display name")
	}
	served, err := c.features.served(ctx, "volume.create")
	if err != nil {
		return nil, err
	}
	key, err := idempotencyKey(served, "volume.create", opts)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(wire.VolumeCreateRequest{DisplayName: displayName})
	if err != nil {
		return nil, fmt.Errorf("sandbox: encode volume: %w", err)
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodPost, path: "/v0/volumes", body: body, idempotencyKey: key})
	if err != nil {
		return nil, err
	}
	info, err := decodeVolumeInfo(resp)
	if err != nil {
		return nil, err
	}
	return c.handle(info), nil
}

// Get fetches a volume by id.
func (c *VolumesClient) Get(ctx context.Context, id string) (*Volume, error) {
	info, err := c.read(ctx, id)
	if err != nil {
		return nil, err
	}
	return c.handle(info), nil
}

// ListPage returns one page of volumes (empty pageCursor starts at the first page).
func (c *VolumesClient) ListPage(ctx context.Context, opts ListVolumesOptions, pageCursor string) (Page[*Volume], error) {
	if err := c.features.require(ctx, "volume.list"); err != nil {
		return Page[*Volume]{}, err
	}
	query, err := opts.query(pageCursor)
	if err != nil {
		return Page[*Volume]{}, err
	}
	resp, err := c.tr.do(ctx, request{method: http.MethodGet, path: "/v0/volumes", query: query})
	if err != nil {
		return Page[*Volume]{}, err
	}
	var list wire.VolumeList
	if err := resp.decode(&list); err != nil {
		return Page[*Volume]{}, err
	}
	page := Page[*Volume]{NextPageCursor: valueOf(list.NextPageCursor), TotalCount: list.TotalCount}
	for _, v := range list.Volumes {
		page.Items = append(page.Items, c.handle(VolumeInfo{ID: v.Id, DisplayName: v.DisplayName, CreatedAt: v.CreatedAt, ETag: v.Etag}))
	}
	return page, nil
}

// List lazily iterates over matching volumes.
func (c *VolumesClient) List(ctx context.Context, opts ListVolumesOptions) iter.Seq2[*Volume, error] {
	return pages(ctx, func(ctx context.Context, pageCursor string) (Page[*Volume], error) {
		return c.ListPage(ctx, opts, pageCursor)
	})
}

func (c *VolumesClient) delete(ctx context.Context, id, ifMatch string) error {
	if err := c.features.require(ctx, "volume.delete"); err != nil {
		return err
	}
	_, err := c.tr.do(ctx, request{method: http.MethodDelete, path: volumePath(id), ifMatch: ifMatch})
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	return nil
}

// Delete deletes a volume by id without If-Match; an already-deleted volume succeeds.
func (c *VolumesClient) Delete(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("sandbox: Volumes.Delete needs a volume id")
	}
	return c.delete(ctx, id, "")
}

func (v *Volume) precondition() (string, error) {
	if !v.client.concurrencyChecks {
		return "", nil
	}
	etag := v.state.current().ETag
	if etag == "" {
		return "", fmt.Errorf("sandbox: the handle of volume %s has no ETag; call Refresh first", v.id)
	}
	return quoted(etag), nil
}

// Refresh reloads the volume state from the API.
func (v *Volume) Refresh(ctx context.Context) error {
	ticket := v.state.ticket()
	info, err := v.client.read(ctx, v.id)
	if err != nil {
		return err
	}
	v.state.store(ticket, info)
	return nil
}

// Update patches the volume (fails with ErrVolumeAttached if attached to a sandbox).
func (v *Volume) Update(ctx context.Context, patch VolumePatch, opts ...CallOption) error {
	if patch.DisplayName == "" {
		return errors.New("sandbox: Volume.Update needs a patch that changes a field")
	}
	ifMatch, err := v.precondition()
	if err != nil {
		return err
	}
	served, err := v.client.features.served(ctx, "volume.update")
	if err != nil {
		return err
	}
	key, err := idempotencyKey(served, "volume.update", opts)
	if err != nil {
		return err
	}
	body, err := json.Marshal(wire.VolumePatch{DisplayName: &patch.DisplayName})
	if err != nil {
		return fmt.Errorf("sandbox: encode volume patch: %w", err)
	}
	resp, err := v.client.tr.do(ctx, request{
		method: http.MethodPatch, path: volumePath(v.id), body: body, contentType: "application/merge-patch+json",
		idempotencyKey: key, ifMatch: ifMatch,
	})
	if err != nil {
		return err
	}
	return v.storeAnswer(resp)
}

// Delete deletes the volume; an already-deleted volume succeeds.
func (v *Volume) Delete(ctx context.Context) error {
	ifMatch, err := v.precondition()
	if err != nil {
		return err
	}
	return v.client.delete(ctx, v.id, ifMatch)
}
