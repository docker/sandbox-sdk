package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/docker/sandbox-sdk/go/internal/wire"
)

type PortProtocol string

const (
	PortProtocolTCP  PortProtocol = "tcp"
	PortProtocolTCP4 PortProtocol = "tcp4"
	PortProtocolTCP6 PortProtocol = "tcp6"
)

type Port struct {
	Number   int
	Protocol PortProtocol
	URL      string
	ETag     string
	Bindings []PortBinding
}

// PortBinding is one host binding of a published port.
// HostIP and HostPort are nil when unreported; an empty HostIP means all addresses.
type PortBinding struct {
	Protocol PortProtocol
	HostIP   *string
	HostPort *int
	URL      string
	Name     string
}

type PortOrder string

const (
	PortOrderIDAsc  PortOrder = "id asc"
	PortOrderIDDesc PortOrder = "id desc"
)

type ListPortsOptions struct {
	Protocol PortProtocol
	OrderBy  PortOrder
	Limit    int
}

func (o ListPortsOptions) query(pageCursor string) (url.Values, error) {
	if strings.Contains(string(o.Protocol), ",") {
		return nil, fmt.Errorf("sandbox: filter value %q contains a comma", o.Protocol)
	}
	query := url.Values{}
	if o.Protocol != "" {
		query.Set("filter", "protocol="+string(o.Protocol))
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

func portPath(sandboxID string, number int) string {
	return sandboxPath(sandboxID) + "/ports/" + strconv.Itoa(number)
}

func checkPortNumber(method string, number int) error {
	if number < 1 || number > 65535 {
		return fmt.Errorf("sandbox: Sandbox.%s: port number %d is not between 1 and 65535", method, number)
	}
	return nil
}

func portOf(w wire.Port) Port {
	port := Port{Number: int(w.Number), Protocol: PortProtocol(valueOf(w.Protocol)), URL: valueOf(w.Url), ETag: valueOf(w.Etag)}
	for _, b := range w.Bindings {
		binding := PortBinding{Protocol: PortProtocol(b.Protocol), HostIP: b.HostIp, URL: valueOf(b.Url), Name: valueOf(b.Name)}
		if b.HostPort != nil {
			hostPort := int(*b.HostPort)
			binding.HostPort = &hostPort
		}
		port.Bindings = append(port.Bindings, binding)
	}
	return port
}

func decodePort(resp *response) (Port, error) {
	var w wire.PortResponse
	if err := resp.decode(&w); err != nil {
		return Port{}, err
	}
	port := portOf(wire.Port{Number: w.Number, Protocol: w.Protocol, Url: w.Url, Etag: w.Etag, Bindings: w.Bindings})
	if port.ETag == "" {
		port.ETag = strings.Trim(resp.header.Get("ETag"), `"`)
	}
	return port, nil
}

// CreatePort publishes a TCP port on the sandbox.
func (s *Sandbox) CreatePort(ctx context.Context, number int, opts ...CallOption) (Port, error) {
	if err := checkPortNumber("CreatePort", number); err != nil {
		return Port{}, err
	}
	served, err := s.client.features.served(ctx, "port.create")
	if err != nil {
		return Port{}, err
	}
	key, err := idempotencyKey(served, "port.create", opts)
	if err != nil {
		return Port{}, err
	}
	body, err := json.Marshal(wire.PortCreateRequest{Number: int32(number)})
	if err != nil {
		return Port{}, fmt.Errorf("sandbox: encode port: %w", err)
	}
	resp, err := s.client.tr.do(ctx, request{method: http.MethodPost, path: sandboxPath(s.id) + "/ports", body: body, idempotencyKey: key})
	if err != nil {
		return Port{}, err
	}
	return decodePort(resp)
}

// Port reads a published port by number.
func (s *Sandbox) Port(ctx context.Context, number int) (Port, error) {
	if err := checkPortNumber("Port", number); err != nil {
		return Port{}, err
	}
	resp, err := s.action(ctx, "port.get", request{method: http.MethodGet, path: portPath(s.id, number)})
	if err != nil {
		return Port{}, err
	}
	return decodePort(resp)
}

// PortsPage returns one page of published ports (empty pageCursor starts at the first page).
func (s *Sandbox) PortsPage(ctx context.Context, opts ListPortsOptions, pageCursor string) (Page[Port], error) {
	query, err := opts.query(pageCursor)
	if err != nil {
		return Page[Port]{}, err
	}
	resp, err := s.action(ctx, "port.list", request{method: http.MethodGet, path: sandboxPath(s.id) + "/ports", query: query})
	if err != nil {
		return Page[Port]{}, err
	}
	var list wire.PortList
	if err := resp.decode(&list); err != nil {
		return Page[Port]{}, err
	}
	page := Page[Port]{NextPageCursor: valueOf(list.NextPageCursor), TotalCount: list.TotalCount}
	for _, p := range list.Ports {
		page.Items = append(page.Items, portOf(p))
	}
	return page, nil
}

// Ports lazily iterates over published ports of the sandbox.
func (s *Sandbox) Ports(ctx context.Context, opts ListPortsOptions) iter.Seq2[Port, error] {
	return pages(ctx, func(ctx context.Context, pageCursor string) (Page[Port], error) {
		return s.PortsPage(ctx, opts, pageCursor)
	})
}

// DeletePort unpublishes a port; an unpublished port succeeds.
func (s *Sandbox) DeletePort(ctx context.Context, number int) error {
	if err := checkPortNumber("DeletePort", number); err != nil {
		return err
	}
	_, err := s.action(ctx, "port.delete", request{method: http.MethodDelete, path: portPath(s.id, number)})
	return err
}
