package sandbox_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	sandbox "github.com/docker/sandbox-sdk/go"
)

func createdResources(t *testing.T, opts ...sandbox.CreateOption) any {
	t.Helper()
	client, log := sandboxClient(t, createdAs201)
	if _, err := client.Sandboxes.Create(context.Background(), append([]sandbox.CreateOption{sandbox.WithCreateDisplayName("demo")}, opts...)...); err != nil {
		t.Fatal(err)
	}
	return createBodies(t, log)[0]["resources"]
}

func TestEverySizeIsTheHostedAPIsPairOfCPUsAndMemory(t *testing.T) {
	cases := map[string]struct {
		size      sandbox.Size
		cpus      int
		memoryMiB int
	}{
		"micro": {sandbox.SizeMicro, 1, 2048}, "small": {sandbox.SizeSmall, 2, 4096}, "medium": {sandbox.SizeMedium, 4, 8192},
		"large": {sandbox.SizeLarge, 8, 16384}, "xl": {sandbox.SizeXL, 16, 32768}, "xxl": {sandbox.SizeXXL, 32, 65536},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got := createdResources(t, sandbox.WithSpecSize(c.size))

			want := map[string]any{"cpus": float64(c.cpus), "memory_mib": float64(c.memoryMiB)}
			if !reflect.DeepEqual(got, want) || c.size.CPUs() != c.cpus || c.size.MemoryMiB() != c.memoryMiB {
				t.Fatalf("resources = %v, size = %d/%d; want %v", got, c.size.CPUs(), c.size.MemoryMiB(), want)
			}
		})
	}
}

func TestASizeBesideCPUsOrMemoryIsRefusedBeforeAnyRequestInEitherOrder(t *testing.T) {
	size := sandbox.WithSpecSize(sandbox.SizeMedium)
	cases := map[string][]sandbox.CreateOption{
		"cpus after":    {size, sandbox.WithSpecCPUs(8)},
		"cpus before":   {sandbox.WithSpecCPUs(8), size},
		"memory after":  {size, sandbox.WithSpecMemoryMiB(16384)},
		"memory before": {sandbox.WithSpecMemoryMiB(16384), size},
		"in a spec":     {sandbox.NewSpec(size), sandbox.WithSpecCPUs(8)},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			client, log := sandboxClient(t, createdAs201)

			_, err := client.Sandboxes.Create(context.Background(), append([]sandbox.CreateOption{sandbox.WithCreateDisplayName("demo")}, opts...)...)

			if err == nil || !strings.Contains(err.Error(), "WithSpecSize(medium)") || len(log.all()) != 0 {
				t.Fatalf("err = %v, requests = %v", err, log.lines())
			}
		})
	}
}

func TestASizeBesideZeroCPUsAndMemoryIsSent(t *testing.T) {
	got := createdResources(t, sandbox.WithSpecCPUs(0), sandbox.WithSpecSize(sandbox.SizeSmall), sandbox.WithSpecMemoryMiB(0))

	if want := map[string]any{"cpus": float64(2), "memory_mib": float64(4096)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("resources = %v, want %v", got, want)
	}
}

func TestOneDimensionSendsOnlyThatDimension(t *testing.T) {
	cases := map[string]struct {
		option sandbox.SpecOption
		want   map[string]any
	}{
		"cpus":   {sandbox.WithSpecCPUs(4), map[string]any{"cpus": float64(4)}},
		"memory": {sandbox.WithSpecMemoryMiB(8192), map[string]any{"memory_mib": float64(8192)}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if got := createdResources(t, c.option); !reflect.DeepEqual(got, c.want) {
				t.Fatalf("resources = %v, want %v", got, c.want)
			}
		})
	}
}

func TestZeroCPUsAndMemorySendNoResources(t *testing.T) {
	for name, opts := range map[string][]sandbox.CreateOption{
		"no option":    nil,
		"zero options": {sandbox.WithSpecCPUs(0), sandbox.WithSpecMemoryMiB(0)},
		"zero size":    {sandbox.WithSpecSize(0)},
	} {
		t.Run(name, func(t *testing.T) {
			if got := createdResources(t, opts...); got != nil {
				t.Fatalf("resources = %v, want none", got)
			}
		})
	}
}

func TestASizeThatIsNotAConstantIsRefusedBeforeAnyRequest(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)

	_, err := client.Sandboxes.Create(context.Background(), sandbox.WithCreateDisplayName("demo"), sandbox.WithSpecSize(sandbox.Size(99)))

	if err == nil || !strings.Contains(err.Error(), "WithSpecSize") || !strings.Contains(err.Error(), "Size(99)") || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}

func TestAValidSizeAfterAnInvalidOneIsSent(t *testing.T) {
	got := createdResources(t, sandbox.WithSpecSize(sandbox.Size(99)), sandbox.WithSpecSize(sandbox.SizeLarge))

	if want := map[string]any{"cpus": float64(8), "memory_mib": float64(16384)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("resources = %v, want %v", got, want)
	}
}

func TestASizeThatIsNotAConstantHasNoCPUsOrMemory(t *testing.T) {
	for _, size := range []sandbox.Size{0, sandbox.Size(-1), sandbox.Size(99)} {
		if size.CPUs() != 0 || size.MemoryMiB() != 0 {
			t.Errorf("%s = %d/%d, want 0/0", size, size.CPUs(), size.MemoryMiB())
		}
	}
}

func TestSizeStringIsItsName(t *testing.T) {
	cases := map[sandbox.Size]string{
		sandbox.SizeMicro: "micro", sandbox.SizeSmall: "small", sandbox.SizeMedium: "medium",
		sandbox.SizeLarge: "large", sandbox.SizeXL: "xl", sandbox.SizeXXL: "xxl", sandbox.Size(99): "Size(99)",
	}
	for size, want := range cases {
		if got := size.String(); got != want {
			t.Errorf("String() = %q, want %q", got, want)
		}
	}
}

func TestTheZeroSizeKeepsWhatEarlierOptionsSet(t *testing.T) {
	got := createdResources(t, sandbox.WithSpecCPUs(2), sandbox.WithSpecMemoryMiB(4096), sandbox.WithSpecSize(0))

	if want := map[string]any{"cpus": float64(2), "memory_mib": float64(4096)}; !reflect.DeepEqual(got, want) {
		t.Fatalf("resources = %v, want %v", got, want)
	}
}

func TestTheZeroSizeKeepsAnEarlierInvalidSizeRefused(t *testing.T) {
	client, log := sandboxClient(t, createdAs201)

	_, err := client.Sandboxes.Create(context.Background(), sandbox.WithCreateDisplayName("demo"), sandbox.WithSpecSize(sandbox.Size(99)), sandbox.WithSpecSize(0))

	if err == nil || !strings.Contains(err.Error(), "Size(99)") || len(log.all()) != 0 {
		t.Fatalf("err = %v, requests = %v", err, log.lines())
	}
}
