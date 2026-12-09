package sandbox

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

const ociScheme = "oci://"

var dockerHubHosts = []string{"docker.io", "index.docker.io", "registry-1.docker.io", "registry-1-stage.docker.io"}

type kitReference struct {
	host, repository, tag, digest string
}

type pinnedKit struct {
	spec   kitSpec
	digest string
}

func parseKitReference(ref string) (kitReference, bool) {
	name := ref
	if len(name) >= len(ociScheme) && strings.EqualFold(name[:len(ociScheme)], ociScheme) {
		name = name[len(ociScheme):]
	}
	if name == "" || strings.Contains(name, "://") {
		return kitReference{}, false
	}
	var parsed kitReference
	name, parsed.digest, _ = strings.Cut(name, "@")
	parsed.host = "docker.io"
	if host, rest, found := strings.Cut(name, "/"); found && (strings.ContainsAny(host, ".:") || host == "localhost") {
		parsed.host, name = host, rest
	}
	if colon := strings.LastIndex(name, ":"); colon > strings.LastIndex(name, "/") {
		name, parsed.tag = name[:colon], name[colon+1:]
	}
	if name == "" {
		return kitReference{}, false
	}
	parsed.repository = name
	return parsed, true
}

// exact is the reference with oci://, its registry as named, and the tag latest when it names neither a tag nor a digest.
func (r kitReference) exact() string {
	return r.form(strings.TrimSuffix(r.host, ":443"), r.repository)
}

// canonical is exact, with every Docker Hub host as docker.io and library/ before a one-part repository: the form of SandboxKit.Ref for a kit on the production Hub.
func (r kitReference) canonical() string {
	host, repository := strings.TrimSuffix(r.host, ":443"), r.repository
	if slices.Contains(dockerHubHosts, host) {
		host = "docker.io"
		if !strings.Contains(repository, "/") {
			repository = "library/" + repository
		}
	}
	return r.form(host, repository)
}

func (r kitReference) form(host, repository string) string {
	ref := ociScheme + host + "/" + repository
	if r.tag != "" {
		ref += ":" + r.tag
	}
	if r.digest != "" {
		ref += "@" + r.digest
	}
	if r.tag == "" && r.digest == "" {
		ref += ":latest"
	}
	return ref
}

func (r kitReference) pinned(digest string) string {
	return ociScheme + r.host + "/" + r.repository + "@" + digest
}

func pinnedToInstalled(kits []kitSpec, installed []SandboxKit) ([]pinnedKit, error) {
	matched := make([]bool, len(installed))
	pinned := make([]pinnedKit, len(kits))
	for i, kit := range kits {
		ref, ok := parseKitReference(kit.ref)
		if !ok {
			return nil, fmt.Errorf("kit %s is not an OCI reference", kit.ref)
		}
		j, err := installedIndex(ref, installed, matched)
		if err != nil {
			return nil, fmt.Errorf("kit %s: %w", kit.ref, err)
		}
		matched[j] = true
		digest := installed[j].Digest
		pinned[i] = pinnedKit{spec: kitSpec{ref: ref.pinned(digest), args: kit.args}, digest: digest}
	}
	return pinned, nil
}

func pinnedAsReported(reported []SandboxKit) ([]pinnedKit, error) {
	if len(reported) == 0 {
		return nil, errors.New("the sandbox reports no kit")
	}
	pinned := make([]pinnedKit, len(reported))
	for i, kit := range reported {
		ref, ok := parseKitReference(kit.Ref)
		switch {
		case !ok:
			return nil, fmt.Errorf("kit %s is not an OCI reference", kit.Ref)
		case kit.Digest == "":
			return nil, fmt.Errorf("the sandbox reports no digest for kit %s", kit.Ref)
		}
		pinned[i] = pinnedKit{spec: kitSpec{ref: ref.pinned(kit.Digest), args: kit.Args}, digest: kit.Digest}
	}
	return pinned, nil
}

// installedIndex finds the reported kit of ref: the one naming the same registry, else the only one naming another host of the same Docker Hub; the kit found must report a digest.
func installedIndex(ref kitReference, installed []SandboxKit, matched []bool) (int, error) {
	for _, form := range []func(kitReference) string{kitReference.exact, kitReference.canonical} {
		found := matchingInstalled(ref, form, installed, matched)
		if len(found) > 1 {
			return -1, fmt.Errorf("%d kits the sandbox reports match it", len(found))
		}
		if len(found) == 1 {
			if installed[found[0]].Digest == "" {
				return -1, errors.New("the sandbox reports no digest for it")
			}
			return found[0], nil
		}
	}
	return -1, errors.New("the sandbox reports no kit of that reference")
}

func matchingInstalled(ref kitReference, form func(kitReference) string, installed []SandboxKit, matched []bool) []int {
	var found []int
	for j, kit := range installed {
		reported, ok := parseKitReference(kit.Ref)
		if ok && !matched[j] && form(reported) == form(ref) {
			found = append(found, j)
		}
	}
	return found
}

// resolvedAsInstalled checks that the resolve reports the digest of each pinned kit or, for a sandbox created without kits, the workload digest the sandbox reports.
func resolvedAsInstalled(resolved []KitCompositionKit, pinned []pinnedKit, installed []SandboxKit) error {
	if len(pinned) == 0 {
		return sameWorkload(resolved, installed)
	}
	for _, kit := range pinned {
		if !slices.ContainsFunc(resolved, func(r KitCompositionKit) bool { return r.Digest == kit.digest }) {
			return fmt.Errorf("the resolve of kit %s reports no kit of digest %s", kit.spec.ref, kit.digest)
		}
	}
	return nil
}

func sameWorkload(resolved []KitCompositionKit, installed []SandboxKit) error {
	i := slices.IndexFunc(installed, func(k SandboxKit) bool { return k.Kind == KitKindWorkload && k.Digest != "" })
	if i < 0 {
		return errors.New("the sandbox reports no workload digest")
	}
	j := slices.IndexFunc(resolved, func(k KitCompositionKit) bool { return k.Kind == KitKindWorkload })
	if j < 0 || resolved[j].Digest != installed[i].Digest {
		return fmt.Errorf("the default workload resolves to another revision than the installed %s", installed[i].Digest)
	}
	return nil
}
