package sandbox

import (
	"runtime"
	"strings"
)

var userAgent = "docker-sandbox-sdk-go/" + Version +
	" (go/" + runtimeVersionToken(runtime.Version()) + "; " + runtime.GOOS + "/" + runtime.GOARCH + ")"

// runtimeVersionToken keeps, from goVersion without its "go" prefix, the leading run of token characters of
// RFC 9110 section 5.6.2, so that a development or experiment build cannot break the User-Agent's grammar.
func runtimeVersionToken(goVersion string) string {
	version := strings.TrimPrefix(goVersion, "go")
	if end := strings.IndexFunc(version, func(r rune) bool { return !isTokenChar(r) }); end >= 0 {
		version = version[:end]
	}
	if version == "" {
		return "unknown"
	}
	return version
}

func isTokenChar(r rune) bool {
	return 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)
}
