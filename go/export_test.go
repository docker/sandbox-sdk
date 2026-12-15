package sandbox

import "time"

// WithClientAttachIdleTimeoutForTest shortens the 60-second silence after which an attachment redials, which users cannot set,
// so that the tests of a silent connection do not wait a minute; see the test conventions in sdk/README.md.
func WithClientAttachIdleTimeoutForTest(timeout time.Duration) ClientOption {
	if timeout <= 0 {
		panic("sandbox: WithClientAttachIdleTimeoutForTest needs a positive duration")
	}
	return func(o *options) { o.attachIdleTimeout = timeout }
}

// ReadKeepingCtrlZForTest is the reader of a Windows console's standard input with read and isConsole in place of the console,
// so that its handling of Ctrl-Z is tested on every platform without a real console.
func ReadKeepingCtrlZForTest(read func([]byte) (int, error), isConsole bool, p []byte) (int, error) {
	return readKeepingCtrlZ(read, isConsole, p)
}

// DefaultSocketPathForTest is the default daemon socket computed for goos, home, uid and getenv instead of the running system's,
// so that the layout of every platform is tested on any runner.
func DefaultSocketPathForTest(goos, home string, uid int, getenv func(string) string) (string, error) {
	return defaultSocketPath(goos, home, uid, getenv)
}

// RuntimeVersionTokenForTest is the runtime version the User-Agent carries for goVersion,
// so that the header's grammar guard is tested with versions the test toolchain does not report.
func RuntimeVersionTokenForTest(goVersion string) string {
	return runtimeVersionToken(goVersion)
}

// LocalDaemonAddressForTest is the address NewLocalClient targets for goos, home, uid, getenv and opts instead of the running system's,
// so that the forms of every platform are tested on any runner.
func LocalDaemonAddressForTest(goos, home string, uid int, getenv func(string) string, opts ...LocalOption) (string, error) {
	return localDaemonAddress(newLocalOptions(opts), localHost{goos: goos, home: home, uid: uid, getenv: getenv})
}
