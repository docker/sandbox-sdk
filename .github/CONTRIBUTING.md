# Contributing

Thank you for your interest in the Docker Sandboxes SDK.

## How this repository works

The SDKs are developed in an internal Docker repository and published
here so that their source is public and the Go module can be fetched.
Each release of that work is synced into this repository, and the sync
replaces `go/` and `examples/go/` whole.

## Pull requests

This repository does not accept pull requests. A change made here would
be overwritten by the next sync, so pull requests are closed.

## Issues

Issues are welcome, and they are the way to take part: bug reports,
feature requests and documentation problems, for the SDKs and for the
Docker Sandboxes API, go to this repository's
[issue tracker](https://github.com/docker/sandbox-sdk/issues).

A bug report is most useful when it includes:

- the SDK version or commit;
- the language runtime version, for example the Go version, and the
  operating system;
- whether the sandbox runs on the local daemon or in Docker Cloud;
- a minimal program that reproduces the problem;
- the full error text, including the request ID when the error has one.

A fix is made in Docker's source and reaches this repository with a
later sync.

## Security

Do not report security vulnerabilities in public issues. See
[SECURITY.md](SECURITY.md) for how to report them.

## Code of conduct

This repository follows the [code of conduct](CODE_OF_CONDUCT.md).

## License

The SDKs are licensed under the [Apache License 2.0](../LICENSE).
