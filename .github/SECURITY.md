# Security policy

## Reporting a vulnerability

Please do not report security vulnerabilities through public GitHub issues,
discussions, or pull requests.

Report them to Docker at **<security@docker.com>**, following Docker's
[vulnerability disclosure process](https://www.docker.com/security/). A
report is most actionable when it includes the affected version or commit,
what an attacker gains, and the steps to reproduce it.

## Scope

This repository holds the client SDKs for the Docker Sandboxes API and
their example programs. Reports of particular interest:

- An SDK that exposes a credential or a token — in a log, in an error,
  or in a request to a host the caller did not configure.
- An SDK that sends a request somewhere other than the endpoint the
  caller configured.

The API service, the local daemon and the sandbox runtime are not in
this repository. A finding there should be reported through the same
address, naming the component.

## Further information

For how Docker reviews and responds to security reports generally, see
Docker's [vulnerability disclosure policy](https://www.docker.com/trust/vulnerability-disclosure-policy/).
