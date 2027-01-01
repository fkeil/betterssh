# Roadmap and support

## Which versions are supported

Only the latest release gets repairs, security repairs included. An installed `bssh` looks for a new version once a day and installs it;
servers are updated by hand. BetterSSH is below 1.0: settings and the protocol between `bssh` and `bssh-server` may still change, and the
[changelog](../CHANGELOG.md) says when they do. Ordinary SSH with other programs is not affected by that.

| What | Supported |
| --- | --- |
| Client on Linux (x86_64) and Windows (x86_64, Arm64) | yes |
| Server on Linux (x86_64) | yes |
| Client on macOS, server on Windows | not yet |

## Planned

No dates are promised, and the order can change.

- Easier installing: Debian packages with the next release, then `bssh` in the `winget` catalogue, later Homebrew.
- Automatic tests for pull requests.
- A macOS client, and a server for Windows.
- Keeper tried against the real service.
- A certificate for Windows, so that it does not warn at the first start.
- A security review by somebody from outside.

## Not there, and `bssh` says so when you ask

Agent forwarding (`-A`), remote and dynamic forwarding (`-R`, `-D`), and an SFTP server of its own.

A wish that is missing here? Open a [feature request](https://github.com/fkeil/betterssh/issues/new/choose).
