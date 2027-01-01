# Changelog

What changed in each release. The downloads are on the [releases page](https://github.com/fkeil/betterssh/releases). Versions are
three numbers; only the latest release gets repairs.

## [Unreleased]

### Added

- A user guide with pictures ([docs/guide](docs/guide/README.md)), how to contribute, a code of conduct, and a roadmap.
- From the next release: packages for Debian and Ubuntu (`bssh`, and `bssh-server`, which is installed but not started).
- Files for `winget`, made at each release. They are not in Microsoft's catalogue yet.

## [0.4.0] - 2027-01-01

### Added

- The remote desktop of a host: bssh says in the side panel when RDP answers there, and `Ctrl+]` `r`, `bssh desktop user@host` or
  `Ctrl+K` in the list of hosts opens it through the connection ([docs/cli.md, section 18](docs/cli.md#18-the-remote-desktop-of-a-host)).

## [0.3.1] - 2026-12-31

### Fixed

- Windows: `Ctrl+]` works on Brazilian ABNT2, German, French and most other keyboards. `Ctrl+5` does the same.
- Windows: a code that is visible while you type it is wiped from the memory of `bssh.exe` after the login.
- The side panel shows what bssh says at the start, and whether X11 is off.

## [0.3.0] - 2026-12-31

### Added

- Graphical programs of the server: `bssh -X` and `bssh -Y`, off by default on both sides. On Windows it needs an X server of your own.

### Fixed

- `bssh-server` lost the exit status of a command for `ssh` with `ControlMaster`.
- A compression line in `hosts.toml` that bssh cannot read, or a file that others may write to, means "off".

## [0.2.0] - 2026-12-31

The first release: used like `ssh`, and the shell survives the network.

[Unreleased]: https://github.com/fkeil/betterssh/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/fkeil/betterssh/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/fkeil/betterssh/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/fkeil/betterssh/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/fkeil/betterssh/releases/tag/v0.2.0
