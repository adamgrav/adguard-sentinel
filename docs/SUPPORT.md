# Support and evidence

## Platforms

| Platform | Role | Installation | Recorded evidence |
| --- | --- | --- | --- |
| Linux `x86_64` | Deployment and development | Nix | Native Ubuntu CI build and full checks |
| Linux `aarch64` | Deployment and development | Nix | Native Ubuntu ARM CI build and full checks |
| Linux `x86_64` | Deployment and development | rustup source build | Ubuntu CI build, lint, and tests |
| Linux `aarch64` | Deployment and development | rustup source build | Local Debian ARM build and synthetic systemd acceptance |
| macOS `aarch64` | Development | Nix | Maintainer-recorded package builds and checks |

macOS deployment and Windows are unsupported. The local ARM source-build
qualification is described below; it does not establish a release artifact.

Builds use Rust `1.97.1`, edition 2024. Nix pins `nixpkgs` and the Rust overlay in
`flake.lock`; source builds need a C compiler/linker for bundled SQLite. Only
the pinned Rust version is tested.

## AdGuard Home

The default `adguard_version_requirement` accepts either supported release line.

| Range | Recorded evidence |
| --- | --- |
| `>=0.107.78,<0.108.0` | Maintainer live observations on 0.107.78 |
| `>=1.0.0,<2.0.0` | All six GETs and upstream policy checks passed against the official 1.0.0 and 1.0.1 macOS ARM64 binaries on loopback with synthetic DNS traffic |

Omit `adguard_version_requirement` to follow the default, including in an explicit
`[observation]` section. If upgrading from a configuration with the old 0.107-only
range, remove that line once. To restrict every target to one release line, set
the field to either range above. A different range requires
`observation.allow_untested_adguard_version = true` and produces a warning.
Sentinel checks the version before requesting statistics or policy data.
Stable 1.x minor and patch upgrades are accepted automatically. Upstream permits
breaking changes in minor releases. If a required API field changes incompatibly,
Sentinel reports the observation as incomplete. [AdGuard Home 1.0 release notes](https://github.com/AdguardTeam/AdGuardHome/releases/tag/v1.0.0)

In 1.0, upstream comment lines beginning with `#` are excluded from the
upstream set and the server must report an explicit mode. With no blocklists
configured, 1.0.0 can return `filters: null`. Sentinel requires an array and
reports that observation as incomplete.

Both `auth = "none"` and `auth = "basic"` are supported. Omitting `auth` selects
Basic for compatibility. No-auth sends no `Authorization` header; Basic reads
its password from a file. [DEPLOYMENT](DEPLOYMENT.md) documents both modes.

## Runtime and scheduling

SQLite and IANA time-zone data are embedded; TLS uses rustls. No system SQLite,
OpenSSL, or `tzdata` installation is required. The source-build CI job inspects
Linux linkage with `ldd` for SQLite and OpenSSL dependencies; the bundled
Amsterdam DST test covers time-zone lookup. These checks do not claim a fully
static binary or enumerate every platform runtime library.

A systemd timer is the supported recurring deployment. Manual validation,
observation, and reporting are supported operator commands. Other schedulers
have no documented deployment acceptance. The [shipped units](../deploy/systemd/)
require systemd credential support and must be validated on the target host.

Pushover is the only notification provider. Notifications default to disabled;
JSON/JSONL reports and exit codes are available for operator-owned integrations.

## Scope

- No mutation, query-log retrieval, synchronization, remediation, or telemetry.
  [API_ALLOWLIST](API_ALLOWLIST.md) defines the complete AdGuard surface.
- No web UI, HTTP server, daemon, Prometheus endpoint, or HTML output.
- No DNS canary probes. Sentinel observes reported API state; a behavioral
  finding does not prove the cause of a traffic change.
- No prebuilt binaries, signed artifacts, musl releases, or container images.
- No crates.io publication or reusable NixOS service module. Host integration
  belongs to the operator; see [ADR 0009](decisions/0009-nix-package-boundary.md).

## Deployment evidence

The [CI workflow](../.github/workflows/ci.yml) runs the [Linux acceptance harness](../tools/check-linux-deployment.py)
against the packaged and source-built binaries on disposable native runners.
It covers synthetic resolver failures and actual systemd credentials, state
permissions, hardening, timeout/restart, overlap, and timer activation. Inspect
the CI result for the commit being deployed.

Local qualification on 2026-09-08 passed the complete suite with a native ARM64
Rust `1.97.1` source build under Debian 13 and systemd `257.13`, in an isolated
container. The canonical units retained their hardening; test drop-ins changed
paths and timing. Acceptance also covered migration as the dynamic service user,
private backup/lock ownership, and subsequent service use of the upgraded state.

CI does not verify the operator's resolver version, credentials, network path,
timer, job-health integration, or real notification delivery. Establish those
through [deployment acceptance](DEPLOYMENT.md#inspect-and-accept).
