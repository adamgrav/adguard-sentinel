# Changelog

Notable changes to AdGuard Sentinel. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Security

- Update `serde_json` to 1.0.157 for RUSTSEC-2026-0649, RUSTSEC-2026-0650, and
  RUSTSEC-2026-0659, and replace the yanked `serde` 1.0.229 with 1.0.230.

## 0.6.1 — 2026-12-05

### Upgrade

No configuration, report schema, or SQLite schema changes from 0.6.0. Existing
v3 state opens without migration.

### Changed

- Source builds require Rust 1.100.1.
- The Nix package builds from `nixpkgs-unstable` instead of `nixos-26.05`.
- Condition latches, notification delivery state, and exit codes each change
  through one owner ([ADR 0014](docs/decisions/0014-persisted-state-has-one-owner.md)).
  Their behavior is unchanged.

### Fixed

- A per-target behavioral condition's `observed.baseline_ready` now also
  requires the configured count of same-hour windows, matching the group
  aggregate. It previously checked history age only and could read `true` on a
  condition reported as `baseline_learning`. Outcomes are unchanged.

## 0.6.0 — 2026-12-04

### Upgrade

- Upgrade all monitored AdGuard Home resolvers to 1.x, remove any old 0.107-only
  `adguard_version_requirement` from `[observation]`, then upgrade Sentinel.
  Stable 1.x minor and patch releases are accepted by default. Sentinel rejects
  0.x even with a custom version range.
- Existing SQLite v3 databases open without migration.

### Changed

- Sentinel requires an explicit upstream mode and ignores resolver comment lines
  when comparing upstreams. Configuration validation rejects unknown policy modes
  and comment strings in the declared upstream list.
- Verified all six read-only requests against AdGuard Home 1.0.0 and 1.0.1.
  In 1.0.0, a resolver with no blocklists can return `filters: null`, which
  makes the observation incomplete. See [SUPPORT](docs/SUPPORT.md#adguard-home).

### Security

- Update `url` to 2.5.9 for RUSTSEC-2026-0592.

### Fixed

- Release the state writer lock when SQLite closes, even if a child process
  still holds a duplicate file descriptor. The next check can start immediately.

## 0.5.1 — 2026-10-30

### Security

- Update `rustls` to 0.23.46, `rustls-webpki` to 0.103.16, and
  `webpki-roots` to 1.0.11, fixing RUSTSEC-2026-0346 through
  RUSTSEC-2026-0349, RUSTSEC-2026-0381, and RUSTSEC-2026-0382.

### Changed

- Refresh Cargo dependencies, including reqwest 0.13, httpmock 0.9, and
  jsonschema 0.59. HTTPS retains bundled trust roots and the ring provider.
- Update UUID to 1.29 and compatible transitive dependencies, and refresh the
  pinned Nix build and development dependencies.
- Update bundled IANA time-zone data from 2026c to 2026e.

### Upgrade

No configuration, report, or SQLite schema changes from 0.5.0. Existing v3 state
opens without migration.

## 0.5.0 — 2026-10-03

### Changed

- Upstream latency compares response windows differenced between runs and
  pooled over 30 minutes, instead of `AdGuard Home`'s average since the start of
  the current hour. Upstreams with fewer than 20 pooled responses are not
  compared. This removes alerts caused by a few slow responses early in an hour
  that resolved when the hour ended. The active summary names the upstream, its
  average, and its response count. `upstream_latency` gains the
  `window_unavailable` and `insufficient_responses` not-evaluated reasons; see
  [ADR 0013](docs/decisions/0013-upstream-latency-measures-pooled-windows.md).
- Human output shows the slowest compared upstream as `upstream_slowest=<ms>/<responses>`,
  or the not-evaluated reason, in place of the raw `upstream_max`.

### Added

- Per-upstream response counts from `top_upstreams_responses`, retained in
  reports as `targets[].upstreams[].responses`. An upstream average without a
  positive count makes the observation incomplete, except at `AdGuard Home`'s
  100-entry list limit, where counts may be truncated and are recorded as
  unknown.

### Security

- `rustls` 0.23.45 fixes RUSTSEC-2026-0285, in which TLS 1.3 handshake messages
  were accepted across encryption level boundaries. It secures connections to
  AdGuard Home and Pushover.

### Upgrade

SQLite advances to v3. Run `migrate-state` explicitly before using v1 or v2
state; it creates a private, verified backup named after the original version.
Upstream latency is not evaluated until two complete v3 runs exist.

## 0.4.0 — 2026-09-09

### Added

- Exclusive database ownership throughout each check, including observation and
  delivery. Concurrent read-only reports remain available; competing writers
  exit with a state error before observing targets.
- Durable notification attempts recorded before transmission. Restarted checks
  quarantine unfinished sends as unknown instead of risking duplicate delivery.
- Per-run `delivery_activity` snapshots identify attempts and recoveries of
  messages originating in older runs, independently of observation health.
- `report --explain` with per-target/group measurements, learning gates,
  thresholds, sustain/recovery progress, and notification outcomes.
- Canonical systemd service/timer assets, included in the Nix package, and a
  disposable Linux acceptance harness wired into native CI. Permanent
  documentation-example and recursive JSON Schema contract checks join the suite.

### Fixed

- Enabling notifications after a suppressed alert no longer sends a resolution
  for that unsent alert. New episodes still alert normally; dry-run and disabled
  mode retain simulated resolutions.
- Pending notifications with the same creation time send alerts before
  resolutions, independent of their generated IDs. Older queued work stays first.
- Installation instructions select the Cargo package `sentinel-cli` and load
  private systemd configuration through credentials for the dynamic service user.
- Notification batches include only conditions represented in their actual
  payload. Long batches split at complete lines; a single oversized summary is
  explicitly abbreviated. Partial recovery preserves original payload/history
  and the remaining members' retry delay.
- Delivery results apply only to their condition episode. Recurrence cancels an
  older pending resolution before the new condition reaches its sustain limit.
- Unsigned counters retain their full range in persisted reports. UTC timestamp
  ordering handles fractions and offsets, and clock regression is checked before
  observation commits and delivery starts/results.
- State initialization, mode binding, migration, and delivery-result updates are
  transactional. Failed run commits leave the caller's report unchanged.

### Changed

- Added complete Pushover setup and corrected behavioral, report-history,
  support, test-coverage, and privacy guidance.
- Consolidated documentation and recorded the intentional pre-1.0 compatibility
  policy and documentation editing standard.
- Ordinary retention preserves pending, retryable, in-flight, unknown, and failed
  notification evidence. Unresolved delivery history can exceed the configured
  retention window. Each target's latest legacy precision barrier is also kept,
  preventing older retained readings from reconnecting across a counter reset.

### Upgrade

SQLite advances to v2. Run `migrate-state` explicitly before using v1 state;
the command creates a private, verified v1 backup before the transactional
upgrade. Legacy pending/retryable sends and delivery records without complete
payload/acknowledgment evidence become unknown and are not replayed. Legacy
saturated counters remain visible in history but restart the affected target's
learning after its latest ambiguous sample. See [MIGRATION](docs/MIGRATION.md).

Configuration and run-report schema versions remain 1. The report adds
`delivery_activity`, an `in_flight` notification status, and reports the current
state version separately.

## 0.3.0 — 2026-08-27

This release makes behavioural alerts evaluate traffic over time instead of
comparing raw AdGuard Home counters, which reset every hour.

Existing state databases open without migration, and accumulated baselines are
preserved. Run-report v1 removes two fields under the
[pre-1.0 compatibility policy](RELEASING.md#compatibility).

### Fixed

- Query-rate conditions now compare consecutive readings, so hourly counter
  resets no longer prevent traffic changes from being detected.
- Blocked-ratio deviation uses a `0.04` floor and `6 × scaled_mad` threshold.
  Blocking collapse is evaluated separately. Calibration evidence and its limits
  are recorded in [ADR 0012](docs/decisions/0012-behavioral-conditions-measure-rates.md#evidence-and-limits).
- Query and blocked counts are calculated from exact integer differences,
  avoiding rounding that could incorrectly appear as zero blocked requests.
- Aggregate totals are calculated from their declared targets.

### Added

- A critical `blocking-collapsed` condition for both the aggregate group and
  individual targets. It detects a window's blocked ratio falling below a
  quarter of its baseline median, independently of declared policy. This is a
  traffic anomaly, not proof that filtering stopped.
- Per-target `query-rate` and `blocked-ratio` conditions for targets configured
  in `[behavioral_baseline].target_ids`. Configurations without this section are
  unchanged.

See [ADR 0012](docs/decisions/0012-behavioral-conditions-measure-rates.md) for
the design details.

### Changed

- Replaced `aggregate:query-spike` with `aggregate:query-rate`, measured in
  queries per second. No latch is transferred to the new condition ID.
- Removed `volume_limit` and `ratio_limit` from aggregate observations. Each
  condition already reports its applied limit with the correct unit.
- `same_hour_samples` and `baseline_ready` now count valid windows rather than
  raw readings, so their values will be lower than in earlier releases.
- Query rate and blocked ratio now maintain separate baselines. Ratio comparisons
  require a window containing at least 100 queries.
- Pairs with decreasing counters or gaps longer than 10 minutes produce no
  measurement window; conditions remain not evaluated.

## 0.2.0 — 2026-08-20

Every configuration accepted by v0.1.3 remains valid and keeps the same target
evaluations. The configuration schema stays at version 1 because the changes
only make previously required declarations optional. The run-report schema and
SQLite schema are unchanged; existing state opens without migration and the
state-schema checksum is unchanged.

### Added

- Per-target `auth = "none"`, which loads no resolver credential and sends no
  `Authorization` header. Omitted `auth` defaults to `basic`, preserving the
  v0.1.3 behavior and its file-only password requirement.
- [`config.minimal.toml`](config.minimal.toml), a one-resolver, no-auth
  configuration with notifications disabled by default.
- `aarch64-linux` flake outputs and a native GitHub Actions matrix job on
  `ubuntu-24.04-arm`, which runs the same reproducible checks as `x86_64`. The
  platform is **Verified** in `docs/SUPPORT.md` on the strength of that job's
  green run, not by inference from `x86_64` passing.
- Documentation for direct tagged Git installation with Cargo; crates.io
  publication remains disabled.

### Changed

- `[state]`, `[observation]`, `[condition_profiles]`, and `[notifications]` now
  default to the values in the complete example. A target defaults to the
  `current` condition profile and `allow_insecure_local_http = false`.
- `[behavioral_baseline]` is optional. Omitting it produces no aggregate
  observation or aggregate evaluation rows. Removing the section from a running
  deployment retains any aggregate latch rather than resolving it, the same rule
  ADR 0011 states for withdrawn policy declarations; let the condition resolve
  before removing the section if you want its alert closed.
- A target policy and every field within one are independently optional. An
  omitted declaration produces no policy evaluation rather than a false
  `clear`; [ADR 0011](docs/decisions/0011-omitted-policy-is-not-evaluated.md)
  records the rule.
- The README now starts with the minimal single-resolver configuration; the
  complete example remains the reference for every setting.

### Fixed

- A required rewrite no longer reports `matches_policy` while the resolver's
  global rewrite switch is off. Making `rewrites.enabled` optional allowed a
  policy to declare only `required`, in which case nothing in the report said
  that no rewrite resolved. The rewrite's own condition now reports
  `globally_disabled`; a rewrite declared `enabled = false` is unaffected, and no
  condition is created for the undeclared switch.
- A `protection_enabled = false` declaration is now honoured. The condition
  compared nothing and fired whenever protection was off, so declaring `false`
  produced a permanent critical finding whose own `expected` and `observed` both
  read `false`. `reason` still names the observed state, so a
  `protection_enabled = true` policy — the only value the example ever used —
  reports exactly as before.

### Note when upgrading

- `runs.config_sha256` changes on the first run even when a v0.1.3 configuration
  file is byte-identical, because the fingerprint now includes the defaulted
  `auth = "basic"` field. The fingerprint is audit metadata and is not compared
  across runs.

## 0.1.3 — 2026-08-19

`rusqlite` 0.37 to 0.40, shipped on its own so a rollback of the storage layer is
one version rather than a bundle.

No interface, configuration, state, or behaviour change. The SQLite schema is
unchanged at version 1 and its checksum is unchanged, so an existing database
opens untouched and `migrate-state` is not involved.

### Changed

- `rusqlite` 0.37 to 0.40, which moves the bundled SQLite to `libsqlite3-sys`
  0.38. `sqlite-wasm-rs` and `rsqlite-vfs` arrive as new transitive dependencies
  but are gated to wasm targets and appear in neither the Linux nor the macOS
  dependency graph.

## 0.1.2 — 2026-08-19

Dependency updates only. No interface, configuration, state, or behaviour
change: the report schema, the configuration schema, and the SQLite schema are
all unchanged, and an existing state database opens untouched.

### Changed

- `toml` 0.9 to 1.1, `base64` 0.22 to 0.23, and `sha2` 0.10 to 0.11.
- Digests are encoded to hexadecimal directly rather than through the `digest`
  crate's `LowerHex`, which `sha2` 0.11 no longer provides. The encoding is
  byte-identical and now pinned by tests against independently computed values,
  because two of these digests are load-bearing: condition identifiers embed
  one, and the state schema checksum that every database is validated against is
  another.
- `docs/DEPENDENCIES.md` records the duplicate set after the upgrade. `toml` 1.1
  removes the duplicate `winnow`; `base64` 0.23 adds a duplicate of its own,
  because `reqwest` and `httpmock` still reach 0.22.

## 0.1.1 — 2026-08-19

Report presentation and configuration-message fixes, all found during the first
live deployment. Nothing here requires a change on your side: a 0.1.0
configuration still validates, a 0.1.0 state database is still read, and the
state schema is unchanged at version 1.

The run-report `schema_version` stays `1`. Two fields are renamed and the values
`kind` takes have changed, which the pre-1.0 caveat in
[RELEASING.md](RELEASING.md) now covers explicitly. Anything consuming
`evaluations[]` or `findings[]` needs the table below.

### Changed

- **`kind` is now stable for a given condition `id`.** One condition previously
  reported a different kind depending on what it found, so a single filter
  condition alternated between `required_filter_stale` and
  `required_filter_state_drift` across runs, and anything grouping by kind saw
  several conditions where there is one. `kind` now names what was checked; the
  divergence moved to the new `reason` field. The invariant is recorded as
  [ADR 0010](docs/decisions/0010-condition-identity-and-phrasing.md), which also
  records why `severity` deliberately does vary for one condition.

  | Old `kind` | New `kind` | New `reason` |
  | --- | --- | --- |
  | `api` | `api` | `available` |
  | `api_unavailable` | `api` | `unavailable` |
  | `authentication_rejected` | `api` | `authentication_rejected` |
  | `invalid_response` | `api` | `invalid_response` |
  | `unsupported_version` | `api` | `unsupported_version` |
  | `protection_disabled` | `protection` | `disabled`, or `enabled` when clear |
  | `processing_latency` | `processing_latency` | `above_threshold`, `within_threshold` |
  | `upstream_latency` | `upstream_latency` | `above_threshold`, `within_threshold` |
  | `upstream_mode_drift` | `upstream_mode` | `drift`, `matches_policy` |
  | `upstream_set_drift` | `upstream_set` | `drift`, `matches_policy` |
  | `rewrite_settings_drift` | `rewrite_settings` | `drift`, `matches_policy` |
  | `required_filter` | `required_filter` | `matches_policy` |
  | `required_filter_missing` | `required_filter` | `missing` |
  | `required_filter_state_drift` | `required_filter` | `state_drift` |
  | `required_filter_stale` | `required_filter` | `stale` |
  | `required_rewrite_drift` | `required_rewrite` | `missing_or_disabled`, `matches_policy` |
  | `combined_query_volume_anomaly` | `combined_query_volume` | `above_baseline`, `within_baseline`, `baseline_learning` |
  | `combined_blocked_ratio_anomaly` | `combined_blocked_ratio` | `outside_baseline`, `within_baseline`, `baseline_learning` |

- **`summary` is chosen from the outcome rather than from the condition.** A
  clear row used to assert the failure it had ruled out, so a filter 1.9 hours
  old under a 72 hour limit read as "has a stale required filter", and protection
  that was enabled read as "protection is disabled". A clear row now reads as the
  pass. Resolution notifications improve for the same reason: a resolution says
  the condition cleared instead of restating the alert.
- **`evaluations[].active_count` and `evaluations[].clear_count` are now
  `consecutive_active` and `consecutive_clear`**, which is what `findings[]`
  already called them. One concept, one spelling. The SQLite columns keep their
  names, so no state migration is involved.
- Human `check` output names the kind and reason alongside each finding.

### Added

- `reason` on `evaluations[]` and `findings[]`: a machine-readable value for what
  the check found. Absent from reports persisted by 0.1.0, which read back as
  `unrecorded`.
- `observation.allow_untested_adguard_version`, defaulting to `false`. The
  AdGuard Home version requirement was previously pinned to the single tested
  range by validation, with no way past it: an older server was unusable and a
  future `0.108.0` would have stopped every deployment. A different range can now
  be configured deliberately, and every run warns that it carries no evidence.
  Enforcement at the request boundary is unchanged.
- Configuration errors name the offending value. `target "resolver-a" references
  unknown policy` is now `... unknown policy "nope"`, and the same applies to
  condition profiles, filter URLs, rewrites, behavioural baseline target ids, and
  each out-of-range condition profile count.

### Note when upgrading

- `runs.config_sha256`, the configuration fingerprint each report records, changes
  on the first 0.1.1 run even if your configuration file is byte-identical: the
  fingerprint covers the new `allow_untested_adguard_version` field. It is
  recorded for audit only and nothing compares it across runs, so this needs no
  action. Expect the value to differ from every 0.1.0 run in the same database.

### Fixed

- Doubled error text. `cannot inspect configuration /path: No such file or
  directory (os error 2): No such file or directory (os error 2)` interpolated a
  source that the error chain then printed again. Five error variants across the
  configuration and state layers did this.

## 0.1.0 — 2026-08-18

The first release. Everything below is new.

### Added

- Read-only monitoring of independent AdGuard Home resolvers over six
  allowlisted GET operations. No mutation API, no query-log retrieval, no
  telemetry.
- Five commands: `validate-config`, `check`, `report`, `migrate-state`, and
  `print-schema`.
- Per-target operational findings for API availability, authentication,
  protection state, DNS processing latency, and upstream latency.
- Declared-policy findings for upstream mode, the upstream set, required filters
  including staleness, required DNS rewrites, and the global rewrite setting.
  Filters and rewrites outside declared policy are ignored.
- One optional behaviour group with a learned same-hour baseline for combined
  query volume and blocked ratio, using a median and scaled median absolute
  deviation.
- Sustain and recovery latches, so a condition alerts once after it persists and
  resolves once after it clears, rather than on every run.
- Pushover notifications with a transactional outbox. Alerts batch ahead of
  resolutions, resolutions send quietly, and an ambiguous delivery is recorded
  and never resent automatically.
- Versioned SQLite state with a checksummed schema, bounded retention, explicit
  migration, `0600` permissions, and permanent binding to live or dry-run use.
- Versioned JSON and JSONL run reports as the automation interface, with
  checked-in schemas for the configuration, the run report, and the state schema.
- Distinct exit codes for configuration errors, insufficient complete targets,
  unconfirmed notification delivery, and state failures, kept separate from
  finding severity.
- A Nix flake providing the package, checks, formatter, and development shell,
  plus a source build path with rustup on Linux.
- Injectable clock, AdGuard reader, notification sink, and state repository, and
  `unsafe_code = "forbid"` across every crate.

### Security

- Credentials are read from files only, never from arguments or the environment,
  and are held in redaction-safe wrappers. Notification credentials are read only
  when a message is actually pending, so a dry run never touches them.
- Outbound notification payloads carry condition summaries only. Structured
  expected and observed values, and raw error detail, stay in local state and the
  versioned report.
- Requests use rustls, follow no redirects, inherit no proxy from the
  environment, and enforce timeouts and response-size limits.

---

Versioning and release policy: [RELEASING.md](RELEASING.md).
