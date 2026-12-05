# Agent guidance

Read `docs/PRODUCT.md`, `docs/SUPPORT.md`, `docs/ARCHITECTURE.md`, and the
relevant ADRs in `docs/decisions/` before editing.

## Boundaries

- Never add an AdGuard mutation request, a generic arbitrary-endpoint or
  arbitrary-method constructor, query-log retrieval, remediation, or telemetry.
  The allowlist in `docs/API_ALLOWLIST.md` is the complete AdGuard surface.
- Change persisted state only through its owner in the
  [state registry](docs/ARCHITECTURE.md#state-ownership). Never add another
  writer or a second copy of a derived value; ADR 0014 owns the rules.
- Never weaken strict external-data handling. Missing or invalid required data
  makes an observation incomplete; it must never become a healthy default.
- Keep credentials, private service data, client and domain activity, live API
  responses, and absolute home paths out of Git and out of fixtures. Fixtures
  use RFC 5737 addresses and reserved `.invalid` names only.
- Never deploy, publish, push, tag, sign, or send real notifications without
  explicit authorization.

## Documentation

- Every word must justify its existence. Keep text that helps a reader act,
  understand behavior, or assess a decision. Remove repetition, filler,
  self-praise, and obsolete narrative.
- Give each rule one authoritative home; repeat it only where needed to prevent
  a likely mistake. Verify commands and claims against the implementation, name
  any untested steps, and read the affected document as a whole after editing.
- Follow the intentional pre-1.0 report compatibility flexibility in
  `RELEASING.md`. Document changes; do not require a report schema bump solely
  to enforce a 1.0 promise.

## Workflow

- Work on a feature branch and preserve unrelated changes.
- Generate lockfiles and schemas with their real tools; never hand-author them.
  Run `tools/update-schemas.sh` after an intentional public type change.
- Run `nix develop -c just check` before submitting changes.
- Report files changed, commands run, authoritative results, assumptions,
  unverified claims, and unresolved issues.
