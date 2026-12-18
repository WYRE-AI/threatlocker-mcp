## [Unreleased]

### Security

- Upgrade busybox in the container image to 1.38.0-r13 or later (`apk upgrade --no-cache busybox busybox-binsh` in the runtime stage). This clears CVE-2026-124747 (high), CVE-2026-38753 and CVE-2026-38755 (medium), and CVE-2025-60876 (low), which the `node:26-alpine` base still ships as busybox 1.38.0-r9.
- Bump vite to 8.4.3 (via lockfile refresh) to fix CVE-2026-140097 / GHSA-p4f5-76q4-ffq7 in the dev server (WYREAI-2194).

### Changed

- **Docker image now runs on Node.js 26 (`node:26-alpine`); Node.js 22 is the minimum.** Node.js 20 reached end of life on 2026-04-30. This releases the Node 26 base image bump merged in #87.
- Release images are now signed with cosign keyless signing (Sigstore, GitHub OIDC), by digest. The release workflow pin moves to `WYRE-AI/reusable-workflows@4c8ca03`, and the caller grants `actions: read` where it was missing. See "Verifying the image" in the README.

### Added

- `threatlocker_audit_search` takes `actionId` (1 Permit, 2 Deny, 3 Deny with option to request,
  6 Ringfenced, 99 Any Deny), `actionType`, `onlyTrueDenies`, `simulateDeny` and `groupBys`, so
  denies can be filtered and counted by cause (for example `actionId: 2, groupBys: [6, 9]` for
  policy name and action type). Needs the node-threatlocker release that adds these fields.

### Fixed

- **The HTTP transport no longer exits on a malformed request (WYREAI-741).** The request
  target was parsed against the client-supplied `Host` header, and a value that does not parse
  (or a target such as `//`) threw inside the request listener before authentication. The
  target is now parsed against a fixed base, so `Host` is no longer consulted, and a target
  that still cannot be parsed gets a `400` JSON response while the server keeps running.

- **Rate-limit tool errors carry `retry_after_seconds`.** When a tool call fails with a
  ThreatLocker rate limit (`RateLimitError`, HTTP 429), the error result now also has
  `structuredContent: { error_type: "rate_limited", retry_after_seconds: N }`, with N taken from
  the error's `retryAfter` (at least 1), so clients can wait the right time without parsing the
  message. Other errors are unchanged.

- `threatlocker_audit_search`: the `onlyTrueDenies` and `simulateDeny` descriptions now say they
  cannot be combined with each other (the handler already rejects both together), and
  `actionId` 99 Any Deny now says it also returns Ringfenced rows.
- `threatlocker_audit_search`: `searchText` is now documented as what it is, a path filter
  sent as ThreatLocker `fullPath` that matches a whole path (full path or `*` wildcards) -
  the file path, and also the process path and created-by path of each row. Searching a hostname or a bare file name returned nothing with no hint why.
  New `hostname` parameter filters by computer (the SDK already sent `hostname`; the tool
  did not expose it). `pageSize` description corrected to the real default of 25.
- `threatlocker_audit_file_history`: new optional `organizationId`, forwarded to
  `getFileHistory()` so the SDK can send it as `ManagedOrganizationId`. Without it a
  computer in a child organization returned an empty history. Takes effect with a
  node-threatlocker release that supports `getFileHistory({ organizationId })`; older SDKs
  ignore the field.
- `threatlocker_audit_search` now copies `sourceTableId` and `organizationId`
  onto each row when the upstream payload uses a known alias (`SourceTableId`,
  `sourceTable`, `SourceTable`, `eSourceTableId`, `OrganizationId`, `orgId`).
  Official ActionLogGetByParametersV2 docs do not list `sourceTableId` as a
  search response field, and EpiOn (HS 324105959143 / WYREAI-386) confirmed
  live search rows can omit it entirely. The tool does not invent a table id.
- `threatlocker_audit_get` no longer requires the caller to supply
  `sourceTableId`. When it is omitted, the tool probes
  `ActionLogGetByIdV2` with source tables 1-4 and returns the first success
  (a non-500 error is not retried against another table). A 500 after all
  four probes still returns the actionable error. A caller-supplied
  `sourceTableId` is still sent as a single request.

- Bumped `@wyre-ai/node-threatlocker` to `^3.0.2` (locked to 3.0.2) for
  the released audit organization-scoping and non-JSON response fixes (WYREAI-386).

- `threatlocker_audit_get` accepts `organizationId` (from the search row) and
  numeric-string `sourceTableId`, and maps HTTP 500 to an actionable error
  (WYREAI-386). SDK 3.0.2 honors `organizationId` by sending it as
  `ManagedOrganizationId`.
- `threatlocker_organizations_get_auth_key` now reports an explicit error
  instead of `{}` when ThreatLocker returns no JSON key, and returns text
  bodies with SDK 3.0.2 (WYREAI-386). The organization is still
  determined only by the request-scoped credentials, never by tool args.
- `threatlocker_approvals_*` map a 401 to a message explaining the API user
  likely lacks Approval Center permissions (WYREAI-386).
- HTTP transport failed open when `CONDUIT_S2S_SECRET` was unset (CWE-306).
  `/mcp` skipped service-to-service verification, the default bind was
  `0.0.0.0`, and `AUTH_MODE=gateway` fell back to process-environment
  vendor credentials. The HTTP server now refuses to start without
  `CONDUIT_S2S_SECRET` unless `MCP_ALLOW_INSECURE_DEV=1`, gateway requests
  without vendor credential headers return 401 with no env fallback, and
  the default bind host is `127.0.0.1`. `/health` stays unauthenticated
  and does not read credentials. Stdio is unchanged.
- `threatlocker_audit_get` called `auditLog.get` with the V1 `actionLogId`.
  Portal `GET /ActionLog/ActionLogGetByIdV2` binds `eActionLogId` (the string
  on a `threatlocker_audit_search` row) and returns HTTP 500 for the numeric
  id ([WYREAI-386](https://linear.app/wyre-ai/issue/WYREAI-386/epion-cw-automate-mcp-terminated-connection-interrupted-after-sep-9),
  [threatlocker-mcp#63](https://github.com/WYRE-AI/threatlocker-mcp/issues/63)).
  The tool now takes `eActionLogId` plus optional `sourceTableId` (integer 1-4)
  and calls `auditLog.get(eActionLogId, { sourceTableId })`. `actionLogId`
  remains a deprecated alias and is stringified into `eActionLogId`.
  A digit-only id is rejected before the request, matching the SDK.
  Depends on `@wyre-ai/node-threatlocker@^3.0.0`
  ([node-threatlocker#35](https://github.com/WYRE-AI/node-threatlocker/pull/35),
  published as 3.0.0 / `v3.0.0`).
- `threatlocker_audit_file_history` sent only `fullPath` to
  `auditLog.getFileHistory`. Portal
  `GET /ActionLog/ActionLogGetAllForFileHistoryV2` returns HTTP 417
  "Missing Parameters. Unable to load details." unless `fullPath` is
  paired with `hostname` or `computerId` ([WYREAI-386](https://linear.app/wyre-ai/issue/WYREAI-386/epion-cw-automate-mcp-terminated-connection-interrupted-after-sep-9)).
  The tool now requires one of those identifiers (both may be sent) and
  calls `getFileHistory({ fullPath, hostname?, computerId?, sourceTableId?, pageNumber?, pageSize? })`.
  A fullPath-only call is rejected in the handler and is not sent.
  Depends on `@wyre-ai/node-threatlocker@^2.0.0`
  ([node-threatlocker#32](https://github.com/WYRE-AI/node-threatlocker/pull/32),
  published as 2.0.0 / `v2.0.0`). That release is a `fix!:`, so `^1.0.7`
  does not install it. The string `getFileHistory(fullPath)` on 1.0.7
  is the HTTP 417.
- `threatlocker_approvals_pending_count`, `threatlocker_audit_file_history`,
  `threatlocker_organizations_for_move_computers`, and
  `threatlocker_computer_groups_dropdown` called SDK methods that don't
  exist (`approvalRequests.pendingCount`, `auditLog.fileHistory`,
  `organizations.forMoveComputers`, `computerGroups.dropdown`), throwing
  `... is not a function`. These tools were scaffolded against guessed
  method names before `@wyre-ai/node-threatlocker` was published;
  the real methods are `getPendingCount`, `getFileHistory`,
  `listForMoveComputers`, and `getDropdown`. Fixed all four call sites.
- `threatlocker_computers_get_checkins` called
  `client.computers.getCheckins(computerId, { pageNumber, pageSize })` —
  a two-argument call — but the SDK method takes a single params object.
  `computerId` was silently dropped, and the API rejected the resulting
  request as a 400 Bad Request. Fixed to pass one params object; requires
  `@wyre-ai/node-threatlocker@^1.0.7` (or later), which also fixes
  the SDK-side body-building bug that dropped `computerId` even when called
  correctly — see that package's changelog.
- `threatlocker_computer_groups_list` returning `[]` despite computers being
  assigned to real groups, and `threatlocker_organizations_get_auth_key`
  returning an empty key, were root-caused to `node-threatlocker` bugs (wrong
  organization-scoping header name; a response-shape assumption that didn't
  match the real bare-array API contract) — fixed there, no code change
  needed in this repo beyond picking up the dependency bump.
- **This repo silently stopped receiving any SDK updates since the
  WYRE-AI org migration.** `node-threatlocker` renamed its published npm
  package from `@wyre-technology/node-threatlocker` to
  `@wyre-ai/node-threatlocker` at that migration (v1.0.6), but this repo's
  `package.json`/`package-lock.json`/import in `src/utils/client.ts` were
  never updated — `npm install` kept happily resolving the old scope's last
  published version (1.0.5) forever, since GitHub Packages treats a scope
  rename as a distinct package, not a redirect. No error, no warning: every
  build since has been silently frozen on a two-week-stale SDK, missing
  1.0.6 and this session's 1.0.7 org-scoping-header fix. Repointed to
  `@wyre-ai/node-threatlocker@^1.0.7` (`package.json`, `vitest.config.ts`'s
  test-stub alias, the stub file's own comment) and regenerated the lockfile
  against the real published package.

### Added

- Handler-invocation test coverage for all five tool domains
  (`approval_requests`, `audit_log`, `computer_groups`, `computers`,
  `organizations`). Each exported `handleCall` is now invoked directly
  against a mocked `getClient()`, asserting outbound call shape (method,
  args/params) and response-transformation (what is returned to the MCP
  caller), plus default/elicitation-fallback branches and the
  unknown-tool error path. No production code changed.

## [1.2.5](https://github.com/wyre-technology/threatlocker-mcp/compare/v1.2.4...v1.2.5) (2026-07-22)


### Bug Fixes

* route API calls to the tenant's ThreatLocker portal instance ([#32](https://github.com/wyre-technology/threatlocker-mcp/issues/32)) ([c135eb6](https://github.com/wyre-technology/threatlocker-mcp/commit/c135eb69c416b106eef25693c918477d5cafdab0)), closes [wyre-technology/msp-claude-plugins#131](https://github.com/wyre-technology/msp-claude-plugins/issues/131)

## [1.2.4](https://github.com/wyre-technology/threatlocker-mcp/compare/v1.2.3...v1.2.4) (2026-07-19)


### Bug Fixes

* **lint:** remove stale [@ts-expect-error](https://github.com/ts-expect-error) and TODO for published SDK ([#35](https://github.com/wyre-technology/threatlocker-mcp/issues/35)) ([4898082](https://github.com/wyre-technology/threatlocker-mcp/commit/4898082d1d1762bf0da0081ee07a93bc6148e6ce))

## [1.2.3](https://github.com/wyre-technology/threatlocker-mcp/compare/v1.2.2...v1.2.3) (2026-07-18)


### Bug Fixes

* **build:** ignoreDeprecations must be "6.0", not "5.0" ([#34](https://github.com/wyre-technology/threatlocker-mcp/issues/34)) ([f1cfc5c](https://github.com/wyre-technology/threatlocker-mcp/commit/f1cfc5c3355e267e94c5ac1ee1594d1ab4ed04ff))
* **security:** request-scoped credentials via AsyncLocalStorage to close cross-tenant leak ([#29](https://github.com/wyre-technology/threatlocker-mcp/issues/29)) ([868ee44](https://github.com/wyre-technology/threatlocker-mcp/commit/868ee44e0b3a0c9b82159c8268cf96696d4212aa))
* **security:** SHA-pin auto-add-to-project.yml [@main](https://github.com/main) -> [@6ae1533dd72f](https://github.com/6ae1533dd72f) (warden C-4) ([#26](https://github.com/wyre-technology/threatlocker-mcp/issues/26)) ([85ad6d1](https://github.com/wyre-technology/threatlocker-mcp/commit/85ad6d16b043246910c70cec80a044e90f25f27b))

## [1.2.2](https://github.com/wyre-technology/threatlocker-mcp/compare/v1.2.1...v1.2.2) (2026-05-22)


### Bug Fixes

* set released=true only when semantic-release creates a new version ([b4d51a2](https://github.com/wyre-technology/threatlocker-mcp/commit/b4d51a2b2107300f2f41f9527c6f1e96fb0a737d))
* use block scalar for PRE_VERSION capture to avoid shell quoting issue ([0394bce](https://github.com/wyre-technology/threatlocker-mcp/commit/0394bce348f3d647befd91506d96190b48660b7b))

## [1.2.1](https://github.com/wyre-technology/threatlocker-mcp/compare/v1.2.0...v1.2.1) (2026-05-22)


### Bug Fixes

* shorten server.json description to <=100 chars for MCP registry validation ([6374177](https://github.com/wyre-technology/threatlocker-mcp/commit/63741778064d2f14e2d6b928e52e4874cd486f7a))

# [1.2.0](https://github.com/wyre-technology/threatlocker-mcp/compare/v1.1.0...v1.2.0) (2026-05-22)


### Features

* **ci:** make MCP Registry publish reliable ([#9](https://github.com/wyre-technology/threatlocker-mcp/issues/9)) ([9d685eb](https://github.com/wyre-technology/threatlocker-mcp/commit/9d685ebe5f7150cf4063654c6ad9f18f5efd18c4)), closes [wyre-technology/.github#16](https://github.com/wyre-technology/.github/issues/16)

# [1.1.0](https://github.com/wyre-technology/threatlocker-mcp/compare/v1.0.4...v1.1.0) (2026-05-21)


### Features

* add server.json for MCP Registry publication ([#8](https://github.com/wyre-technology/threatlocker-mcp/issues/8)) ([251c68a](https://github.com/wyre-technology/threatlocker-mcp/commit/251c68a3ae2acf95363bed4255513e1560896d0f))

## [1.0.4](https://github.com/wyre-technology/threatlocker-mcp/compare/v1.0.3...v1.0.4) (2026-05-18)


### Bug Fixes

* bump node-threatlocker to 1.0.2 and make /health a shallow probe ([#6](https://github.com/wyre-technology/threatlocker-mcp/issues/6)) ([f9aaa64](https://github.com/wyre-technology/threatlocker-mcp/commit/f9aaa645e2d19ef341f1571e84521bc189fee5e0))

## [Unreleased]

### Fixed

- Container crashed on startup with `ERR_MODULE_NOT_FOUND` for
  `@wyre-technology/node-threatlocker/dist/index.js`. The SDK had been
  published without its compiled `dist/` output. Bumped the dependency to
  `@wyre-technology/node-threatlocker@^1.0.2`, which ships the build output.
- `/health` returned `503` in gateway mode because it checked for
  startup-time credentials, which never exist in gateway mode (credentials
  arrive per-request via headers). This caused ACA to mark a working
  container Unhealthy. `/health` (and new alias `/healthz`) are now shallow
  liveness probes that return `200` whenever the process is up; credential
  status is still reported informationally in the body.

## [1.0.3](https://github.com/wyre-technology/threatlocker-mcp/compare/v1.0.2...v1.0.3) (2026-05-05)


### Bug Fixes

* flatten navigation pattern for direct-install compatibility ([#4](https://github.com/wyre-technology/threatlocker-mcp/issues/4)) ([e074b8c](https://github.com/wyre-technology/threatlocker-mcp/commit/e074b8cbbc8d34d2948af4dd338d4ab0512bd4a9))

## [1.0.2](https://github.com/wyre-technology/threatlocker-mcp/compare/v1.0.1...v1.0.2) (2026-05-04)


### Bug Fixes

* **add-to-project:** call shared reusable workflow ([#3](https://github.com/wyre-technology/threatlocker-mcp/issues/3)) ([eb9011c](https://github.com/wyre-technology/threatlocker-mcp/commit/eb9011c077b5cc7d76d3ffc54f673bcef59ce5b3))

## [1.0.1](https://github.com/wyre-technology/threatlocker-mcp/compare/v1.0.0...v1.0.1) (2026-05-01)


### Bug Fixes

* **docker:** add _authToken line to .npmrc ([e1d14a8](https://github.com/wyre-technology/threatlocker-mcp/commit/e1d14a8a2113920350cc8019e56d88a69f7fa654))

# 1.0.0 (2026-05-01)


### Features

* initial MCP server scaffold for ThreatLocker ([666e0b0](https://github.com/wyre-technology/threatlocker-mcp/commit/666e0b0fd3ff1e473099641532f52ce878a09e72))

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial MCP server scaffold for ThreatLocker Portal API
- Support for computers domain (list, get, checkins)
- Support for computer groups domain (list, dropdown)
- Support for approval requests domain (list, get, pending count, permit applications)
- Support for audit log domain (search, get, file history)
- Support for organizations domain (list children, get auth key, move computers)
- Decision-tree navigation with `threatlocker_navigate` tool
- Gateway mode for multi-tenant deployments
- Elicitation infrastructure for interactive prompts
- Docker support with production-ready configuration
- Comprehensive logging and error handling
- TypeScript strict mode for type safety
