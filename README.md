# Application releases

`python3 .release/deploy.py` in an enrolled app checks and builds committed,
pushed `main`, qualifies its production image, and publishes an immutable GitHub
Release. Ansible consumes `release.json` and the image digest.
Uncommitted work never enters a release. With the project's pinned Node and
package manager selected, `npm run deploy` or `pnpm run deploy` calls the same publisher.
`python3 .release/deploy.py status` reports whether the committed revision is published.

Requirements: Python 3.12+, GitHub CLI authenticated with repository and package
publishing access, Docker/Buildx, and the Node version in the app's `.nvmrc`.
The package manager comes from its exact `packageManager` pin (pnpm 11 or newer).
Dependencies use frozen installation and local stores; speech assets can reuse a verified local cache.
Successful local builds survive a failed publication in the private artifact cache;
retrying verifies their hashes and resumes publication. Publication removes that cache.
All downloads of executable tooling have pinned versions and checksums.
Local `deploy`, `verify` and `publish` queue behind the monorepo's
`tools/heavy` admission lock and run at utility priority; CI runners are dedicated machines.

## Pinning and CI

`.release/deploy.py` is an application's only publisher pin: it downloads
`release.py` at `REF` from this public repository and checks `SHA256`. Every
application commits `.github/workflows/web-release.yml` byte for byte as
`python3 .release/deploy.py template` prints it; its steps only call the deploy
command (`status`, `verify`, `deploy-backend`, `publish`, `request-merge`, `refresh`, `dispatch-updates`, `audit`).
Private repositories have no GitHub-hosted minutes or artifact storage, so their jobs
run on the owner's self-hosted `ci-web` guest (servers inventory `builders`); public
sources, listed in `HOSTED_REPOSITORIES` and nowhere else, keep hosted runners. A job
verifies and publishes in one checkout and passes nothing to another job. Jobs
administer their guest, so nothing within a job contains malicious code: the release-age
cooldown and the dependency gate keep it out, and the guest is all it reaches besides that
job's credentials. Within a job, installation and checks receive no credential, the build
alone receives the provider keys, and `publish` and `refresh` install and build nothing.
After its tests, this repository's CI publishes an immutable `publisher-<commit>`
release carrying `publisher.json` (`ref`, `sha256`, and the `template` and `deploy`
command digests). The daily `refresh` step adopts the newest such release that
descends from the current pin and whose template and deploy-command digests match
the application's committed files, by committing the two pin lines to `main` as
`github-actions[bot]`, then dispatches the release. `GITHUB_TOKEN` cannot change
workflow files, so a release that changes either fails `refresh` everywhere. Such a change is
finished only when `python3 release.py adopt`, run from the pushed checkout, has put it on
main of every application checked out beside this repository; it checks all of them first,
works in fresh clones and pushes to all or none. `adopt <directory>...` instead edits those
working trees, for an application that must change in the same commit. A commit that leaves
`release.py` alone publishes nothing; any other rebuilds every application, so batch them.

## Standards

`conform` has two parts. The static part needs no install or build and runs in
every verification and in the daily audit: package scripts (`check`
stays light; `check:all` and every heavy entrypoint such as bench, e2e, browser or
image-build scripts run through `tools/heavy`), pnpm at one exact version with its
lockfile alone, private packages, the uniform 7-day release-age cooldown
(`minimumReleaseAge: 10080` in `pnpm-workspace.yaml`), health declarations, the committed CI
template and deploy command, and the nginx Content-Security-Policy. The bundle
part runs after the build: no telemetry or external index assets, every health
marker present, and the event client present when `browserEvents` is true.

The CSP must name every origin. Third-party script origins need
`scriptOrigins: {"https://origin": "reason"}`, and `'unsafe-eval'` or
`'unsafe-inline'` in a script directive needs `scriptExceptions: {"unsafe-eval": "reason"}`;
unused declarations fail. Policies need `object-src 'none'`, `base-uri 'self'` or
`'none'`, and `frame-ancestors` of `'none'`, `'self'` or named HTTPS origins.
`customApiEndpoints: true` alone permits `connect-src https:` for user-configured APIs.

## Health

`.release/config.json` `health` lists `{host, path, file, marker}` checks, with
`"sso": true` for SSO-protected hosts. Markers become literal Gatus body patterns:
1-128 printable ASCII characters without edge spaces, `$ * ? [ ] \`, or a
space-delimited comparison operator. Qualification requires each marker in its
output file and each response of the qualified amd64 image to equal that file's bytes.
The manifest (policy 2) carries `health: [{host, path, sha256, marker[, sso]}]`,
which the deployment gate requests through the edge and monitoring polls.

## Dependency audits and security fixes

Before it installs anything, release verification reads the committed lockfile's advisories
from the pinned manager. It refuses a malicious package (CWE-506) anywhere, including build
tools, and a high or critical vulnerability in production dependencies, whose code visitors
receive. A vulnerable build tool is printed but does not stop a release: the live site was
built with it as well, so refusing would only hold back its update. Keep build tools in
`devDependencies`. A finding in shipped code without a compatible fix needs a reviewed entry
in pnpm's `auditConfig.ignoreGhsas` that says why it cannot be reached.

The daily `maintain` job runs [Renovate](default.json) in each application with the workflow
token alone; `gh api repos/xmanatee/<app>/dispatches -f event_type=maintain` starts it now.
Routine updates arrive as one branch a week; a security update gets its own
branch at once, although pnpm refuses any version younger than the project's seven-day
cooldown, so a fresh fix waits for that age. The job starts this same workflow on every update
branch, which verifies but never publishes there. A branch that passed starts the job again
(`request-merge`), Renovate merges it and `dispatch-updates` releases main. Majors move by hand. Renovate reads the pull request
list although it opens none, so the repository keeps pull requests enabled. Renovate must update
only what verification covers: a repository with other products lists its site's paths in
`includePaths` of its own `renovate.json`. `audit` ends the job by applying the dependency gate
and static standards to the committed main, even when that revision is already released. The
owner's monitoring reports a main that stays unreleased.

## Sources

Repositories containing separately operated products can declare `sourceInputs`
as committed files/directories for this product's build context. The publisher
always includes its release configuration, Node pin and nginx configuration.
Only these inputs enter the isolated build and secret scan; this is not a
repository-wide credential audit. Keep operator data and other product releases
outside a frontend build context.

Builds in a nested installation root set `workingDirectory`; all output, evidence
and environment-file paths remain relative to the repository root. `check` and
`build` can name a narrower product's package commands. `environment` holds public
production build values. `submodules` lists initialized Git links to archive at
their committed revisions; local changes in them never enter the artifact.

A separately distributed product can set `channel` to publish
`release-<channel>-<source-SHA>` without changing GitHub's latest release. The
controller must explicitly select that channel. `allowPublicSource: true` is only
for such repositories: source and release metadata stay public, while the runtime
image remains private. A channel release fails if main advances during qualification.

`browserEvents: true` declares that the app vendors the first-party error client
posting to its own origin's `/_/events`; the edge routes that path to Jump's beacon
only for hosts listed in the servers inventory.

## Images

The publisher scans committed source for secrets, runs `check`, preserves the app's
dependency/license/SBOM gates, builds once, checks required output and hashes the
artifact. The image is a transport: it holds the site's files and `nginx.conf` and no
operating system or server, so there is nothing in it to patch or scan. Jump serves the
files of every application with its one stock nginx, and qualification serves the exact
digest's files with the same stock nginx branch. Failed qualification never
becomes a deployable release. Images must be private. Provider build credentials stay
local or in the existing GitHub secrets.

`backend` in `.release/config.json` names the package script that deploys the
application's backend, such as `convex deploy`. A release of `main` runs it from the
verified commit with the repository secret `CONVEX_DEPLOY_KEY` before it publishes the
site, so a site never calls functions that are not there. The previous site keeps running
until Jump takes the release: a backend change stays compatible with it.

Each static output directory occupies an independent image layer. Apps may declare
`immutableDirectories` for top-level output directories whose URLs change whenever
their content changes. Their timestamps are normalized so unchanged assets, including
speech models, share layers across cold builds. Other files retain modification times
for HTTP cache validation.

Qualification runs on the publishing Docker daemon: natively on amd64, and through
the daemon's amd64 emulation on arm64 (Rosetta in the CI guest). The deployment
gate repeats the same byte checks natively through the edge. A native host can be
chosen instead in `~/.config/app-releases/config.json`, for example
`{"qualifier":"server@your-host"}`, or with `RELEASE_QUALIFIER`: the controller host
performs the short container check over SSH using its own read-only registry
identity, without building the app or receiving the laptop's publishing credentials.
Temporary containers, credentials and newly pulled qualification images are removed.

## Publication

Release tags are `release-<full-source-SHA>`. A complete immutable release skips
installation, checks, build and publication. Drafts and incomplete releases fail
explicitly. An atomic `release-publication-lock` Git branch serializes local and
hosted publishers; the winner rechecks publication. Locks are removed on normal
failure/signals and never expire automatically. After a power loss, inspect the
claim commit (host and PID), confirm its publisher has stopped, then remove that
branch before retrying. Do not delete a live publisher's claim. A failed draft must
be inspected and removed before retrying that revision.

Only a release still matching remote `main` may become `latest`; a slower old build
cannot move deployment backwards. Published does not mean installed: the
controller must reconcile successfully. Rollback remains an explicit operational
choice using retained immutable releases.

Projects with provider-specific or signed native releases retain their own flows.
No application secrets, registry service or deployment daemon live in this repo.
