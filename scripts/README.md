# Release packaging

These scripts assemble the application update package that NanoKVM devices pull
over the air: `nanokvm_<version>.tar.gz` plus its `latest.json` manifest.

| Script | Purpose |
|---|---|
| `build-in-container.sh` | Builds every riscv64 artifact (`kvm_system`, `libkvm.so`, `NanoKVM-Server`). Runs inside the `nanokvm-builder` image only. |
| `package.sh` | Stages the package tree, creates the tarball, and writes `latest.json`. |
| `compare-release.sh` | Diffs a freshly built package against the currently published one. Informational. |
| `verify-release-assets.sh` | Checks the three GitHub Release assets before publishing or promotion. |
| `verify-release-tag.sh` | Requires an annotated numeric tag whose commit is on `main`. |

## OIDC fork releases

**NanoKVM Package** tests the authentication and updater packages with Go's race
detector, builds the web UI and RISC-V components, and verifies the release files
on every push to `main`. It uses a public Sipeed builder pinned by digest. No fork
registry credentials, device credentials or OIDC client secrets are needed. PRs
produce test artifacts with version `0.<PR>.<run>`. A push builds an artifact and
leaves the public update channel unchanged.

1. Keep all fork changes in one commit. For another fix, amend the commit. For a
   new Sipeed release, rebase that commit onto the peeled release tag. Update
   `UPSTREAM_SHA` and `FORK_VERSION` in `.github/workflows/package.yml` and amend.
   The workflow checks the exact parent before building main or a release.
   Preserve prior release tags and use a lease on the previous main SHA when
   updating the branch. Check the builder digest when upstream changes the SDK.
2. Use a new numeric version for each release. For example, use `2.5.401`, then
   `2.5.402` for fixes on 2.5.4, then `2.5.501` for the first build on 2.5.5.
   Run **NanoKVM Create Tag** for that version and the full tested commit SHA.
3. Run **NanoKVM Release** on `main` for the annotated tag. Choose
   `publish-prerelease` to test an offline package, then `promote-stable` to
   verify and promote the same assets. Use `publish-stable` for a direct release.
   Publishing stable changes [the update feed](https://github.com/mindstorms6/NanoKVM/releases/latest/download/latest.json).
   Action artifacts and prereleases stay out of the stable feed.
4. Verify that the feed reports the new version and that the archive downloads
   through the [custom server directory](../README.md#install-or-update).
   The digest checks transfer integrity. The GitHub account and repository
   permissions protect both the package and its manifest.

## What the updater expects

The format is not arbitrary — it is fixed by the on-device updater in
`server/service/application/`:

- **One safe root directory.** The updater scans before extracting and accepts
  only directories and regular files under `nanokvm_<version>/`; links,
  special files, duplicate paths, and path traversal are rejected.
- **`name` is the file name.** `version.go` builds the download URL as
  `<base>/<name>` using the configured custom directory. With the custom server
  disabled it uses the official stable or preview CDN.
- **`sha512` is base64, not hex.** `update.go` compares against
  `base64(raw sha512 digest)`. A hex digest will fail verification on device.
- **`/kvmapp/version`** is what the device reports as its installed version, so
  it must match the `version` field.

New releases use manifest v2. `size` remains the exact compressed byte count
for older clients, while v2 clients use `size_bytes` and
`unpacked_size_bytes` for storage preflight checks. Historical v1 `size`
values have inconsistent units, so v2 clients only require v1 `size` to be
non-zero and verify the downloaded SHA-512 instead. Publish v2 metadata before
releasing clients that consume it; clients retain v1 compatibility for custom
update servers.

## Building a release

The frontend needs Node and pnpm on the host; everything riscv64 needs the
builder image (see `docker/Dockerfile`).

```bash
make release VERSION=2.4.4
```

That is equivalent to:

```bash
make release-build         # kvm_system + libkvm.so + NanoKVM-Server, in Docker
make web                   # web/dist
make package VERSION=2.4.4 # build/release/{nanokvm_2.4.4.tar.gz,latest.json}
```

In CI this runs as the **NanoKVM Package** workflow. Pushes, pull requests and manual
package runs only create Actions artifacts. For a public release, run **NanoKVM Create
Tag**, then run **NanoKVM Release** and choose prerelease, stable, or promotion.
Publishing attaches three assets:

Publishing is one-shot: an existing Release or draft is an error, and only a
published prerelease can be promoted.

- `nanokvm_<version>.tar.gz`
- `latest.json`
- `sha256.txt`

The Actions artifact also includes `BUILD_INFO.txt` with the source commit,
workflow run, immutable builder image digest, and both checksum encodings; that
provenance file is not attached to the GitHub release. GitHub hosts the fork's stable
update assets directly. `sha256.txt` is only for users verifying a
manual download and does not change the on-device `latest.json` contract.

## Where each file in the package comes from

| Package path | Source |
|---|---|
| `version` | the requested version |
| `server/NanoKVM-Server` | `server/build.sh` (BoringCrypto, RPATH `$ORIGIN/dl_lib`) |
| `server/dl_lib/` | whatever the `kvm_vision` build emits, with any library it does not emit backfilled from the tracked `server/dl_lib/` |
| `server/web/` | `web/dist/` |
| `kvm_system/kvm_system` | `support/sg2002` `build kvm_system` |
| `system/tool/` | prebuilt binaries in `tools/nanokvm_update_edid/` |
| `kvm/` | default runtime state (input dimensions, fps, quality) |
| everything else | tracked `kvmapp/` |

Note that `kvm/` ships default runtime state, and `install.go` replaces
`/kvmapp` wholesale, so an update resets those values on the device. That is
long-standing behaviour, not something these scripts introduce.

## Video library linking

`make app` and `server/build.sh` compile the server using the prebuilt libraries
in `server/dl_lib/`. They do not rebuild the video libraries. The cgo directive
in `server/common/kvm_vision.go` links against `libkvm.so`, which depends on
`libkvm_mmf.so`.

`make vision` rebuilds the video libraries and stages them in
`kvmapp/server/dl_lib/`; `make release-build` does this as part of the full build.
After changing library interfaces, update both prebuilt files in
`server/dl_lib/` from the same build. The tracked directory also supplies the
SDK runtime libraries used by the video build and backfills libraries that
are absent from the staged directory.

`build-in-container.sh` checks that the staged `libkvm.so` exports every KVM
symbol imported by the server. See the [server instructions](../server/README.md#compile--deploy)
for manual compilation and deployment.
