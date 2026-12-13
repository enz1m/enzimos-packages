# Managed libalpm adapter

The adapter targets Pacman revision
`54d94116164b0b2202c6061c4a59c6f3e70820d8` (Arch release
`7.1.0.r9.g54d9411-4`). `build-package` builds the `pacman` package for the
`enzimos-os` repository from a checkout of Arch's pacman packaging at that tag:
it verifies the signed upstream tag, applies `adapter.patch` with
`git apply --unidiff-zero`, copies `enzimos_live.c` and `enzimos_live.h` into
`lib/libalpm/` and releases `7.1.0.r9.g54d9411-4.4`. The package provides
`enzimos-live-alpm`, which `enzimos-rust-packages-v2` requires, so a stock
pacman cannot replace it. The `enzimos-os` repository precedes core, which
keeps this package selected; rebuild it for each new Arch pacman release.

The independently mounted control file `live-update-mode` selects managed
live updates. Without it the adapter behaves like stock libalpm, so the
package is installed before an installation switches. With the marker present,
the pre-transaction guard requires the matching durable admission from the
patched transaction that owns `/var/lib/pacman/db.lck`.

The adapter copies the selected archive before Pacman's normal signature
validation. It reuses the copy for package loading and passes the exact
archive and signature to the local gate. On admission, it unlinks the
private archive pathname and uses the retained descriptor for extraction.
The helper executable also stays pinned through finalization.

Settings uses the root-owned gate's `check` and `apply REVIEW_SHA256`
commands through System1; an ordinary `pacman -Syu` takes the same path. See
the [control contract](../../system-backend/live-update-contract.md). A TUF
release epoch, once enrolled with the updates tool's `live-epoch-refresh`, is
required for every later transaction. Its signed target is
`live/<channel>.json` with `sequence`, `expires_at`, both database/signature
digests and the per-package repository, exact filename, archive digest and
signature digest.

Admission publishes and selects a dated predecessor before package writes and
protects the ESP in the writer namespace. The privileged finalizer verifies
actual package and boot material before returning the default to the live
system. When boot inputs change, the writer keeps its original lookup paths
while the running system uses the snapshot's modules and firmware until
reboot. An interrupted write leaves the safe selection and a durable receipt
requiring review. A pre-commit interruption can be reconciled after verified
Pacman-lock cleanup.

Local database queries skip sync repository registration. This avoids opening
the system signing keyring to validate unrelated sync databases during an
unprivileged inventory. Native, foreign, upgrade and package-file queries keep
their existing setup, as do all synchronization and transaction operations.
