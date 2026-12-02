# Managed libalpm adapter

The experimental adapter targets Pacman revision
`54d94116164b0b2202c6061c4a59c6f3e70820d8`. Apply `adapter.patch` at
that revision with `git apply --unidiff-zero adapter.patch` and copy `enzimos_live.c` and `enzimos_live.h` into
`lib/libalpm/` before building Pacman with Meson. Keep
the Pacman and libalpm builds on the same ABI.

The independently mounted control file `live-update-mode` selects
`qualification-v1` when its exact contents are that token plus a newline.
The marker, patched libalpm, and epoch configuration are absent from normal
installations. The pre-transaction guard accepts ordinary stock transactions
when the marker is absent. When the marker is present, the guard requires
the matching durable admission from the patched transaction that owns
`/var/lib/pacman/db.lck`.

The adapter copies the selected archive before Pacman's normal signature
validation. It reuses the copy for package loading and passes the exact
archive and signature to the local gate. On admission, it unlinks the
private archive pathname and uses the retained descriptor for extraction.
The helper executable also stays pinned through finalization.

For qualification, enroll independent TUF metadata with the updates tool's
`live-epoch-refresh` command, configure both signed repositories, then
run the ordinary `pacman -Syu` or the root-owned gate's `check` and
`apply REVIEW_SHA256` commands. See the [control contract](../../system-backend/live-update-contract.md)
for rollout requirements. The release manifest is the signed target
`live/<channel>.json`. Its schema contains `sequence`, `expires_at`,
both database/signature digests and the per-package repository, exact
filename, archive digest and signature digest.

Qualification captures a read-only Btrfs predecessor and protects the ESP
in the writer namespace. Admission publishes and selects a dated predecessor
before package writes. The privileged finalizer verifies actual package and boot
material before returning the default to the live system. When boot inputs change,
the writer keeps its original lookup paths while the running system uses the
snapshot's modules and firmware until reboot. An interrupted write leaves the
safe selection and a durable receipt requiring review.
A pre-commit interruption can be reconciled after verified Pacman-lock cleanup.
