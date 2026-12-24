# Public per-user sign-in appearance

System1 `GetCapabilities.login_appearance` advertises two optional methods. They
handle presentation data only and do not change session locking, power policy,
authentication or private preferences.

The caller must be an active local graphical user. System1 derives the UID from
the original system-bus sender and checks polkit
(`dev.enzim.system.login-appearance`, allowed for the active local session). No
supplied UID or path is accepted.

## Sharing: `LoginSharing(s)->s`

The service owns each local account's choice. The request is
`{"schema":1,"action":"status"}`, or `on` or `off`; the reply is
`{"schema":1,"shared":true}` or `false`. Every call can be repeated safely.

- A new account shares.
- `off` records the choice durably, then deletes the public copy and anything
  staged. It waits for no image work. Publications that arrived earlier are
  refused, also after a later `on`.
- Only the Settings switch sends `on`. Publishing never turns sharing on.
- The record is `/var/lib/enzimos-login-appearance/private/accounts.json`, mode
  0600. If it is missing or damaged, every present account becomes private. The
  native policy package creates it when the feature first arrives.
- An account is identified by UID with its name or home folder. Removing it
  deletes its choice and public copy: `enzimos-login-appearance.service` checks at
  boot and whenever `/etc/passwd` changes, and the service checks on every call.

Public data that someone already copied cannot be recalled.

## Publishing: `LoginAppearance(sh)->s`

The service refuses a private account with `login-appearance-private`, and a
publication that a newer request overtook with `login-appearance-superseded`. It
rechecks the session immediately before publication.

The first argument is this bounded JSON string (all fields required):

```json
{
  "schema": 1,
  "appearance": {
    "show_time": true,
    "show_date": true,
    "clock_24h": true,
    "reduced_motion": false,
    "material": "glass",
    "layout": "centered",
    "size": "medium",
    "font": "Fredoka",
    "weight": 600,
    "hide_wallpaper_clock": true,
    "hide_wallpaper_date": true,
    "background": {"kind": "default"}
  }
}
```

Materials: `glass`, `frosted_glass`, `simple`. Layouts: `centered`, `split`,
`stacked`, `corner` (the UI calls the last three Duet, Portrait and Horizon).
Sizes: `small`, `medium`, `large`. A font is a bounded installed family name,
never a font file; weights are integers 1–1000. Unknown fields are refused.

The second argument is an anonymous memfd belonging to that same user, mode
0600, link count zero, with WRITE/GROW/SHRINK/SEAL seals. Its file offset is
irrelevant. It is empty for `default`, for `{"kind":"color","color":"#RRGGBB"}`,
for `{"kind":"bundled","name":"NAME"}` and for `{"kind":"scene","id":"ID"}`. A
bundled name is the file name without `.webp` of a protected system file in
root-owned `/usr/share/enzimos-desktop/assets/wallpapers`; the greeter draws the
installed picture in the shape of the screen. Scene IDs are simple names beneath
root-owned `/usr/share/enzimos-desktop/enzwall/scenes`; the selected directory and
bounded `scene.toml` must be protected system files. No user package publication,
executable, plugin, shader or source path is supported.

For `{"kind":"image"}`, supply PNG bytes in the sealed FD. Import/resize in
the ordinary user's bounded importer first: maximum 4320×2880, 8-bit RGB/RGBA,
noninterlaced, 24 MiB encoded. The backend checks the complete chunk/CRC structure,
exact bounded decompressed rows and zlib closure, then reencodes only IHDR/IDAT/IEND.
Metadata, profiles, source paths and animation are not published.

System1 stages the document in its private directory, then renames it to
`/var/lib/enzimos-login-appearance/UID.json`, mode 0644. The single bounded
document contains `{schema, uid, account, appearance, image_png_base64}`; there are
no dependent image files. A failed publication leaves the previous one unchanged
and nothing readable behind.

## Consumption

The greeter must check protected root ownership, bounded file size (33 MiB),
schema, selected account name and UID. Read one complete file, never reopen image
or private-home paths. Treat invalid, missing or mismatched data as shared
defaults. Preserve the existing bounded live renderer sandbox and still fallback; a
publication grants no execution or authentication authority.
