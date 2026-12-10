# System credential storage

`enzimos-keyring` packages oo7 0.7.3, its PAM module and login helper, CLI,
and Secret portal backend. Native applications use `org.freedesktop.secrets`.
Flatpaks can use the Secret portal. The package replaces GNOME Keyring on the
enzimOS image and conflicts with a second oo7 provider.

After a password login, PAM starts the oo7 login helper and queues the daemon
in the user's systemd manager. The helper passes the password to oo7 through a
sealed file descriptor. The daemon initializes its collections before claiming
the Secret Service bus name. oo7 handles migration of existing keyrings and
updates matching keyrings on password changes. A password reset without the
previous password leaves the old keyring encrypted.

With consent, from the fingerprint keyring setting or from automatic login
after a TPM-only disk unlock, a password sign-in derives the file encryption key for
the Login collection, writing a new account's collection to disk first. The
sealed credential is that key followed by an HMAC under it of the
collection's salt and iteration count. An enrolled fingerprint, or automatic
login after a TPM-only disk unlock, can release the credential to a
non-dumpable oo7 process in the account's seat0 session through an inherited
descriptor. oo7 checks the HMAC against the collection file, so a recreated or
rekeyed collection refuses an old credential even before it holds an item.
Items, when present, also authenticate the key. The key unlocks only the
Login collection and leaves the password-based file format intact. Secret
Service remains shared by sessions of the same UID. A Login collection rekey
asks the system socket to discard the sealed credential for the authenticated
peer UID.

An expired password is changed at login before the user's session exists, so
the PAM module keeps that change on the PAM handle. When the session opens, the
helper unlocks the keyrings with the old password and the module sends the
change to the starting daemon, which applies it once its collections are
loaded.

The patch sends every graphical prompt to `dev.enzui.SecretPrompter` when the
account's desktop is enzUI and the prompt service is installed. It recognises
enzUI from `XDG_CURRENT_DESKTOP`, from the user manager's environment or from an
active `enzui-session.target`. In enzUI the native helper handles the password
dialogs. The enzimOS package keeps gcr for the VPN plugins but blocks both GNOME prompter names on the user
bus. Service masks in the standard site data directory also intercept explicit
D-Bus activation, where the bus ownership policy alone can allow the executable
to start before rejecting its name. The patch passes the
asking app's systemd unit and handles keyring creation and password changes
with the enzUI dialog. Other desktops retain oo7's prompt selection. The
package's PAM configuration helper covers installed greetd, SDDM, GDM and
console login stacks and preserves administrator oo7 rules.

Build oo7-daemon, oo7-pam, oo7-cli and oo7-portal from the pinned oo7 0.7.3
source with `oo7-0.7.3-enzui.patch` applied and
`OO7_DAEMON_LOGIN_PATH=/usr/lib/oo7-daemon-login`. The package includes the
source archive and patch. A build without the patch silently falls back to the
GNOME prompter and leaves the login keyring locked: its PAM module no longer
starts the daemon, so the password from sign-in expires after 120 seconds. The
image builder therefore requires `dev.enzui.SecretPrompter1` in `oo7-daemon`
and `oo7-daemon.service` in `pam_oo7.so`. Install the package in a disposable
VM for login and migration tests.
