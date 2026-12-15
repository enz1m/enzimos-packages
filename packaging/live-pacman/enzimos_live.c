/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sched.h>
#include <unistd.h>

#include "alpm_list.h"
#include "enzimos_live.h"
#include "handle.h"
#include "log.h"
#include "util.h"
#include "package.h"
#include "trans.h"

#define MARKER "/var/lib/enzimos-control/live-update-mode"
#define REAL_DB "/var/lib/pacman/"
#define REAL_KEYRING "/etc/pacman.d/gnupg/"
#define GATE "/usr/lib/enzimos-native/enzimos-live-gate"
#ifndef FICLONE
#define FICLONE _IOW(0x94, 9, int)
#endif

struct pin {
	alpm_pkg_t *sync_pkg;
	int fd;
	char descriptor[sizeof("/proc/self/fd/2147483647")];
	char *repository, *filename;
	char directory[sizeof("/var/cache/pacman/.enzimos-live.XXXXXX")];
	char archive[sizeof("/var/cache/pacman/.enzimos-live.XXXXXX/archive")];
	char signature[sizeof("/var/cache/pacman/.enzimos-live.XXXXXX/archive.sig")];
};

/* Never select managed policy for an installer sysroot or a check database. */
int _alpm_live_enabled(alpm_handle_t *handle)
{
	struct stat st;
	if(strcmp(handle->root, "/") || strcmp(handle->dbpath, REAL_DB)) {
		return 0;
	}
	return lstat(MARKER, &st) == 0 || errno != ENOENT;
}

static void free_pin(void *ptr)
{
	struct pin *pin = ptr;
	if(pin->archive[0]) {
		unlink(pin->archive);
		unlink(pin->signature);
		rmdir(pin->directory);
	}
	if(pin->fd >= 0) {
		close(pin->fd);
	}
	free(pin->repository);
	free(pin->filename);
	free(pin);
}

void _alpm_live_free(alpm_list_t *pins)
{
	alpm_list_free_inner(pins, free_pin);
	alpm_list_free(pins);
}

/* The private copies live on disk, outside all configured cache lookup paths.
 * The originals may be replaced as soon as the copy is complete. */
static int copy_private(const char *source, const char *dest, off_t limit, int optional)
{
	char buffer[65536];
	struct stat st, after;
	off_t remaining;
	int output = -1, result = -1;
	int input = open(source, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if(input < 0) {
		return optional && errno == ENOENT ? 0 : -1;
	}
	if(fstat(input, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > limit) {
		goto done;
	}
	output = open(dest, O_WRONLY | O_CLOEXEC | O_EXCL | O_CREAT, 0400);
	if(output < 0) {
		goto done;
	}

	/* The restore point snapshot captures this copy, so share the cached
	 * original's extents instead of retaining a second full archive. */
	remaining = st.st_size;
	if(ioctl(output, FICLONE, input) == 0) {
		remaining = 0;
		if(fstat(output, &after) || after.st_size != st.st_size) {
			goto done;
		}
	} else if(ftruncate(output, 0)) {
		goto done;
	}
	for(; remaining > 0;) {
		size_t length = remaining < (off_t)sizeof(buffer) ? (size_t)remaining : sizeof(buffer);
		ssize_t n = TEMP_FAILURE_RETRY(read(input, buffer, length));
		if(n <= 0) {
			goto done;
		}
		for(ssize_t written = 0; written < n;) {
			ssize_t count = TEMP_FAILURE_RETRY(write(output, buffer + written, n - written));
			if(count <= 0) {
				goto done;
			}
			written += count;
		}
		remaining -= n;
	}

	if(fstat(input, &after) == 0 && st.st_size == after.st_size
			&& st.st_ctim.tv_sec == after.st_ctim.tv_sec
			&& st.st_ctim.tv_nsec == after.st_ctim.tv_nsec && fsync(output) == 0) {
		result = 0;
	}
done:
	if(output >= 0 && close(output)) {
		result = -1;
	}
	close(input);
	return result;
}

static int pin_signature(alpm_pkg_t *pkg, const char *source, const char *destination)
{
	const char *embedded = pkg ? alpm_pkg_get_base64_sig(pkg) : NULL;
	if(!embedded) {
		return copy_private(source, destination, 16384, 1);
	}

	unsigned char *body = NULL;
	size_t length = 0;
	if(alpm_decode_signature(embedded, &body, &length) || length == 0 || length > 16384) {
		free(body);
		return -1;
	}
	int output = open(destination, O_WRONLY | O_CLOEXEC | O_EXCL | O_CREAT, 0400);
	int result = -1;
	if(output >= 0) {
		ssize_t count = TEMP_FAILURE_RETRY(write(output, body, length));
		int closed = close(output);
		if(count == (ssize_t)length && closed == 0) {
			result = 0;
		}
	}
	free(body);
	return result;
}

const char *_alpm_live_pin(alpm_handle_t *handle, alpm_pkg_t *pkg, const char *path)
{
	struct stat st;
	struct pin *pin;
	char sigpath[PATH_MAX];
	const char *basename = strrchr(path, '/');
	alpm_db_t *db = pkg ? alpm_pkg_get_db(pkg) : NULL;

	if(lstat("/var/cache/pacman", &st) || !S_ISDIR(st.st_mode) || st.st_uid
			|| (st.st_mode & 0022) || snprintf(sigpath, sizeof(sigpath), "%s.sig", path)
			>= (int)sizeof(sigpath)) {
		return NULL;
	}
	pin = calloc(1, sizeof(*pin));
	if(!pin) {
		return NULL;
	}
	pin->sync_pkg = pkg;
	pin->fd = -1;
	pin->repository = strdup(db ? alpm_db_get_name(db) : "-");
	pin->filename = strdup(pkg ? alpm_pkg_get_filename(pkg) : basename ? basename + 1 : path);
	strcpy(pin->directory, "/var/cache/pacman/.enzimos-live.XXXXXX");
	if(!pin->repository || !pin->filename || !mkdtemp(pin->directory)) {
		free_pin(pin);
		return NULL;
	}
	snprintf(pin->archive, sizeof(pin->archive), "%s/archive", pin->directory);
	snprintf(pin->signature, sizeof(pin->signature), "%s/archive.sig", pin->directory);
	if(copy_private(path, pin->archive, INT64_C(8) * 1024 * 1024 * 1024, 0)
			|| pin_signature(pkg, sigpath, pin->signature)
			|| (pin->fd = open(pin->archive, O_RDONLY | O_CLOEXEC | O_NOFOLLOW)) < 0
			|| !alpm_list_append(&handle->trans->live_pins, pin)) {
		free_pin(pin);
		return NULL;
	}
	snprintf(pin->descriptor, sizeof(pin->descriptor), "/proc/self/fd/%d", pin->fd);
	return pin->archive;
}

const char *_alpm_live_pinned(alpm_handle_t *handle, alpm_pkg_t *pkg)
{
	for(alpm_list_t *i = handle->trans->live_pins; i; i = i->next) {
		struct pin *pin = i->data;
		if(pin->sync_pkg == pkg) {
			return pin->archive;
		}
	}
	return NULL;
}

static struct pin *find_archive(alpm_handle_t *handle, const char *path)
{
	for(alpm_list_t *i = handle->trans->live_pins; i; i = i->next) {
		struct pin *pin = i->data;
		if(strcmp(pin->archive, path) == 0) {
			return pin;
		}
	}
	return NULL;
}

static int safe_field(const char *s)
{
	return s && *s && strcspn(s, "\t\r\n") == strlen(s);
}

static int affected(alpm_pkg_t *pkg)
{
	if(!pkg) {
		return 0;
	}
	int flags = 0;
	alpm_filelist_t *files = alpm_pkg_get_files(pkg);
	if(!files) {
		return 4;
	}
	for(size_t i = 0; i < files->count; i++) {
		const char *p = files->files[i].name;
		if(S_ISDIR(files->files[i].mode)) {
			continue;
		}
		if(!strncmp(p, "usr/lib/modules/", 16) || !strncmp(p, "usr/lib/firmware/", 17)
				|| !strncmp(p, "usr/src/", 8) || !strncmp(p, "usr/lib/initcpio/", 17)
				|| !strncmp(p, "usr/lib/systemd/boot/", 21)
				|| !strncmp(p, "usr/lib/modprobe.d/", 19)
				|| !strncmp(p, "usr/lib/modules-load.d/", 23)
				|| !strncmp(p, "etc/modules-load.d/", 19)
				|| !strncmp(p, "etc/modprobe.d/", 15)
				|| !strncmp(p, "etc/initcpio/", 13)
				|| !strncmp(p, "etc/mkinitcpio", 14)
				|| !strncmp(p, "etc/crypttab", 12)
				|| !strcmp(p, "usr/lib/systemd/systemd-udevd")
				|| !strcmp(p, "usr/bin/lvm") || !strcmp(p, "usr/bin/mdadm")
				|| !strcmp(p, "usr/bin/pdata_tools")
				|| !strncmp(p, "usr/lib/libcryptsetup.so", 24)
				|| !strncmp(p, "usr/lib/libp11-kit.so", 21)
				|| !strncmp(p, "usr/lib/libpcsclite.so", 22)
				|| !strncmp(p, "usr/lib/kernel/", 15) || !strncmp(p, "boot/", 5)
				|| !strcmp(p, "usr/lib/systemd/systemd") || !strcmp(p, "usr/bin/cryptsetup")
				|| !strcmp(p, "usr/bin/mkinitcpio") || !strcmp(p, "usr/bin/bootctl")
				|| !strcmp(p, "usr/bin/limine") || !strcmp(p, "usr/bin/pacman")
				|| !strncmp(p, "usr/lib/libalpm.so", 18)) {
			flags |= 4;
		}
		if(!strcmp(p, "usr/bin/enzimos-shell") || !strcmp(p, "usr/bin/enzimos-hyprland")
				|| !strncmp(p, "usr/lib/xdg-desktop-portal", 26)
				|| !strncmp(p, "usr/lib/dri/", 12)) {
			flags |= 2;
		}
		if(!strncmp(p, "usr/lib/", 8) && strstr(p + 8, ".so")) {
			flags |= 1;
		}
	}
	return flags;
}

static int describe(alpm_handle_t *handle, FILE *file)
{
	struct stat lock;
	if(fstat(handle->lockfd, &lock) || !safe_field(handle->logfile)
			|| fprintf(file, "v1\t%lu\t%ju\t%ju\t%s\t%s\n", (unsigned long)getpid(),
				(uintmax_t)lock.st_dev, (uintmax_t)lock.st_ino, handle->logfile,
				handle->trans->live_review[0] ? handle->trans->live_review : "-") < 0) {
		return -1;
	}
	if(handle->trans->live_component[0]
			&& fprintf(file, "component\t%s\n", handle->trans->live_component) < 0) {
		return -1;
	}
	for(alpm_list_t *i = handle->dbs_sync; i; i = i->next) {
		alpm_db_t *db = i->data;
		int level = alpm_db_get_siglevel(db);
		const char *name = alpm_db_get_name(db);
		if(level & ALPM_SIG_USE_DEFAULT) {
			level = alpm_option_get_default_siglevel(handle);
		}
		int covered = strcmp(name, "enzimos") == 0 || strcmp(name, "enzimos-os") == 0;
		if(!safe_field(name) || !(level & ALPM_SIG_PACKAGE)
				|| (covered && (!(level & ALPM_SIG_DATABASE)
					|| (level & (ALPM_SIG_DATABASE_OPTIONAL | ALPM_SIG_DATABASE_MARGINAL_OK
						| ALPM_SIG_DATABASE_UNKNOWN_OK)) || alpm_db_get_valid(db) != 0))
				|| (level & (ALPM_SIG_PACKAGE_OPTIONAL | ALPM_SIG_PACKAGE_MARGINAL_OK
						| ALPM_SIG_PACKAGE_UNKNOWN_OK))
				|| fprintf(file, "repo\t%s\n", name) < 0) {
			return -1;
		}
	}
	for(alpm_list_t *i = handle->trans->add; i; i = i->next) {
		alpm_pkg_t *pkg = i->data;
		struct pin *pin = pkg->origin == ALPM_PKG_FROM_FILE
			? find_archive(handle, pkg->origin_data.file) : NULL;
		if(!pin || (strcmp(pin->repository, "-") != 0 && !handle->trans->live_full_upgrade
				&& !handle->trans->live_component[0])
				|| !(alpm_pkg_get_validation(pkg) & ALPM_PKG_VALIDATION_SIGNATURE)
				|| !safe_field(pin->repository) || !safe_field(pin->filename)
				|| !safe_field(pkg->name) || !safe_field(pkg->version)
				|| fprintf(file, "add\t%s\t%s\t%s\t%s\t%s\t%d\t%jd\n", pin->repository,
					pkg->name, pkg->version, pin->filename, pin->archive,
					affected(pkg) | affected(pkg->oldpkg), (intmax_t)alpm_pkg_get_isize(pkg)) < 0) {
			return -1;
		}
	}
	for(alpm_list_t *i = handle->trans->remove; i; i = i->next) {
		alpm_pkg_t *pkg = i->data;
		if(!safe_field(pkg->name) || !safe_field(pkg->version)
				|| fprintf(file, "remove\t%s\t%s\t%d\n", pkg->name, pkg->version,
					affected(pkg)) < 0) {
			return -1;
		}
	}
	return ferror(file) ? -1 : 0;
}

static int gate(alpm_trans_t *trans, const char *action)
{
	FILE *input = trans->live_input;
	pid_t child;
	int status, result = -1;
	posix_spawn_file_actions_t actions;
	char program[] = GATE;
	char executable[sizeof("/proc/self/fd/2147483647")];
	snprintf(executable, sizeof(executable), "/proc/self/fd/%d", trans->live_gatefd);
	char path[] = "PATH=/usr/bin", lang[] = "LANG=C", locale[] = "LC_ALL=C";
	char *const argv[] = {program, (char *)action, NULL};
	char *const env[] = {path, lang, locale, NULL};
	if(fflush(input) || fseek(input, 0, SEEK_SET) || posix_spawn_file_actions_init(&actions)) {
		return -1;
	}
	if(!posix_spawn_file_actions_adddup2(&actions, fileno(input), STDIN_FILENO)
			&& !posix_spawn(&child, executable, &actions, NULL, argv, env)
			&& TEMP_FAILURE_RETRY(waitpid(child, &status, 0)) == child
			&& WIFEXITED(status) && WEXITSTATUS(status) == 0) {
		result = 0;
	}
	posix_spawn_file_actions_destroy(&actions);
	return result;
}

int SYMEXPORT alpm_enzimos_live_component(alpm_handle_t *handle, const char *name)
{
	if(!handle || !handle->trans || !_alpm_live_enabled(handle) || !safe_field(name)
			|| !name[0] || strlen(name) >= sizeof(handle->trans->live_component)) {
		return -1;
	}
	strcpy(handle->trans->live_component, name);
	return 0;
}

int SYMEXPORT alpm_enzimos_live_review(alpm_handle_t *handle, const char *digest)
{
	if(!handle || !handle->trans || handle->lockfd < 0 || !_alpm_live_enabled(handle)
			|| !digest || strlen(digest) != 64 || strspn(digest, "0123456789abcdef") != 64) {
		return -1;
	}
	memcpy(handle->trans->live_review, digest, 65);
	return 0;
}

static int use_descriptors(alpm_handle_t *handle)
{
	for(alpm_list_t *i = handle->trans->add; i; i = i->next) {
		alpm_pkg_t *pkg = i->data;
		struct pin *pin = find_archive(handle, pkg->origin_data.file);
		struct stat held, named;
		if(!pin || fstat(pin->fd, &held) || lstat(pin->archive, &named)
				|| held.st_dev != named.st_dev || held.st_ino != named.st_ino
				|| named.st_nlink != 1 || named.st_uid != 0 || (named.st_mode & 0777) != 0400) {
			return -1;
		}
		char *descriptor = strdup(pin->descriptor);
		if(!descriptor) {
			return -1;
		}
		free(pkg->origin_data.file);
		pkg->origin_data.file = descriptor;
		/* After admission no mutating hook can redirect the archive pathname. */
		if(unlink(pin->archive) != 0) {
			return -1;
		}
	}
	return 0;
}

int _alpm_live_begin(alpm_handle_t *handle)
{
	alpm_trans_t *trans = handle->trans;
	struct stat executable;
	if(!handle->gpgdir || (strcmp(handle->gpgdir, REAL_KEYRING)
				&& strcmp(handle->gpgdir, "/etc/pacman.d/gnupg"))
			|| (trans->flags & (ALPM_TRANS_FLAG_NODEPS | ALPM_TRANS_FLAG_NODEPVERSION | ALPM_TRANS_FLAG_NOSCRIPTLET
				| ALPM_TRANS_FLAG_DBONLY | ALPM_TRANS_FLAG_NOCONFLICTS | ALPM_TRANS_FLAG_NOHOOKS))) {
		return -1;
	}
	trans->live_gatefd = open(GATE, O_PATH | O_CLOEXEC | O_NOFOLLOW);
	if(trans->live_gatefd < 0 || fstat(trans->live_gatefd, &executable)
			|| !S_ISREG(executable.st_mode) || executable.st_uid || (executable.st_mode & 0022)) {
		_alpm_log(handle, ALPM_LOG_ERROR, "managed gate executable unavailable\n");
		return -1;
	}
	trans->live_input = tmpfile();
	if(!trans->live_input || describe(handle, trans->live_input)) {
		_alpm_log(handle, ALPM_LOG_ERROR, "managed transaction needs a complete, signed upgrade or approved local input\n");
		return -1;
	}
	/* Keep the writer's original module and firmware mounts. The publisher may
	 * retain the running release in the initial namespace before commit. */
	if(unshare(CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)
			|| mount("/boot", "/boot", NULL, MS_BIND, NULL)
			|| mount(NULL, "/boot", NULL, MS_BIND | MS_REMOUNT | MS_RDONLY, NULL)) {
		return -1;
	}
	if(gate(trans, "begin")) {
		return -1;
	}
	if(use_descriptors(handle) || gate(trans, "enter")) {
		return -1;
	}
	trans->live_entered = 1;
	return 0;
}

int _alpm_live_finish(alpm_handle_t *handle, int success)
{
	alpm_trans_t *trans = handle->trans;
	if(!trans->live_entered) {
		return 0;
	}
	trans->live_entered = 0;
	return gate(trans, success && !trans->live_error ? "complete" : "uncertain");
}
