// SPDX-License-Identifier: MIT
use std::ffi::{c_char, c_int, c_uint, c_void};

#[repr(C)]
pub(super) struct Handle {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct Db {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct Pkg {
    _private: [u8; 0],
}

#[repr(C)]
pub(super) struct List {
    pub(super) data: *mut Pkg,
    pub(super) prev: *mut List,
    pub(super) next: *mut List,
}

#[repr(C)]
pub(super) struct Dependency {
    pub(super) name: *const c_char,
}

#[repr(C)]
pub(super) struct Missing {
    pub(super) target: *const c_char,
    pub(super) dependency: *const Dependency,
    pub(super) causing: *const c_char,
}

#[repr(C)]
pub(super) struct FileConflict {
    pub(super) target: *mut c_char,
    pub(super) kind: c_uint,
    pub(super) file: *mut c_char,
    pub(super) owner: *mut c_char,
}

#[repr(C)]
pub(super) struct Question {
    pub(super) kind: c_uint,
    pub(super) answer: c_int,
}

/// The question whether to import a missing key.
#[repr(C)]
pub(super) struct KeyQuestion {
    pub(super) question: Question,
    pub(super) uid: *const c_char,
    pub(super) fingerprint: *const c_char,
}

pub(super) const REPLACE_PKG: c_uint = 1 << 1;
pub(super) const CONFLICT_PKG: c_uint = 1 << 2;
pub(super) const CORRUPTED_PKG: c_uint = 1 << 3;
pub(super) const SELECT_PROVIDER: c_uint = 1 << 5;
pub(super) const IMPORT_KEY: c_uint = 1 << 6;
pub(super) const FILECONFLICT_TARGET: c_uint = 1;
pub(super) const LOG_ERROR: c_uint = 1;
pub(super) const SIG_PACKAGE: c_int = 1;
pub(super) const SIG_DATABASE: c_int = 1 << 10;
pub(super) const SIG_DATABASE_OPTIONAL: c_int = 1 << 11;
pub(super) const RECURSE: c_int = 1 << 5;
pub(super) const DOWNLOAD_ONLY: c_int = 1 << 9;

#[link(name = "alpm")]
unsafe extern "C" {
    pub(super) fn alpm_initialize(
        root: *const c_char,
        dbpath: *const c_char,
        error: *mut c_uint,
    ) -> *mut Handle;
    pub(super) fn alpm_release(handle: *mut Handle) -> c_int;
    pub(super) fn alpm_errno(handle: *mut Handle) -> c_uint;
    pub(super) fn alpm_strerror(error: c_uint) -> *const c_char;
    pub(super) fn alpm_register_syncdb(
        handle: *mut Handle,
        name: *const c_char,
        siglevel: c_int,
    ) -> *mut Db;
    pub(super) fn alpm_db_add_server(db: *mut Db, url: *const c_char) -> c_int;
    pub(super) fn alpm_db_add_cache_server(db: *mut Db, url: *const c_char) -> c_int;
    pub(super) fn alpm_get_localdb(handle: *mut Handle) -> *mut Db;
    pub(super) fn alpm_get_syncdbs(handle: *mut Handle) -> *mut List;
    pub(super) fn alpm_remove_pkg(handle: *mut Handle, package: *mut Pkg) -> c_int;
    pub(super) fn alpm_db_get_pkg(db: *mut Db, name: *const c_char) -> *mut Pkg;
    pub(super) fn alpm_add_pkg(handle: *mut Handle, package: *mut Pkg) -> c_int;
    pub(super) fn alpm_option_add_overwrite_file(handle: *mut Handle, glob: *const c_char)
    -> c_int;
    pub(super) fn alpm_db_get_pkgcache(db: *mut Db) -> *mut List;
    pub(super) fn alpm_pkg_should_ignore(handle: *mut Handle, pkg: *mut Pkg) -> c_int;
    pub(super) fn alpm_db_get_name(db: *const Db) -> *const c_char;
    pub(super) fn alpm_option_add_architecture(handle: *mut Handle, value: *const c_char) -> c_int;
    pub(super) fn alpm_option_add_cachedir(handle: *mut Handle, value: *const c_char) -> c_int;
    pub(super) fn alpm_option_add_hookdir(handle: *mut Handle, value: *const c_char) -> c_int;
    pub(super) fn alpm_option_add_ignorepkg(handle: *mut Handle, value: *const c_char) -> c_int;
    pub(super) fn alpm_option_add_ignoregroup(handle: *mut Handle, value: *const c_char) -> c_int;
    pub(super) fn alpm_option_remove_ignorepkg(handle: *mut Handle, value: *const c_char) -> c_int;
    pub(super) fn alpm_option_remove_ignoregroup(
        handle: *mut Handle,
        value: *const c_char,
    ) -> c_int;
    pub(super) fn alpm_option_set_usesyslog(handle: *mut Handle, value: c_int) -> c_int;
    pub(super) fn alpm_option_add_noextract(handle: *mut Handle, value: *const c_char) -> c_int;
    pub(super) fn alpm_option_add_noupgrade(handle: *mut Handle, value: *const c_char) -> c_int;
    pub(super) fn alpm_option_set_gpgdir(handle: *mut Handle, value: *const c_char) -> c_int;
    pub(super) fn alpm_option_set_logfile(handle: *mut Handle, value: *const c_char) -> c_int;
    pub(super) fn alpm_option_set_sandboxuser(handle: *mut Handle, value: *const c_char) -> c_int;
    pub(super) fn alpm_option_set_checkspace(handle: *mut Handle, value: c_int) -> c_int;
    pub(super) fn alpm_option_set_parallel_downloads(handle: *mut Handle, value: c_uint) -> c_int;
    pub(super) fn alpm_option_set_disable_dl_timeout(handle: *mut Handle, value: u16) -> c_int;
    pub(super) fn alpm_option_set_disable_sandbox_filesystem(
        handle: *mut Handle,
        value: u16,
    ) -> c_int;
    pub(super) fn alpm_option_set_disable_sandbox_syscalls(
        handle: *mut Handle,
        value: u16,
    ) -> c_int;
    pub(super) fn alpm_option_set_questioncb(
        handle: *mut Handle,
        callback: unsafe extern "C" fn(*mut c_void, *mut Question),
        context: *mut c_void,
    ) -> c_int;
    pub(super) fn alpm_option_set_logcb(
        handle: *mut Handle,
        callback: unsafe extern "C" fn(*mut c_void, c_uint, *const c_char, *mut c_void),
        context: *mut c_void,
    ) -> c_int;
    pub(super) fn alpm_trans_init(handle: *mut Handle, flags: c_int) -> c_int;
    pub(super) fn alpm_sync_sysupgrade(handle: *mut Handle, downgrade: c_int) -> c_int;
    pub(super) fn alpm_trans_prepare(handle: *mut Handle, diagnostics: *mut *mut List) -> c_int;
    pub(super) fn alpm_trans_get_add(handle: *mut Handle) -> *mut List;
    pub(super) fn alpm_trans_get_remove(handle: *mut Handle) -> *mut List;
    pub(super) fn alpm_trans_commit(handle: *mut Handle, diagnostics: *mut *mut List) -> c_int;
    pub(super) fn alpm_trans_release(handle: *mut Handle) -> c_int;
    pub(super) fn alpm_pkg_get_replaces(pkg: *mut Pkg) -> *mut List;
    pub(super) fn alpm_pkg_get_filename(pkg: *mut Pkg) -> *const c_char;
    pub(super) fn alpm_pkg_get_db(pkg: *mut Pkg) -> *mut Db;
    pub(super) fn alpm_pkg_get_name(pkg: *mut Pkg) -> *const c_char;
    pub(super) fn alpm_pkg_vercmp(left: *const c_char, right: *const c_char) -> c_int;
    pub(super) fn alpm_pkg_get_version(pkg: *mut Pkg) -> *const c_char;
    pub(super) fn alpm_pkg_get_sha256sum(pkg: *mut Pkg) -> *const c_char;
    pub(super) fn alpm_pkg_download_size(pkg: *mut Pkg) -> i64;
    pub(super) fn alpm_pkg_get_isize(pkg: *mut Pkg) -> i64;
}

unsafe extern "C" {
    // The supported Linux x86-64 ABI passes va_list as a pointer after array decay.
    pub(super) fn vsnprintf(
        dst: *mut c_char,
        size: usize,
        format: *const c_char,
        args: *mut c_void,
    ) -> c_int;
}
