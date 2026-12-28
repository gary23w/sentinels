//! The extra immunity for browsers and core services belongs to installed identities, never a process title.

use std::path::{Component, Path};

pub(crate) fn installed(value: &str) -> bool {
    let path = Path::new(value);
    if !path.is_absolute() || path.components().any(|part| matches!(part, Component::ParentDir | Component::CurDir)) {
        return false;
    }
    installed_path(path)
}

#[cfg(unix)]
fn installed_path(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // Check the logical path as well as the resolved one: a user-owned link to a genuine program is not an identity.
    if !["/usr", "/bin", "/sbin", "/System", "/Applications", "/opt"].iter().any(|root| path.starts_with(root)) {
        return false;
    }
    let Ok(resolved) = path.canonicalize() else { return false };
    if !resolved.is_file() { return false; }
    for component in path.ancestors().chain(resolved.ancestors()) {
        let Ok(meta) = std::fs::symlink_metadata(component) else { return false };
        if meta.uid() != 0 { return false; }
        #[cfg(target_os = "macos")]
        if safe_extended_acl(component) != Some(true) { return false; }
        // A root-owned /bin -> /usr/bin link is normal. Symlink mode bits are not access controls.
        if !meta.file_type().is_symlink() {
            // The OS admin group is trusted administrative authority on macOS, as Administrators is on Windows.
            // This never extends to everyone, an ordinary group, or a user-owned executable.
            let administrator_group = cfg!(target_os = "macos") && meta.gid() == 80;
            if meta.mode() & 0o002 != 0 || meta.mode() & 0o020 != 0 && !administrator_group { return false; }
        }
    }
    true
}

#[cfg(target_os = "macos")]
fn safe_extended_acl(path: &Path) -> Option<bool> {
    use std::os::unix::ffi::OsStrExt;
    unsafe extern "C" {
        fn acl_get_file(path: *const libc::c_char, kind: libc::c_int) -> *mut libc::c_void;
        fn acl_get_entry(acl: *mut libc::c_void, selector: libc::c_int, entry: *mut *mut libc::c_void) -> libc::c_int;
        fn acl_get_tag_type(entry: *mut libc::c_void, tag: *mut libc::c_int) -> libc::c_int;
        fn acl_valid(acl: *mut libc::c_void) -> libc::c_int;
        fn acl_free(value: *mut libc::c_void) -> libc::c_int;
    }
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let acl = unsafe { acl_get_file(path.as_ptr(), 0x100) }; // ACL_TYPE_EXTENDED
    if acl.is_null() { return None; }
    // Darwin returns 0 for an entry, -1/EINVAL at the end, and uses -1 for ACL_NEXT_ENTRY.
    // Apple Libc include/sys/acl.h and posix1e/acl_entry.c define this ABI (unlike Linux's iterator).
    let valid = unsafe { acl_valid(acl) } == 0;
    let mut safe = None;
    let mut selector = 0; // ACL_FIRST_ENTRY
    for _ in 0..1024 {
        if !valid { break; }
        let mut entry = std::ptr::null_mut();
        let result = unsafe { acl_get_entry(acl, selector, &mut entry) };
        if result == -1 && entry.is_null() && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
            safe = Some(true); break; // valid ACL, verified selector, bounded iteration: no more entries
        }
        if result != 0 || entry.is_null() { break; }
        let mut tag = 0;
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 { break; }
        if tag == 1 { safe = Some(false); break; } // an observed allow grant is not unknown authority
        if tag != 2 { break; } // ACL_EXTENDED_DENY; an unsupported tag remains unknown
        selector = -1; // ACL_NEXT_ENTRY
    }
    unsafe { acl_free(acl) };
    // Denials add no write authority. Unverified grants receive normal case handling.
    safe
}

#[cfg(unix)]
pub(crate) fn core_image(value: &str) -> Option<bool> {
    use std::os::unix::fs::MetadataExt;
    let path = Path::new(value);
    if !path.is_absolute() || !["/usr/bin", "/usr/sbin", "/usr/lib", "/usr/libexec", "/bin", "/sbin", "/System"].iter().any(|root| path.starts_with(root)) {
        return Some(false);
    }
    let resolved = path.canonicalize().ok()?;
    let meta = std::fs::metadata(&resolved).ok()?;
    #[cfg(target_os = "macos")]
    match safe_extended_acl(&resolved)? { true => {}, false => return Some(false) }
    Some(meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0)
}

#[cfg(windows)]
pub(crate) fn core_image(value: &str) -> Option<bool> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use std::sync::OnceLock;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{SHGetKnownFolderPath, FOLDERID_Windows};
    static WINDOWS: OnceLock<Option<PathBuf>> = OnceLock::new();
    let root = WINDOWS.get_or_init(|| {
        let mut raw = std::ptr::null_mut();
        if unsafe { SHGetKnownFolderPath(&FOLDERID_Windows, 0, std::ptr::null_mut(), &mut raw) } < 0 || raw.is_null() { return None; }
        let length = (0..32768).find(|index| unsafe { *raw.add(*index) } == 0);
        let result = length.map(|length| PathBuf::from(OsString::from_wide(unsafe { std::slice::from_raw_parts(raw, length) })));
        unsafe { CoTaskMemFree(raw.cast()) };
        result.and_then(|root| root.canonicalize().ok())
    }).as_ref()?;
    let path = Path::new(value).canonicalize().ok()?;
    let parent = path.parent()?;
    let same = |other: &Path| parent.to_string_lossy().eq_ignore_ascii_case(&other.to_string_lossy());
    let name = path.file_name()?.to_string_lossy();
    if !same(&root.join("System32")) && !same(&root.join("SysWOW64")) && !(same(root) && name.eq_ignore_ascii_case("explorer.exe")) { return Some(false); }
    // This fallback authenticates the image itself, independently of app-installation ancestry. Unreadable
    // file identity withholds effects; it never authorizes a stop of an OS-core candidate.
    crate::windows_acl::program_path_identity(&path).ok()
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn core_image(_value: &str) -> Option<bool> { None }

#[cfg(windows)]
fn installed_path(path: &Path) -> bool {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::PathBuf;
    use std::sync::OnceLock;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{SHGetKnownFolderPath, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_Windows};

    static ROOTS: OnceLock<Vec<PathBuf>> = OnceLock::new();
    let roots = ROOTS.get_or_init(|| [FOLDERID_Windows, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86].iter().filter_map(|id| {
        let mut raw = std::ptr::null_mut();
        if unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut raw) } < 0 || raw.is_null() { return None; }
        let length = (0..32768).find(|index| unsafe { *raw.add(*index) } == 0);
        let result = length.map(|length| PathBuf::from(OsString::from_wide(unsafe { std::slice::from_raw_parts(raw, length) })));
        unsafe { CoTaskMemFree(raw.cast()) };
        result.and_then(|root| root.canonicalize().ok())
    }).collect());
    let Ok(resolved) = path.canonicalize() else { return false };
    if !resolved.is_file() { return false; }
    let lower = resolved.to_string_lossy().to_lowercase();
    let under_root = roots.iter().any(|root| {
        let root = root.to_string_lossy().trim_end_matches('\\').to_lowercase();
        lower.starts_with(&(root + "\\"))
    });
    under_root && path.ancestors().chain(resolved.ancestors()).all(|part| crate::windows_acl::trusted_program_path(part).is_ok())
}

#[cfg(not(any(unix, windows)))]
fn installed_path(_path: &Path) -> bool { false }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_in_user_folders_never_establish_an_installed_identity() {
        for path in ["/tmp/firefox", "/home/sam/bin/sshd", "/home/sam/.cache/systemd", "firefox", "C:\\Users\\sam\\Downloads\\chrome.exe"] {
            assert!(!installed(path), "{path}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn an_actual_windows_system_executable_has_a_trusted_file_owner_and_acl() {
        let program = crate::windows_system::executable("cmd.exe").unwrap();
        // The machine's ancestor ACLs may have been deliberately changed; never assume they are immutable.
        crate::windows_acl::trusted_program_path(&program).unwrap();
        assert_eq!(core_image(&program.to_string_lossy()), Some(true));
    }

    #[cfg(unix)]
    #[test]
    fn root_owned_system_symlinks_keep_their_installed_identity() {
        if unsafe { libc::geteuid() } == 0 {
            assert!(installed("/bin/sh"));
        }
    }
}
