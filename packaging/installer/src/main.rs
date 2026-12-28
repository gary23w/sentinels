//! garrett-installer: one file that installs the Sentinel service, its decision model and the agent.
//!
//! The release build appends a payload to this program (packaging/build-release.py): the service bundle with
//! its installer, the Node.js runtime, the model's files and the agent's bundle. Run, it writes them to a
//! folder of its own under the system's temporary folder, runs the service installer from there (install.sh as
//! root on Linux, garrett-service.ps1 elevated on Windows) with whatever options it was given, and removes the
//! folder again. Nothing is fetched from the network.
//!
//!   sudo ./garrett-sentinels-linux-x86_64 [--port 8443] [--address <name>] [--memory neuron-db] [--model off] [--wizard]
//!   garrett-sentinels-windows.exe install [-Port 8443] [-Address <name>] [-Memory neuron-db] [-Model off] [-Wizard]
//!   ... --remove   or   ... remove        takes everything out again
//!   ... --extract <folder>                only writes the payload's files there, for a look
//!
//! Payload: records of  u32 path length, path (UTF-8, "/" between folders), u32 mode, u64 size, bytes;
//! then a trailer of  u64 offset of the first record, then the 24-byte magic. The trailer ends the file, except
//! in a Windows file signed after packing (packaging/sign-windows.ps1): Authenticode appends its certificate
//! table after the trailer and names where it starts in the program's header, so the trailer ends there.
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{self, Command};

const MAGIC: &[u8; 24] = b"GARRETT-SENTINELS-PAYL01";
const TEMPORARY_ATTEMPTS: usize = 128;

fn fail(message: &str) -> ! {
    eprintln!("{}", message);
    process::exit(1);
}

fn read_u32(bytes: &[u8], at: &mut usize) -> u32 {
    let value = u32::from_le_bytes(bytes[*at..*at + 4].try_into().unwrap());
    *at += 4;
    value
}

fn read_u64(bytes: &[u8], at: &mut usize) -> u64 {
    let value = u64::from_le_bytes(bytes[*at..*at + 8].try_into().unwrap());
    *at += 8;
    value
}

/// Where what was appended to this program ends. A Windows program signed after packing carries its certificate
/// table after the trailer: signtool pads the file to 8 bytes, appends the table, and writes where it starts into
/// the security directory of the program's header (the fifth data directory: a file offset and a size). Anywhere
/// else, and in an unsigned file, the end of the file.
fn appended_end<R: Read + Seek>(file: &mut R, length: u64) -> io::Result<u64> {
    let mut dos = [0u8; 64];
    if length < dos.len() as u64 {
        return Ok(length);
    }
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut dos)?;
    if &dos[..2] != b"MZ" {
        return Ok(length);
    }
    // "PE\0\0", the 20-byte file header, then the optional header: its magic says whether it is PE32 or PE32+,
    // and so how far in the count of data directories and the directories themselves are.
    let mut headers = [0u8; 24 + 112 + 5 * 8];
    let pe = u32::from_le_bytes(dos[60..].try_into().unwrap()) as u64;
    if pe + headers.len() as u64 > length {
        return Ok(length);
    }
    file.seek(SeekFrom::Start(pe))?;
    file.read_exact(&mut headers)?;
    if &headers[..4] != b"PE\0\0" {
        return Ok(length);
    }
    let directories = 24 + match u16::from_le_bytes(headers[24..26].try_into().unwrap()) {
        0x10B => 96,
        0x20B => 112,
        _ => return Ok(length),
    };
    let mut at = directories - 4;
    if read_u32(&headers, &mut at) < 5 {
        return Ok(length);
    }
    at = directories + 4 * 8;
    let (start, size) = (read_u32(&headers, &mut at) as u64, read_u32(&headers, &mut at) as u64);
    if start < 8 || size == 0 || start.saturating_add(size) > length {
        return Ok(length);
    }
    // The padding before the table is not part of what was appended: the trailer's last byte is never zero.
    let mut before = [0u8; 8];
    file.seek(SeekFrom::Start(start - 8))?;
    file.read_exact(&mut before)?;
    Ok(start - before.iter().rev().take(7).take_while(|byte| **byte == 0).count() as u64)
}

/// The payload appended to this program, or None when there is none.
fn payload() -> io::Result<Option<Vec<u8>>> {
    let own = env::current_exe()?;
    let mut file = File::open(&own)?;
    let length = file.metadata()?.len();
    payload_in(&mut file, length)
}

/// The payload in a file of `length` bytes, or None when it carries none.
fn payload_in<R: Read + Seek>(file: &mut R, length: u64) -> io::Result<Option<Vec<u8>>> {
    let end = appended_end(file, length)?;
    if end < 32 {
        return Ok(None);
    }
    let mut trailer = [0u8; 32];
    file.seek(SeekFrom::Start(end - 32))?;
    file.read_exact(&mut trailer)?;
    if &trailer[8..] != MAGIC {
        return Ok(None);
    }
    let start = u64::from_le_bytes(trailer[..8].try_into().unwrap());
    if start >= end - 32 {
        fail("The installer's payload is damaged.");
    }
    let mut bytes = vec![0u8; (end - 32 - start) as usize];
    file.seek(SeekFrom::Start(start))?;
    file.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}

/// Writes every record of the payload under `into`. Paths stay inside it: no "..", no absolute paths.
fn extract(bytes: &[u8], into: &Path) -> io::Result<()> {
    let mut at = 0;
    while at < bytes.len() {
        let path_length = read_u32(bytes, &mut at) as usize;
        let path = std::str::from_utf8(&bytes[at..at + path_length]).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "a payload path is not UTF-8"))?;
        at += path_length;
        let mode = read_u32(bytes, &mut at);
        let size = read_u64(bytes, &mut at) as usize;
        if path.is_empty() || path.starts_with('/') || path.contains('\\') || path.split('/').any(|part| part.is_empty() || part == "." || part == "..") || path.contains(':') {
            fail("The installer's payload names a file outside its folder.");
        }
        let target = into.join(path.replace('/', std::path::MAIN_SEPARATOR_STR));
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = OpenOptions::new().write(true).create(true).truncate(true).open(&target)?;
        out.write_all(&bytes[at..at + size])?;
        at += size;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(mode & 0o777))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
    }
    Ok(())
}

/// The base must already be trusted. Public PID/counter names are collision labels,
/// not secrets: exclusive creation establishes ownership without reusing any path.
fn private_temporary_folder(base: &Path) -> io::Result<PathBuf> {
    for attempt in 0..TEMPORARY_ATTEMPTS {
        let folder = base.join(format!("garrett-sentinels-{}-{}", process::id(), attempt));
        #[cfg(unix)]
        let mut builder = fs::DirBuilder::new();
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(&folder) {
            Ok(()) => return Ok(folder),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "Every temporary directory candidate already exists."))
}

#[cfg(unix)]
fn trusted_temp_component(owner: u32, mode: u32, directory: bool) -> bool {
    directory && owner == 0 && (mode & 0o022 == 0 || mode & 0o1000 != 0)
}

#[cfg(unix)]
fn trusted_unix_temp_base(base: &Path) -> io::Result<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    // Resolve macOS's /tmp -> /private/tmp alias before checking the actual hierarchy.
    let resolved = fs::canonicalize(base)?;
    for component in resolved.ancestors() {
        let metadata = fs::symlink_metadata(component)?;
        if !trusted_temp_component(metadata.uid(), metadata.mode(), metadata.is_dir()) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "The system temporary directory hierarchy is not root-controlled."));
        }
    }
    Ok(resolved)
}

fn temporary_folder() -> io::Result<PathBuf> {
    // Preserve a configured temporary volume only when its canonical hierarchy is
    // trusted. Root-owned sticky system temp directories protect our new child too.
    #[cfg(unix)]
    let base = trusted_unix_temp_base(&env::temp_dir())?;
    // Windows inherits the OS-selected temporary base's ACLs. Exclusive creation
    // does not authenticate an arbitrary parent directory or establish a UAC boundary.
    #[cfg(not(unix))]
    let base = env::temp_dir();
    private_temporary_folder(&base)
}

#[cfg(unix)]
fn run_installer(folder: &Path, arguments: &[String]) -> io::Result<i32> {
    let root = Command::new("id").arg("-u").output().map(|out| String::from_utf8_lossy(&out.stdout).trim() == "0").unwrap_or(false);
    if !root {
        fail("Run this as root (put sudo before it).");
    }
    let script = folder.join("garrett-service").join("install.sh");
    let status = Command::new("sh").arg(&script).args(arguments).status()?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(windows)]
fn run_installer(folder: &Path, arguments: &[String]) -> io::Result<i32> {
    let script = folder.join("garrett-service").join("garrett-service.ps1");
    let status = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&script)
        .args(arguments)
        .status()?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(windows)]
fn elevated() -> bool {
    // "net session" answers only to an administrator.
    Command::new("net.exe").arg("session").output().map(|out| out.status.success()).unwrap_or(false)
}

#[cfg(windows)]
fn relaunch_elevated(arguments: &[String]) -> ! {
    let own = env::current_exe().unwrap_or_else(|_| fail("This program cannot find itself."));
    let quoted: Vec<String> = arguments.iter().map(|argument| format!("'{}'", argument.replace('\'', "''"))).collect();
    let list = if quoted.is_empty() { String::new() } else { format!(" -ArgumentList {}", quoted.join(",")) };
    let command = format!("Start-Process -FilePath '{}'{} -Verb RunAs -Wait", own.display().to_string().replace('\'', "''"), list);
    let status = Command::new("powershell.exe").args(["-NoProfile", "-Command", &command]).status();
    process::exit(match status {
        Ok(status) if status.success() => 0,
        _ => {
            eprintln!("Windows did not allow the installer to run as an administrator.");
            1
        }
    });
}

fn main() {
    let arguments: Vec<String> = env::args().skip(1).collect();
    if arguments.iter().any(|argument| argument == "--version" || argument == "version") {
        println!("garrett-installer {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let bytes = match payload() {
        Ok(Some(bytes)) => bytes,
        Ok(None) => fail("This program carries no payload. The release build appends the service, the model and the agent to it; see packaging/build-release.py."),
        Err(error) => fail(&format!("The installer could not read itself: {}", error)),
    };
    if arguments.first().map(String::as_str) == Some("--extract") {
        let into = PathBuf::from(arguments.get(1).unwrap_or_else(|| fail("--extract needs a folder to write into.")));
        fs::create_dir_all(&into).and_then(|_| extract(&bytes, &into)).unwrap_or_else(|error| fail(&format!("The payload could not be written: {}", error)));
        println!("The payload was written to {}", into.display());
        return;
    }
    #[cfg(windows)]
    if !elevated() {
        relaunch_elevated(&arguments);
    }
    let folder = temporary_folder().unwrap_or_else(|error| fail(&format!("No temporary folder could be made: {}", error)));
    let code = match extract(&bytes, &folder).and_then(|_| run_installer(&folder, &arguments)) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("The installer could not run: {}", error);
            1
        }
    };
    let _ = fs::remove_dir_all(&folder);
    #[cfg(windows)]
    if arguments.is_empty() {
        // Double-clicked: the window closes when this returns, so let the result be read first.
        print!("Press Enter to close this window.");
        let _ = io::stdout().flush();
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
    }
    process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct TestFolder(PathBuf);
    impl TestFolder {
        fn new() -> Self {
            // macOS gives each user a temporary folder of their own, which the installer refuses. The tests then
            // use /var/tmp, the shared one that belongs to the system.
            #[cfg(unix)]
            let base = trusted_unix_temp_base(&env::temp_dir()).or_else(|_| trusted_unix_temp_base(Path::new("/var/tmp"))).expect("a system temporary directory");
            #[cfg(not(unix))]
            let base = env::temp_dir();
            Self(private_temporary_folder(&base).expect("allocate exclusive test directory"))
        }
    }
    impl Drop for TestFolder {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("remove only the test's own directory");
        }
    }

    #[test]
    fn existing_directories_and_their_files_are_never_reused_or_removed() {
        let base = TestFolder::new();
        let first = private_temporary_folder(&base.0).unwrap();
        fs::write(first.join("keep"), b"existing contents").unwrap();
        let second = private_temporary_folder(&base.0).unwrap();
        assert_ne!(first, second);
        assert_eq!(fs::read(first.join("keep")).unwrap(), b"existing contents");
    }

    #[test]
    fn existing_files_are_preserved_as_collisions() {
        let base = TestFolder::new();
        let first = private_temporary_folder(&base.0).unwrap();
        fs::remove_dir(&first).unwrap();
        fs::write(&first, b"not a directory").unwrap();
        let second = private_temporary_folder(&base.0).unwrap();
        assert_ne!(first, second);
        assert_eq!(fs::read(first).unwrap(), b"not a directory");
    }

    #[cfg(unix)]
    #[test]
    fn existing_symlinks_and_their_targets_are_left_alone() {
        use std::os::unix::fs::symlink;
        let base = TestFolder::new();
        let first = private_temporary_folder(&base.0).unwrap();
        fs::remove_dir(&first).unwrap();
        let target = base.0.join("symlink-target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("keep"), b"target contents").unwrap();
        symlink(&target, &first).unwrap();
        let second = private_temporary_folder(&base.0).unwrap();
        assert_ne!(first, second);
        assert!(fs::symlink_metadata(first).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(target.join("keep")).unwrap(), b"target contents");
    }

    #[test]
    fn collision_exhaustion_is_bounded_and_preserves_every_existing_path() {
        let base = TestFolder::new();
        let mut existing = Vec::new();
        for _ in 0..TEMPORARY_ATTEMPTS {
            let path = private_temporary_folder(&base.0).unwrap();
            fs::write(path.join("keep"), b"preserve").unwrap();
            existing.push(path);
        }
        assert_eq!(private_temporary_folder(&base.0).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        for path in existing {
            assert_eq!(fs::read(path.join("keep")).unwrap(), b"preserve");
        }
    }

    #[cfg(unix)]
    #[test]
    fn collision_exhaustion_preserves_symlinks_and_files_too() {
        use std::os::unix::fs::symlink;
        let base = TestFolder::new();
        let target = base.0.join("target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("keep"), b"target contents").unwrap();
        let mut existing = Vec::new();
        for index in 0..TEMPORARY_ATTEMPTS {
            let path = private_temporary_folder(&base.0).unwrap();
            fs::remove_dir(&path).unwrap();
            if index % 2 == 0 { symlink(&target, &path).unwrap(); }
            else { fs::write(&path, b"existing file").unwrap(); }
            existing.push(path);
        }
        assert_eq!(private_temporary_folder(&base.0).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        for (index, path) in existing.into_iter().enumerate() {
            if index % 2 == 0 { assert_eq!(fs::read_link(path).unwrap(), target); }
            else { assert_eq!(fs::read(path).unwrap(), b"existing file"); }
        }
        assert_eq!(fs::read(target.join("keep")).unwrap(), b"target contents");
    }

    #[test]
    fn concurrent_allocations_get_distinct_new_directories() {
        use std::collections::BTreeSet;
        use std::sync::{Arc, Barrier};
        let base = TestFolder::new();
        let barrier = Arc::new(Barrier::new(8));
        let threads: Vec<_> = (0..8).map(|_| {
            let path = base.0.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || { barrier.wait(); private_temporary_folder(&path).unwrap() })
        }).collect();
        let paths: BTreeSet<_> = threads.into_iter().map(|thread| thread.join().unwrap()).collect();
        assert_eq!(paths.len(), 8);
        assert!(paths.iter().all(|path| path.is_dir()));
    }

    #[test]
    fn non_collision_errors_are_returned_without_creating_the_base() {
        let base = TestFolder::new();
        let absent = base.0.join("not-created");
        assert_eq!(private_temporary_folder(&absent).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(!absent.exists());
    }

    #[cfg(unix)]
    #[test]
    fn writable_or_foreign_temporary_ancestors_are_refused() {
        assert!(trusted_temp_component(0, 0o755, true));
        assert!(trusted_temp_component(0, 0o1777, true));
        assert!(!trusted_temp_component(0, 0o777, true));
        assert!(!trusted_temp_component(0, 0o775, true));
        assert!(!trusted_temp_component(1000, 0o700, true));
        assert!(!trusted_temp_component(1000, 0o1777, true));
        assert!(!trusted_temp_component(0, 0o1777, false));
        let base = TestFolder::new();
        use std::os::unix::fs::PermissionsExt;
        let unsafe_child = base.0.join("unsafe");
        fs::create_dir(&unsafe_child).unwrap();
        fs::set_permissions(&unsafe_child, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(trusted_unix_temp_base(&unsafe_child).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn new_unix_directory_is_private_with_a_permissive_umask() {
        if env::var_os("GARRETT_TEMP_MODE_CHILD").is_none() {
            let output = Command::new("/bin/sh").args(["-c", "umask 000; exec \"$@\"", "garrett-mode-test"])
                .arg(env::current_exe().unwrap()).args(["--exact", "tests::new_unix_directory_is_private_with_a_permissive_umask", "--test-threads=1"])
                .env("GARRETT_TEMP_MODE_CHILD", "1").output().unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let folder = TestFolder::new();
        assert_eq!(fs::metadata(&folder.0).unwrap().permissions().mode() & 0o777, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn unix_production_allocation_uses_a_trusted_configured_tmpdir() {
        if env::var_os("GARRETT_TEMP_BASE_CHILD").is_none() {
            let base = TestFolder::new();
            // Nonroot test runners cannot make a root-owned fixture. /var/tmp is
            // the other standard root-owned sticky temporary base on Linux/macOS.
            let configured = if trusted_unix_temp_base(&base.0).is_ok() { base.0.clone() }
                else { trusted_unix_temp_base(Path::new("/var/tmp")).unwrap() };
            let expected = fs::canonicalize(&configured).unwrap();
            let output = Command::new(env::current_exe().unwrap()).args(["--exact", "tests::unix_production_allocation_uses_a_trusted_configured_tmpdir", "--test-threads=1"])
                .env("GARRETT_TEMP_BASE_CHILD", "1").env("TMPDIR", configured).env("GARRETT_EXPECTED_TEMP_BASE", expected).output().unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            return;
        }
        let folder = TestFolder(temporary_folder().unwrap());
        assert_eq!(folder.0.parent().unwrap(), PathBuf::from(env::var_os("GARRETT_EXPECTED_TEMP_BASE").unwrap()));
    }

    #[cfg(unix)]
    #[test]
    fn unix_production_allocation_rejects_an_untrusted_tmpdir() {
        if env::var_os("GARRETT_UNTRUSTED_TEMP_CHILD").is_none() {
            use std::os::unix::fs::PermissionsExt;
            let base = TestFolder::new();
            let untrusted = base.0.join("untrusted");
            fs::create_dir(&untrusted).unwrap();
            fs::set_permissions(&untrusted, fs::Permissions::from_mode(0o777)).unwrap();
            let output = Command::new(env::current_exe().unwrap()).args(["--exact", "tests::unix_production_allocation_rejects_an_untrusted_tmpdir", "--test-threads=1"])
                .env("GARRETT_UNTRUSTED_TEMP_CHILD", "1").env("TMPDIR", &untrusted).output().unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(fs::read_dir(untrusted).unwrap().count(), 0);
            return;
        }
        assert_eq!(temporary_folder().unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    /// A file shaped like the Windows stub: a DOS header pointing at a PE32+ header, whose fifth data directory
    /// names the certificate table as a file offset and a size, in the 512 bytes a program's headers take.
    fn windows_stub(certificate_table: Option<(u32, u32)>) -> Vec<u8> {
        let mut bytes = vec![0u8; 512];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[84..86].copy_from_slice(&240u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x20Bu16.to_le_bytes());
        bytes[196..200].copy_from_slice(&16u32.to_le_bytes());
        if let Some((start, size)) = certificate_table {
            bytes[232..236].copy_from_slice(&start.to_le_bytes());
            bytes[236..240].copy_from_slice(&size.to_le_bytes());
        }
        bytes
    }

    /// Records as packaging/build-release.py packs them.
    fn records(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (path, data) in files {
            out.extend_from_slice(&(path.len() as u32).to_le_bytes());
            out.extend_from_slice(path.as_bytes());
            out.extend_from_slice(&0o644u32.to_le_bytes());
            out.extend_from_slice(&(data.len() as u64).to_le_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    /// The stub, the payload, then the trailer, as packaging/build-release.py writes them.
    fn packed(stub: Vec<u8>, payload: &[u8]) -> Vec<u8> {
        let mut file = stub;
        let start = file.len() as u64;
        file.extend_from_slice(payload);
        file.extend_from_slice(&start.to_le_bytes());
        file.extend_from_slice(MAGIC);
        file
    }

    fn found_in(file: &[u8]) -> Option<Vec<u8>> {
        payload_in(&mut Cursor::new(file), file.len() as u64).unwrap()
    }

    #[test]
    fn the_payload_ends_an_unsigned_file() {
        let payload = records(&[("garrett-service/LICENSE", b"MIT"), ("garrett-service/agent/garrett.exe", b"MZ agent")]);
        assert_eq!(found_in(&packed(windows_stub(None), &payload)), Some(payload.clone()));
        let mut linux_stub = b"\x7fELF".to_vec();
        linux_stub.resize(512, 0);
        assert_eq!(found_in(&packed(linux_stub, &payload)), Some(payload));
        assert_eq!(found_in(&windows_stub(None)), None);
    }

    #[test]
    fn the_payload_ends_where_the_certificate_table_starts() {
        let table = b"a certificate table, as signtool appends it";
        for (agent, padding) in [(&b"MZ agent"[..], 5), (b"MZ agent long", 0)] {
            let payload = records(&[("garrett-service/LICENSE", b"MIT"), ("garrett-service/agent/garrett.exe", agent)]);
            let unsigned = packed(windows_stub(None), &payload);
            // signtool pads the file to 8 bytes, appends the table, and names it in the header, in place.
            assert_eq!((8 - unsigned.len() % 8) % 8, padding);
            let start = (unsigned.len() + padding) as u32;
            let mut signed = packed(windows_stub(Some((start, table.len() as u32))), &payload);
            signed.resize(start as usize, 0);
            signed.extend_from_slice(table);
            assert_eq!(found_in(&signed), Some(payload.clone()), "with {} bytes of padding", padding);
            let temporary = TestFolder::new();
            let into = temporary.0.join(format!("extract-{}", padding));
            fs::create_dir(&into).unwrap();
            extract(&found_in(&signed).unwrap(), &into).unwrap();
            assert_eq!(fs::read(into.join("garrett-service").join("LICENSE")).unwrap(), b"MIT");
            assert_eq!(fs::read(into.join("garrett-service").join("agent").join("garrett.exe")).unwrap(), agent);
        }
    }
}
