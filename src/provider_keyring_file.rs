//! Explicit, bounded keyring file loading. The opened descriptor, not a
//! path re-opened after validation, supplies the parsed configuration.

use crate::provider_credentials::{ProviderCredentialError, ProviderKeyring};
use std::{fmt, path::Path};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKeyringFileError {
    InvalidPath,
    UnsupportedPlatform,
    OpenFailed,
    UntrustedDirectory,
    NotRegularFile,
    UntrustedOwner,
    InsecurePermissions,
    MultipleLinks,
    TooLarge,
    ReadFailed,
    ChangedDuringRead,
    InvalidConfig(ProviderCredentialError),
}

impl fmt::Display for ProviderKeyringFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ProviderKeyringFileError::*;
        match self {
            InvalidConfig(error) => write!(f, "Provider keyring configuration rejected: {error}"),
            other => f.write_str(match other {
                InvalidPath => {
                    "Provider keyring requires an absolute file path without parent traversal"
                }
                UnsupportedPlatform => {
                    "Provider keyring file loading is not supported on this platform"
                }
                OpenFailed => "Could not open provider keyring file or directory",
                UntrustedDirectory => {
                    "Provider keyring directory ownership or permissions are unsafe"
                }
                NotRegularFile => "Provider keyring must be a regular file",
                UntrustedOwner => "Provider keyring file owner is not trusted",
                InsecurePermissions => "Provider keyring file must have mode 0400 or 0600",
                MultipleLinks => "Provider keyring file must have exactly one hard link",
                TooLarge => "Provider keyring file exceeds size limit",
                ReadFailed => "Could not read provider keyring file",
                ChangedDuringRead => "Provider keyring file changed during reading",
                InvalidConfig(_) => unreachable!(),
            }),
        }
    }
}

impl std::error::Error for ProviderKeyringFileError {}

/// Absence is an explicit compatibility state. An empty, invalid, unreadable,
/// or unsafe configured path is never interpreted as absence.
pub fn load_optional_provider_keyring(
    path: Option<&Path>,
) -> Result<Option<ProviderKeyring>, ProviderKeyringFileError> {
    path.map(load_provider_keyring).transpose()
}

#[cfg(not(unix))]
pub fn load_provider_keyring(_: &Path) -> Result<ProviderKeyring, ProviderKeyringFileError> {
    Err(ProviderKeyringFileError::UnsupportedPlatform)
}

#[cfg(unix)]
mod unix {
    use super::*;
    use crate::provider_credentials::MAX_CONFIG_BYTES;
    use std::{
        ffi::{CStr, CString, OsStr},
        fs::{File, Metadata, OpenOptions},
        io::Read,
        mem::MaybeUninit,
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::{
                ffi::OsStrExt,
                fs::{MetadataExt, OpenOptionsExt},
            },
        },
        path::Component,
    };

    fn trusted_owner(uid: u32, effective_uid: u32) -> bool {
        uid == 0 || uid == effective_uid
    }

    fn validate_directory(file: &File, effective_uid: u32) -> Result<(), ProviderKeyringFileError> {
        let meta = file
            .metadata()
            .map_err(|_| ProviderKeyringFileError::OpenFailed)?;
        // A root-owned sticky shared directory (e.g. /tmp) cannot have an
        // unprivileged user replace a trusted-owner entry. Every subsequent
        // directory and the final file are independently checked.
        let root_owned_sticky = meta.uid() == 0 && meta.mode() & 0o1000 != 0;
        if !meta.is_dir()
            || !trusted_owner(meta.uid(), effective_uid)
            || (meta.mode() & 0o022 != 0 && !root_owned_sticky)
        {
            return Err(ProviderKeyringFileError::UntrustedDirectory);
        }
        Ok(())
    }

    fn name(value: &OsStr) -> Result<CString, ProviderKeyringFileError> {
        CString::new(value.as_bytes()).map_err(|_| ProviderKeyringFileError::InvalidPath)
    }

    fn open_relative(
        directory: &File,
        component: &CStr,
        flags: libc::c_int,
    ) -> Result<File, ProviderKeyringFileError> {
        // SAFETY: directory owns a live descriptor, component is NUL-terminated,
        // and the flags never include O_CREAT or O_TMPFILE. On success openat
        // transfers ownership of a new descriptor to File.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                component.as_ptr(),
                flags | libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(ProviderKeyringFileError::OpenFailed);
        }
        // SAFETY: fd is newly returned by openat and owned exactly once here.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn require_regular_entry(
        directory: &File,
        component: &CStr,
    ) -> Result<(), ProviderKeyringFileError> {
        // Inspect the final directory entry without following a link, before
        // opening a device or special file. The opened descriptor is checked
        // again; O_NONBLOCK prevents a raced FIFO from blocking startup.
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: valid directory descriptor/C string and writable stat buffer.
        // A successful fstatat initializes the stat structure.
        let result = unsafe {
            libc::fstatat(
                directory.as_raw_fd(),
                component.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result != 0 {
            return Err(ProviderKeyringFileError::OpenFailed);
        }
        // SAFETY: fstatat succeeded.
        let stat = unsafe { stat.assume_init() };
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(ProviderKeyringFileError::NotRegularFile);
        }
        Ok(())
    }

    fn validate_file(meta: &Metadata, effective_uid: u32) -> Result<(), ProviderKeyringFileError> {
        use ProviderKeyringFileError::*;
        if !meta.is_file() {
            return Err(NotRegularFile);
        }
        if !trusted_owner(meta.uid(), effective_uid) {
            return Err(UntrustedOwner);
        }
        if !matches!(meta.mode() & 0o7777, 0o400 | 0o600) {
            return Err(InsecurePermissions);
        }
        if meta.nlink() != 1 {
            return Err(MultipleLinks);
        }
        if meta.len() > MAX_CONFIG_BYTES as u64 {
            return Err(TooLarge);
        }
        Ok(())
    }

    fn unchanged(before: &Metadata, after: &Metadata) -> bool {
        before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.uid() == after.uid()
            && before.gid() == after.gid()
            && before.mode() == after.mode()
            && before.nlink() == after.nlink()
            && before.len() == after.len()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
    }

    pub(super) fn read(path: &Path) -> Result<Vec<u8>, ProviderKeyringFileError> {
        use ProviderKeyringFileError::*;
        if !path.is_absolute() {
            return Err(InvalidPath);
        }
        let mut parts = path.components();
        if parts.next() != Some(Component::RootDir) {
            return Err(InvalidPath);
        }
        let mut components = Vec::new();
        for part in parts {
            match part {
                Component::Normal(value) => components.push(name(value)?),
                _ => return Err(InvalidPath),
            }
        }
        let (filename, parents) = components.split_last().ok_or(InvalidPath)?;

        // SAFETY: geteuid takes no arguments and does not access caller memory.
        let effective_uid = unsafe { libc::geteuid() };
        let mut directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open("/")
            .map_err(|_| OpenFailed)?;
        validate_directory(&directory, effective_uid)?;
        for part in parents {
            let child = open_relative(&directory, part, libc::O_DIRECTORY)?;
            validate_directory(&child, effective_uid)?;
            directory = child;
        }

        require_regular_entry(&directory, filename)?;
        let mut file = open_relative(&directory, filename, libc::O_NONBLOCK)?;
        let before = file.metadata().map_err(|_| ReadFailed)?;
        validate_file(&before, effective_uid)?;
        let mut bytes = Vec::with_capacity(before.len() as usize);
        (&mut file)
            .take(MAX_CONFIG_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ReadFailed)?;
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(TooLarge);
        }
        let after = file.metadata().map_err(|_| ReadFailed)?;
        validate_file(&after, effective_uid)?;
        if bytes.len() as u64 != before.len() || !unchanged(&before, &after) {
            return Err(ChangedDuringRead);
        }
        Ok(bytes)
    }
}

/// Read and authenticate configuration from a protected Unix regular file.
/// The path itself and underlying I/O error are deliberately not disclosed.
#[cfg(unix)]
pub fn load_provider_keyring(path: &Path) -> Result<ProviderKeyring, ProviderKeyringFileError> {
    ProviderKeyring::parse(&read_protected_file(path)?)
        .map_err(ProviderKeyringFileError::InvalidConfig)
}

// Reuse the exact bounded, descriptor-based protection for the explicit
// encrypted database password and its key in the offline maintenance command.
#[cfg(unix)]
pub(crate) fn read_protected_file(path: &Path) -> Result<Vec<u8>, ProviderKeyringFileError> {
    unix::read(path)
}

#[cfg(not(unix))]
pub(crate) fn read_protected_file(_: &Path) -> Result<Vec<u8>, ProviderKeyringFileError> {
    Err(ProviderKeyringFileError::UnsupportedPlatform)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::provider_credentials::ProviderCredentialDomain::LegacyOAuth;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use std::{
        fs::{self, OpenOptions},
        io::Write,
        os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt},
        path::PathBuf,
    };

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().canonicalize().unwrap();
            let path = root.join(format!(
                "keylo-keyring-file-{}",
                uuid::Uuid::new_v4().simple()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn write(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
            let path = self.0.join(name);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&path)
                .unwrap();
            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            path
        }

        fn keyring(&self, name: &str, id: &str, byte: u8, mode: u32) -> PathBuf {
            let json = serde_json::json!({
                "version":1,"active_key_id":id,
                "keys":[{"key_id":id,"key":URL_SAFE_NO_PAD.encode([byte;32])}]
            });
            self.write(name, &serde_json::to_vec(&json).unwrap(), mode)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn optional_absence_and_protected_read_only_or_read_write_files() {
        assert!(load_optional_provider_keyring(None).unwrap().is_none());
        assert_eq!(
            load_provider_keyring(Path::new("")).unwrap_err(),
            ProviderKeyringFileError::InvalidPath
        );
        assert_eq!(
            load_provider_keyring(Path::new("relative/keyring")).unwrap_err(),
            ProviderKeyringFileError::InvalidPath
        );
        assert_eq!(
            load_provider_keyring(Path::new("/")).unwrap_err(),
            ProviderKeyringFileError::InvalidPath
        );
        let fixture = Fixture::new();
        for (name, mode) in [("ro", 0o400), ("rw", 0o600)] {
            let path = fixture.keyring(name, "key-a", 7, mode);
            let r = load_optional_provider_keyring(Some(&path))
                .unwrap()
                .unwrap();
            assert_eq!(r.active_key_id(), "key-a");
            assert!(!format!("{r:?}").contains(&URL_SAFE_NO_PAD.encode([7; 32])));
        }
        assert!(load_optional_provider_keyring(Some(&fixture.0.join("missing"))).is_err());
    }

    #[test]
    fn rejects_world_or_group_access_and_special_mode_bits() {
        let fixture = Fixture::new();
        for mode in [0o440, 0o644, 0o660, 0o666, 0o700, 0o4600] {
            let path = fixture.keyring(&format!("mode-{mode:o}"), "key-a", 7, mode);
            assert_eq!(
                load_provider_keyring(&path).unwrap_err(),
                ProviderKeyringFileError::InsecurePermissions
            );
        }
    }

    #[test]
    fn rejects_final_and_ancestor_links_and_parent_traversal() {
        let fixture = Fixture::new();
        let target = fixture.keyring("actual", "key-a", 7, 0o600);
        let link = fixture.0.join("symlink");
        symlink(&target, &link).unwrap();
        assert_eq!(
            load_provider_keyring(&link).unwrap_err(),
            ProviderKeyringFileError::NotRegularFile
        );
        let alias = fixture.0.join("alias");
        let nested = fixture.0.join("nested");
        fs::DirBuilder::new().mode(0o700).create(&nested).unwrap();
        fs::copy(&target, nested.join("keyring")).unwrap();
        symlink(&nested, &alias).unwrap();
        assert!(load_provider_keyring(&alias.join("keyring")).is_err());
        assert_eq!(
            load_provider_keyring(&nested.join("../actual")).unwrap_err(),
            ProviderKeyringFileError::InvalidPath
        );
        let hardlink = fixture.0.join("hardlink");
        fs::hard_link(&target, &hardlink).unwrap();
        assert_eq!(
            load_provider_keyring(&target).unwrap_err(),
            ProviderKeyringFileError::MultipleLinks
        );
        assert_eq!(
            load_provider_keyring(&hardlink).unwrap_err(),
            ProviderKeyringFileError::MultipleLinks
        );
    }

    #[test]
    fn rejects_untrusted_writable_directory_and_nonregular_entries() {
        let fixture = Fixture::new();
        let target = fixture.keyring("actual", "key-a", 7, 0o600);
        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(
            load_provider_keyring(&target).unwrap_err(),
            ProviderKeyringFileError::UntrustedDirectory
        );
        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
        let directory = fixture.0.join("directory");
        fs::create_dir(&directory).unwrap();
        assert_eq!(
            load_provider_keyring(&directory).unwrap_err(),
            ProviderKeyringFileError::NotRegularFile
        );
        let fifo = fixture.0.join("fifo");
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated name in our private fixture directory.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert_eq!(
            load_provider_keyring(&fifo).unwrap_err(),
            ProviderKeyringFileError::NotRegularFile
        );
    }

    #[test]
    fn rejects_oversize_and_malformed_inputs_without_disclosing_path_or_content() {
        let fixture = Fixture::new();
        let huge = fixture.write("huge", &vec![b'x'; 8193], 0o600);
        assert_eq!(
            load_provider_keyring(&huge).unwrap_err(),
            ProviderKeyringFileError::TooLarge
        );
        let bad = fixture.write(
            "synthetic-sensitive-filename",
            b"synthetic-sensitive-content",
            0o600,
        );
        let error = load_provider_keyring(&bad).unwrap_err();
        assert_eq!(
            error,
            ProviderKeyringFileError::InvalidConfig(ProviderCredentialError::MalformedConfig)
        );
        assert!(!format!("{error:?} {error}").contains("synthetic-sensitive"));
    }

    #[test]
    fn loaded_snapshot_is_not_changed_by_file_replacement() {
        let fixture = Fixture::new();
        let live = fixture.keyring("live", "key-a", 7, 0o600);
        let old = load_provider_keyring(&live).unwrap();
        let original = old
            .encrypt(LegacyOAuth, "provider", "synthetic-secret")
            .unwrap();
        let replacement = fixture.keyring("replacement", "key-b", 8, 0o600);
        fs::rename(replacement, &live).unwrap();
        let next = load_provider_keyring(&live).unwrap();
        assert_eq!(old.active_key_id(), "key-a");
        assert_eq!(next.active_key_id(), "key-b");
        assert!(old.decrypt(LegacyOAuth, "provider", &original).is_ok());
        assert_eq!(
            next.decrypt(LegacyOAuth, "provider", &original)
                .unwrap_err(),
            ProviderCredentialError::UnknownKey
        );
    }
}
