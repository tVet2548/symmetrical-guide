use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VfsError {
    EmptyRoot,
    NotInitialized,
    InvalidPath,
    EscapeAttempt(String),
    IoFailure(String),
}

impl std::fmt::Display for VfsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VfsError::EmptyRoot => write!(f, "Sandbox root path is empty"),
            VfsError::NotInitialized => write!(f, "Sandbox VFS is not initialized"),
            VfsError::InvalidPath => write!(f, "Guest path is invalid or contains null bytes"),
            VfsError::EscapeAttempt(p) => write!(f, "Blocked sandbox escape attempt: {}", p),
            VfsError::IoFailure(msg) => write!(f, "Filesystem error: {}", msg),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxVfs {
    sandbox_root: PathBuf,
    rootfs_root: PathBuf,
}

impl SandboxVfs {
    pub fn init(root: &Path) -> Result<Self, VfsError> {
        if root.as_os_str().is_empty() {
            return Err(VfsError::EmptyRoot);
        }

        fs::create_dir_all(root).map_err(|e| VfsError::IoFailure(e.to_string()))?;
        let canonical_root =
            fs::canonicalize(root).map_err(|e| VfsError::IoFailure(e.to_string()))?;

        let required_dirs = [
            "Applications",
            "Library",
            "System/Library/LaunchDaemons",
            "private/var/mobile",
            "usr/lib",
        ];

        let rootfs_root = canonical_root.join("rootfs");
        ensure_scoped_prefixes(&canonical_root, Path::new("rootfs"), true)?;
        check_anchor(&rootfs_root)?;
        for rel in required_dirs {
            ensure_scoped_prefixes(&rootfs_root, Path::new(rel), true)?;
        }
        for rel in ["firmware", "shader_cache", "snapshots", "logs"] {
            ensure_scoped_prefixes(&canonical_root, Path::new(rel), true)?;
        }
        Ok(Self {
            sandbox_root: canonical_root,
            rootfs_root,
        })
    }

    pub fn sandbox_root(&self) -> &Path {
        &self.sandbox_root
    }

    pub fn rootfs_root(&self) -> &Path {
        &self.rootfs_root
    }

    /// Lexically resolves a guest iOS path (e.g. `/var/mobile/Library`) strictly inside
    /// `<sandbox_root>/rootfs`. Rejects any traversal (`..`) that attempts to climb above `/`,
    /// and verifies that every existing path prefix resolves under that root.
    /// This returns a path, not an open descriptor; callers must keep the tree
    /// stable between resolving and accessing it.
    pub fn resolve_guest_path(&self, guest_path: &str) -> Result<PathBuf, VfsError> {
        let relative = normalize_guest_path(guest_path)?;
        check_anchor(&self.rootfs_root)?;
        ensure_scoped_prefixes(&self.rootfs_root, &relative, false)?;
        Ok(self.rootfs_root.join(relative))
    }
}

fn check_anchor(root: &Path) -> Result<(), VfsError> {
    let canonical = fs::canonicalize(root).map_err(|e| VfsError::IoFailure(e.to_string()))?;
    if canonical != root || !root.is_dir() {
        return Err(VfsError::EscapeAttempt(root.display().to_string()));
    }
    Ok(())
}

// Inspect each prefix before descending. symlink_metadata distinguishes a
// missing component from a dangling symlink that cannot be verified.
fn ensure_scoped_prefixes(root: &Path, relative: &Path, create_dirs: bool) -> Result<(), VfsError> {
    let mut prefix = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            return Err(VfsError::InvalidPath);
        };
        prefix.push(name);
        match fs::symlink_metadata(&prefix) {
            Ok(_) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {
                if !create_dirs {
                    break;
                }
                fs::create_dir(&prefix).map_err(|e| VfsError::IoFailure(e.to_string()))?;
            }
            Err(error) => return Err(VfsError::IoFailure(error.to_string())),
        }
        let canonical = fs::canonicalize(&prefix).map_err(|e| VfsError::IoFailure(e.to_string()))?;
        if !canonical.starts_with(root) {
            return Err(VfsError::EscapeAttempt(relative.display().to_string()));
        }
        if create_dirs && !canonical.is_dir() {
            return Err(VfsError::IoFailure(format!(
                "not a directory: {}",
                prefix.display()
            )));
        }
    }
    Ok(())
}

/// Resolve a guest path relative to its virtual root without host filesystem I/O.
pub fn normalize_guest_path(guest_path: &str) -> Result<PathBuf, VfsError> {
    if guest_path.is_empty() || guest_path.contains('\0') {
        return Err(VfsError::InvalidPath);
    }

    // Normalize guest path components in virtual iOS root namespace.
    let mut stack: Vec<String> = Vec::new();
    let normalized_input = guest_path.replace('\\', "/");

    for comp in Path::new(&normalized_input).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return Err(VfsError::EscapeAttempt(guest_path.to_string()));
                }
            }
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or(VfsError::InvalidPath)?;
                if s == ".." {
                    if stack.pop().is_none() {
                        return Err(VfsError::EscapeAttempt(guest_path.to_string()));
                    }
                } else if s != "." && !s.is_empty() {
                    stack.push(s.to_string());
                }
            }
            Component::Prefix(_) => return Err(VfsError::InvalidPath),
        }
    }

    // Redirect iOS `/var` -> `/private/var`, `/tmp` -> `/private/tmp`, `/etc` -> `/private/etc`
    // matching Darwin XNU symlink semantics without creating host-escape symlinks.
    if let Some(first) = stack.first() {
        if first == "var" || first == "tmp" || first == "etc" {
            stack.insert(0, "private".to_string());
        }
    }

    let mut resolved = PathBuf::new();
    for seg in &stack {
        resolved.push(seg);
    }

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_sandbox(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!("iosvm_test_{}_{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn redirects_ios_paths_inside_rootfs() {
        let root = temp_sandbox("redirect");
        let vfs = SandboxVfs::init(&root).expect("init vfs");

        let resolved = vfs
            .resolve_guest_path("/var/mobile/Library/Preferences")
            .expect("resolve /var");
        assert!(resolved.starts_with(vfs.rootfs_root()));
        assert!(resolved.ends_with("private/var/mobile/Library/Preferences"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn blocks_parent_traversal_escape() {
        let root = temp_sandbox("escape");
        let vfs = SandboxVfs::init(&root).expect("init vfs");

        let err = vfs
            .resolve_guest_path("/System/../../etc/passwd")
            .expect_err("must reject escape above root");
        assert!(matches!(err, VfsError::EscapeAttempt(_)));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn checks_the_rootfs_boundary_and_preserves_internal_links() {
        use std::os::unix::fs::symlink;

        let root = temp_sandbox("rootfs_links");
        let vfs = SandboxVfs::init(&root).expect("init vfs");
        let home = vfs.rootfs_root();
        let inside = home.join("internal");
        symlink(home.join("usr/lib"), &inside).expect("internal link");
        assert_eq!(
            vfs.resolve_guest_path("/internal/new-file").unwrap(),
            inside.join("new-file")
        );

        symlink(vfs.sandbox_root().join("logs"), home.join("sibling")).expect("sibling link");
        assert!(matches!(
            vfs.resolve_guest_path("/sibling/new-file"),
            Err(VfsError::EscapeAttempt(_))
        ));
        symlink(home.join("missing"), home.join("dangling")).expect("dangling link");
        assert!(matches!(
            vfs.resolve_guest_path("/dangling/new-file"),
            Err(VfsError::IoFailure(_))
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_redirected_rootfs_before_creating_guest_directories() {
        use std::os::unix::fs::symlink;

        let root = temp_sandbox("rootfs_anchor");
        fs::create_dir_all(root.join("host-data")).unwrap();
        symlink(root.join("host-data"), root.join("rootfs")).unwrap();
        assert!(matches!(
            SandboxVfs::init(&root),
            Err(VfsError::EscapeAttempt(_))
        ));
        assert_eq!(fs::read_dir(root.join("host-data")).unwrap().count(), 0);
        fs::remove_dir_all(root).unwrap();
    }
}
