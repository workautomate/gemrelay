use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("sandbox root must be a non-empty existing directory")]
    InvalidRoot,
    #[error("invalid read root: {0}")]
    InvalidReadRoot(String),
    #[error("path must not contain a parent traversal segment: {0}")]
    ParentTraversal(PathBuf),
    #[error("path is empty")]
    EmptyPath,
    #[error("path escapes the sandbox root: {0}")]
    OutsideRoot(PathBuf),
    #[error("could not find an existing parent for path: {0}")]
    MissingParent(PathBuf),
    #[error("path is a protected gateway control file: {0}")]
    ProtectedPath(PathBuf),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadRootSpec {
    pub alias: Option<String>,
    pub path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadRoot {
    pub alias: String,
    pub root: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadablePath {
    pub path: PathBuf,
    pub display_path: String,
    pub in_extra_read_root: bool,
}

/// Resolves paths while keeping filesystem access inside a canonical root
/// unless explicit unrestricted mode is enabled.
#[derive(Clone, Debug)]
pub struct SandboxPath {
    root: PathBuf,
    unrestricted: bool,
    protected_paths: Vec<PathBuf>,
    read_roots: Vec<ReadRoot>,
    allow_broad_read_root: bool,
}

impl SandboxPath {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let root = root.as_ref();
        if root.as_os_str().is_empty() {
            return Err(SandboxError::InvalidRoot);
        }

        let canonical_root = fs::canonicalize(root)?;
        if !canonical_root.is_dir() {
            return Err(SandboxError::InvalidRoot);
        }

        Ok(Self {
            root: canonical_root,
            unrestricted: false,
            protected_paths: Vec::new(),
            read_roots: Vec::new(),
            allow_broad_read_root: false,
        })
    }

    pub fn with_unrestricted(mut self, enabled: bool) -> Self {
        self.unrestricted = enabled;
        self
    }

    pub fn with_allow_broad_read_root(mut self, enabled: bool) -> Self {
        self.allow_broad_read_root = enabled;
        self
    }

    pub fn with_protected_paths(mut self, paths: impl IntoIterator<Item = PathBuf>) -> Self {
        self.protected_paths = paths
            .into_iter()
            .map(|path| normalize_for_protection(&path))
            .collect();
        self
    }

    pub fn with_read_roots(
        mut self,
        specs: impl IntoIterator<Item = ReadRootSpec>,
    ) -> Result<Self, SandboxError> {
        let specs: Vec<ReadRootSpec> = specs.into_iter().collect();
        if specs.is_empty() {
            self.read_roots.clear();
            return Ok(self);
        }

        let mut used_aliases = HashSet::new();
        for spec in &specs {
            if let Some(alias) = &spec.alias {
                if !is_valid_alias(alias) {
                    return Err(SandboxError::InvalidReadRoot(format!(
                        "alias '{alias}' must be non-empty and match [A-Za-z0-9_-]+"
                    )));
                }
                let lower = alias.to_ascii_lowercase();
                if !used_aliases.insert(lower) {
                    return Err(SandboxError::InvalidReadRoot(format!(
                        "duplicate read root alias '{alias}' (case-insensitive)"
                    )));
                }
            }
        }

        let mut next_auto = 0usize;
        let mut resolved_roots = Vec::with_capacity(specs.len());
        let home_dirs = canonical_home_dirs();

        for spec in specs {
            let alias = match spec.alias {
                Some(explicit) => explicit,
                None => loop {
                    let candidate = format!("ro{next_auto}");
                    next_auto += 1;
                    if used_aliases.insert(candidate.clone()) {
                        break candidate;
                    }
                },
            };

            if spec.path.as_os_str().is_empty() {
                return Err(SandboxError::InvalidReadRoot(format!(
                    "read root '{alias}' path cannot be empty"
                )));
            }
            let canonical_root = fs::canonicalize(&spec.path).map_err(|error| {
                SandboxError::InvalidReadRoot(format!(
                    "read root '{alias}' ({}) could not be resolved: {error}",
                    spec.path.display()
                ))
            })?;
            if !canonical_root.is_dir() {
                return Err(SandboxError::InvalidReadRoot(format!(
                    "read root '{alias}' ({}) must be a directory",
                    strip_verbatim_prefix(&canonical_root).display()
                )));
            }

            if !self.allow_broad_read_root {
                let stripped = strip_verbatim_prefix(&canonical_root);
                if canonical_root.parent().is_none() || stripped.parent().is_none() {
                    return Err(SandboxError::InvalidReadRoot(format!(
                        "read root '{alias}' cannot be a filesystem/drive/UNC root without --allow-broad-read-root"
                    )));
                }
                for home in &home_dirs {
                    if path_covers(&canonical_root, home) {
                        return Err(SandboxError::InvalidReadRoot(format!(
                            "read root '{alias}' cannot be the user home directory or an ancestor of it without --allow-broad-read-root"
                        )));
                    }
                }
            }

            for protected in &self.protected_paths {
                if path_covers(&canonical_root, protected)
                    || path_covers(protected, &canonical_root)
                {
                    return Err(SandboxError::InvalidReadRoot(format!(
                        "read root '{alias}' cannot cover or reside inside protected gateway path {}",
                        strip_verbatim_prefix(protected).display()
                    )));
                }
            }

            resolved_roots.push(ReadRoot {
                alias,
                root: canonical_root,
            });
        }

        self.read_roots = resolved_roots;
        Ok(self)
    }

    pub fn is_unrestricted(&self) -> bool {
        self.unrestricted
    }

    pub fn read_roots(&self) -> &[ReadRoot] {
        &self.read_roots
    }

    pub fn protected_paths(&self) -> &[PathBuf] {
        &self.protected_paths
    }

    pub fn read_root_aliases(&self) -> Vec<String> {
        self.read_roots
            .iter()
            .map(|r| format!("@{}", r.alias))
            .collect()
    }

    /// The configured read root that contains `resolved`, if any.
    pub fn read_root_for(&self, resolved: &Path) -> Option<&ReadRoot> {
        let stripped = strip_verbatim_prefix(resolved);
        self.read_roots
            .iter()
            .filter(|read_root| {
                resolved.starts_with(&read_root.root)
                    || stripped.starts_with(strip_verbatim_prefix(&read_root.root))
            })
            .max_by_key(|read_root| read_root.root.components().count())
    }

    pub fn is_protected(&self, resolved: &Path) -> bool {
        if self.protected_paths.is_empty() {
            return false;
        }
        self.protected_paths
            .iter()
            .any(|protected| path_covers(protected, resolved))
    }

    /// Workspace-relative path, `@alias/...` for files under an extra read
    /// root (so the host user name in an absolute path is not exposed), or
    /// the absolute path anywhere else.
    pub fn display_path(&self, resolved: &Path) -> String {
        let stripped_resolved = strip_verbatim_prefix(resolved);
        let stripped_root = strip_verbatim_prefix(&self.root);
        if let Ok(rel) = resolved.strip_prefix(&self.root) {
            if rel.as_os_str().is_empty() {
                ".".into()
            } else {
                rel.to_string_lossy().replace('\\', "/")
            }
        } else if let Ok(rel) = stripped_resolved.strip_prefix(&stripped_root) {
            if rel.as_os_str().is_empty() {
                ".".into()
            } else {
                rel.to_string_lossy().replace('\\', "/")
            }
        } else if let Some(read_root) = self.read_root_for(resolved) {
            format_read_root_display(read_root, resolved)
        } else {
            stripped_resolved.display().to_string()
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve an existing path strictly inside `self.root` (unless unrestricted),
    /// never allowing `extra_read_roots`.
    pub fn resolve_existing_in_root(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<PathBuf, SandboxError> {
        let path = path.as_ref();
        if self.unrestricted {
            let candidate = self.candidate_unrestricted(path)?;
            let canonical_candidate = fs::canonicalize(&candidate)?;
            self.ensure_not_protected(&canonical_candidate)?;
            return Ok(canonical_candidate);
        }

        let candidate = self.candidate(path)?;
        let canonical_root = fs::canonicalize(&self.root)?;
        let canonical_candidate = fs::canonicalize(&candidate)?;
        self.ensure_inside(&canonical_root, &canonical_candidate)?;
        self.ensure_not_in_read_mount(&canonical_candidate)?;
        self.ensure_not_protected(&canonical_candidate)?;
        Ok(canonical_candidate)
    }

    /// Resolve an existing path and reject traversal or symlink escapes in sandbox mode.
    pub fn resolve_existing(&self, path: impl AsRef<Path>) -> Result<PathBuf, SandboxError> {
        self.resolve_existing_in_root(path)
    }

    /// Resolve an existing readable path inside `self.root` OR any configured `extra_read_roots`
    /// (supports `@<alias>/<rel/path>`, relative paths under `self.root`, and absolute paths).
    pub fn resolve_existing_readable(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<ReadablePath, SandboxError> {
        let raw = path.as_ref();
        if raw.as_os_str().is_empty() {
            return Err(SandboxError::EmptyPath);
        }
        if raw
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(SandboxError::ParentTraversal(raw.to_path_buf()));
        }

        if let Some(text) = raw.to_str()
            && let Some(rest) = text.strip_prefix('@')
        {
            let (alias, rel) = match rest.find(['/', '\\']) {
                Some(idx) => (&rest[..idx], &rest[idx + 1..]),
                None => (rest, ""),
            };
            if alias.is_empty() {
                return Err(SandboxError::OutsideRoot(raw.to_path_buf()));
            }
            let Some(read_root) = self
                .read_roots
                .iter()
                .find(|rr| rr.alias.eq_ignore_ascii_case(alias))
            else {
                return Err(SandboxError::OutsideRoot(raw.to_path_buf()));
            };

            let rel_path = Path::new(rel);
            if rel_path.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::Prefix(_) | Component::RootDir
                )
            }) {
                return Err(SandboxError::ParentTraversal(raw.to_path_buf()));
            }
            let candidate = if rel.is_empty() {
                read_root.root.clone()
            } else {
                read_root.root.join(rel_path)
            };
            let canonical_candidate = fs::canonicalize(&candidate)?;
            self.ensure_inside(&read_root.root, &canonical_candidate)?;
            self.ensure_not_protected(&canonical_candidate)?;
            if has_sensitive_dir_segment(&canonical_candidate) {
                return Err(SandboxError::ProtectedPath(strip_verbatim_prefix(
                    &canonical_candidate,
                )));
            }
            return Ok(ReadablePath {
                display_path: format_read_root_display(read_root, &canonical_candidate),
                path: canonical_candidate,
                in_extra_read_root: true,
            });
        }

        let candidate = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            self.root.join(raw)
        };
        let canonical_candidate = fs::canonicalize(&candidate)?;
        self.ensure_not_protected(&canonical_candidate)?;

        if self.ensure_inside(&self.root, &canonical_candidate).is_ok() {
            return Ok(ReadablePath {
                display_path: self.display_path(&canonical_candidate),
                path: canonical_candidate,
                in_extra_read_root: false,
            });
        }

        for read_root in &self.read_roots {
            if self
                .ensure_inside(&read_root.root, &canonical_candidate)
                .is_ok()
            {
                if has_sensitive_dir_segment(&canonical_candidate) {
                    return Err(SandboxError::ProtectedPath(strip_verbatim_prefix(
                        &canonical_candidate,
                    )));
                }
                return Ok(ReadablePath {
                    display_path: format_read_root_display(read_root, &canonical_candidate),
                    path: canonical_candidate,
                    in_extra_read_root: true,
                });
            }
        }

        if self.unrestricted {
            return Ok(ReadablePath {
                display_path: self.display_path(&canonical_candidate),
                path: canonical_candidate,
                in_extra_read_root: false,
            });
        }

        Err(SandboxError::OutsideRoot(raw.to_path_buf()))
    }

    /// Resolve a path that may not exist yet, validating its nearest existing
    /// ancestor after canonicalization so symlinks cannot redirect writes out.
    pub fn resolve_for_write(&self, path: impl AsRef<Path>) -> Result<PathBuf, SandboxError> {
        let path = path.as_ref();
        if !self.unrestricted
            && let Some(text) = path.to_str()
            && let Some(rest) = text.strip_prefix('@')
        {
            let alias = match rest.find(['/', '\\']) {
                Some(idx) => &rest[..idx],
                None => rest,
            };
            if self
                .read_roots
                .iter()
                .any(|rr| rr.alias.eq_ignore_ascii_case(alias))
            {
                return Err(SandboxError::OutsideRoot(path.to_path_buf()));
            }
        }
        if self.unrestricted {
            let combined = self.candidate_unrestricted(path)?;
            let normalized = lexical_normalize(&combined)?;
            if fs::symlink_metadata(&normalized).is_ok() {
                let canonical_candidate = fs::canonicalize(&normalized)?;
                self.ensure_not_protected(&canonical_candidate)?;
                return Ok(canonical_candidate);
            }
            let resolved = resolve_nearest_existing(&normalized)?;
            self.ensure_not_protected(&resolved)?;
            return Ok(resolved);
        }

        let candidate = self.candidate(path)?;
        let canonical_root = fs::canonicalize(&self.root)?;

        // Existing targets (including symlinks) must resolve within the root.
        if fs::symlink_metadata(&candidate).is_ok() {
            let canonical_candidate = fs::canonicalize(&candidate)?;
            self.ensure_inside(&canonical_root, &canonical_candidate)?;
            self.ensure_not_in_read_mount(&canonical_candidate)?;
            self.ensure_not_protected(&canonical_candidate)?;
            return Ok(canonical_candidate);
        }

        let mut ancestor = candidate.as_path();
        let mut missing_segments = Vec::new();
        loop {
            match fs::symlink_metadata(ancestor) {
                Ok(_) => break,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let name = ancestor
                        .file_name()
                        .ok_or_else(|| SandboxError::MissingParent(candidate.clone()))?;
                    missing_segments.push(name.to_os_string());
                    ancestor = ancestor
                        .parent()
                        .ok_or_else(|| SandboxError::MissingParent(candidate.clone()))?;
                }
                Err(error) => return Err(error.into()),
            }
        }

        // Canonicalizing the nearest existing entry detects both ordinary and
        // dangling symlink escapes before missing path components are appended.
        let canonical_ancestor = fs::canonicalize(ancestor)?;
        self.ensure_inside(&canonical_root, &canonical_ancestor)?;
        let mut resolved = canonical_ancestor;
        for segment in missing_segments.iter().rev() {
            resolved.push(segment);
        }
        self.ensure_not_in_read_mount(&resolved)?;
        self.ensure_not_protected(&resolved)?;
        Ok(resolved)
    }

    fn ensure_not_in_read_mount(&self, path: &Path) -> Result<(), SandboxError> {
        if self.read_roots.iter().any(|mount| {
            mount.root != self.root
                && path_covers(&self.root, &mount.root)
                && path_covers(&mount.root, path)
        }) {
            return Err(SandboxError::OutsideRoot(path.to_path_buf()));
        }
        Ok(())
    }

    fn candidate(&self, path: &Path) -> Result<PathBuf, SandboxError> {
        if path.as_os_str().is_empty() {
            return Err(SandboxError::EmptyPath);
        }
        if path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(SandboxError::ParentTraversal(path.to_path_buf()));
        }

        Ok(if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.root.join(path)
        })
    }

    fn candidate_unrestricted(&self, path: &Path) -> Result<PathBuf, SandboxError> {
        if path.as_os_str().is_empty() {
            return Err(SandboxError::EmptyPath);
        }
        Ok(if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.root.join(path)
        })
    }

    fn ensure_inside(&self, canonical_root: &Path, candidate: &Path) -> Result<(), SandboxError> {
        // Canonicalize both sides at the point of comparison, including on
        // Windows where canonicalize may return a `\\?\` verbatim prefix.
        let canonical_root = fs::canonicalize(canonical_root)?;
        let canonical_candidate = fs::canonicalize(candidate)?;
        if canonical_candidate.starts_with(&canonical_root) {
            Ok(())
        } else {
            Err(SandboxError::OutsideRoot(candidate.to_path_buf()))
        }
    }

    fn ensure_not_protected(&self, resolved: &Path) -> Result<(), SandboxError> {
        if self.is_protected(resolved) {
            return Err(SandboxError::ProtectedPath(strip_verbatim_prefix(resolved)));
        }
        Ok(())
    }
}

fn lexical_normalize(path: &Path) -> Result<PathBuf, SandboxError> {
    let mut out = PathBuf::new();
    let mut normal_depth = 0usize;
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => {
                out.push(prefix.as_os_str());
                normal_depth = 0;
            }
            Component::RootDir => {
                out.push(component.as_os_str());
                normal_depth = 0;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if normal_depth > 0 {
                    out.pop();
                    normal_depth -= 1;
                } else if !out.has_root() {
                    return Err(SandboxError::ParentTraversal(path.to_path_buf()));
                }
            }
            Component::Normal(part) => {
                out.push(part);
                normal_depth += 1;
            }
        }
    }
    Ok(out)
}

fn resolve_nearest_existing(candidate: &Path) -> Result<PathBuf, SandboxError> {
    let mut ancestor = candidate;
    let mut missing_segments = Vec::new();
    loop {
        match fs::symlink_metadata(ancestor) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let name = ancestor
                    .file_name()
                    .ok_or_else(|| SandboxError::MissingParent(candidate.to_path_buf()))?;
                missing_segments.push(name.to_os_string());
                ancestor = ancestor
                    .parent()
                    .ok_or_else(|| SandboxError::MissingParent(candidate.to_path_buf()))?;
            }
            Err(error) => return Err(error.into()),
        }
    }
    let mut resolved = fs::canonicalize(ancestor)?;
    for segment in missing_segments.iter().rev() {
        resolved.push(segment);
    }
    Ok(resolved)
}

fn normalize_for_protection(path: &Path) -> PathBuf {
    if let Ok(canonical) = fs::canonicalize(path) {
        return strip_verbatim_prefix(canonical);
    }
    let normalized = lexical_normalize(path).unwrap_or_else(|_| path.to_path_buf());
    if let Ok(resolved) = resolve_nearest_existing(&normalized) {
        return strip_verbatim_prefix(resolved);
    }
    strip_verbatim_prefix(normalized)
}

fn comparable_path(path: &Path) -> String {
    let stripped = strip_verbatim_prefix(path);
    let mut text = stripped.to_string_lossy().replace('\\', "/");
    while text.len() > 1 && text.ends_with('/') {
        if text.len() == 3 && text.as_bytes().get(1) == Some(&b':') {
            break;
        }
        text.pop();
    }
    #[cfg(windows)]
    {
        text.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        text
    }
}

const SENSITIVE_DIR_SEGMENTS: [&str; 6] = [
    ".ssh", ".aws", ".kube", ".gnupg", ".azure", ".gcloud",
];

/// Returns `true` when any path component matches a well-known credential directory
/// (`.ssh`, `.aws`, `.kube`, `.gnupg`, `.azure`, `.gcloud`).
pub fn has_sensitive_dir_segment(path: &Path) -> bool {
    path.components().any(|component| {
        if let Component::Normal(segment) = component {
            let lower = segment.to_string_lossy().to_ascii_lowercase();
            SENSITIVE_DIR_SEGMENTS.contains(&lower.as_str())
        } else {
            false
        }
    })
}

pub fn is_sensitive_filename(path: &Path) -> bool {
    if has_sensitive_dir_segment(path) {
        return true;
    }
    let Some(name) = path.file_name().map(|n| n.to_string_lossy()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    lower.starts_with(".env")
        || lower.starts_with("id_rsa")
        || lower.starts_with("id_ed25519")
        || lower.starts_with("id_ecdsa")
        || lower.starts_with("id_dsa")
        || lower.ends_with(".pem")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".key")
        || matches!(
            lower.as_str(),
            ".netrc"
                | "_netrc"
                | ".git-credentials"
                | ".npmrc"
                | ".pypirc"
                | "credentials.json"
                | "application_default_credentials.json"
        )
}

fn is_valid_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
}

fn canonical_home_dirs() -> Vec<PathBuf> {
    let mut homes = Vec::new();
    for var in ["HOME", "USERPROFILE"] {
        if let Some(val) = std::env::var_os(var)
            && !val.is_empty()
            && let Ok(canon) = fs::canonicalize(&val)
            && !homes.iter().any(|h| h == &canon)
        {
            homes.push(canon);
        }
    }
    homes
}

fn path_covers(parent: &Path, child: &Path) -> bool {
    let p = comparable_path(parent);
    let c = comparable_path(child);
    c == p
        || (p == "/" && c.starts_with('/'))
        || (p.ends_with('/') && c.starts_with(&p))
        || (c.starts_with(&p) && c.as_bytes().get(p.len()) == Some(&b'/'))
}

fn format_read_root_display(read_root: &ReadRoot, canonical_candidate: &Path) -> String {
    let stripped_resolved = strip_verbatim_prefix(canonical_candidate);
    let stripped_root = strip_verbatim_prefix(&read_root.root);
    let rel = canonical_candidate
        .strip_prefix(&read_root.root)
        .or_else(|_| stripped_resolved.strip_prefix(&stripped_root));
    match rel {
        Ok(rel) if !rel.as_os_str().is_empty() => {
            format!(
                "@{}/{}",
                read_root.alias,
                rel.to_string_lossy().replace('\\', "/")
            )
        }
        _ => format!("@{}", read_root.alias),
    }
}

/// Remove a Windows verbatim path prefix for readable logs and diffs.
pub fn strip_verbatim_prefix(path: impl AsRef<Path>) -> PathBuf {
    let path = path.as_ref();
    let display = path.to_string_lossy();
    if let Some(stripped) = display.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{stripped}"))
    } else if let Some(stripped) = display.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use tempfile::tempdir;

    use super::{SandboxError, SandboxPath};

    #[test]
    fn resolves_relative_and_chinese_paths() {
        let temp = tempdir().unwrap();
        fs::create_dir_all(temp.path().join("资料")).unwrap();
        fs::write(temp.path().join("资料/说明.txt"), "ok").unwrap();

        let sandbox = SandboxPath::new(temp.path()).unwrap();
        let relative = sandbox.resolve_existing("资料/说明.txt").unwrap();
        assert!(relative.ends_with("资料/说明.txt"));
        let writable = sandbox.resolve_for_write("资料/新文件.txt").unwrap();
        assert!(writable.ends_with("资料/新文件.txt"));
    }

    #[test]
    fn rejects_parent_traversal() {
        let temp = tempdir().unwrap();
        let sandbox = SandboxPath::new(temp.path()).unwrap();

        assert!(matches!(
            sandbox.resolve_for_write("../outside.txt"),
            Err(SandboxError::ParentTraversal(_))
        ));
        assert!(matches!(
            sandbox.resolve_existing("../outside.txt"),
            Err(SandboxError::ParentTraversal(_))
        ));
    }

    #[test]
    fn unrestricted_allows_cross_dir_and_blocks_protected_paths() {
        let temp = tempdir().unwrap();
        let root = temp.path().join("root");
        let sibling = temp.path().join("sibling");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        let secret = temp.path().join("secret.key");
        let allowlist = temp.path().join("allowlist.toml");
        fs::write(&secret, "top-secret-key").unwrap();
        fs::write(&allowlist, "allow_shell_exec = false\n").unwrap();
        let sibling_file = sibling.join("note.txt");
        fs::write(&sibling_file, "hello").unwrap();

        let sandbox = SandboxPath::new(&root)
            .unwrap()
            .with_unrestricted(true)
            .with_protected_paths(vec![allowlist.clone(), secret.clone()]);

        let via_rel = sandbox.resolve_existing("../sibling/note.txt").unwrap();
        assert_eq!(
            super::strip_verbatim_prefix(&via_rel),
            super::strip_verbatim_prefix(fs::canonicalize(&sibling_file).unwrap())
        );
        assert!(sandbox.display_path(&via_rel).contains("note.txt"));

        let new_file = sandbox
            .resolve_for_write("../sibling/nested/created.txt")
            .unwrap();
        assert!(new_file.ends_with("created.txt"));

        assert!(matches!(
            sandbox.resolve_existing("../secret.key"),
            Err(SandboxError::ProtectedPath(_))
        ));
        assert!(matches!(
            sandbox.resolve_for_write(&allowlist),
            Err(SandboxError::ProtectedPath(_))
        ));

        let restricted = SandboxPath::new(&root)
            .unwrap()
            .with_protected_paths(vec![root.join("secret.key")]);
        fs::write(root.join("secret.key"), "bad").unwrap();
        assert!(matches!(
            restricted.resolve_existing("secret.key"),
            Err(SandboxError::ProtectedPath(_))
        ));
    }

    #[cfg(windows)]
    #[test]
    fn rejects_windows_junction_escape() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), "outside").unwrap();
        let junction = root.path().join("junc");
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(outside.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );

        let sandbox = SandboxPath::new(root.path()).unwrap();
        let res_existing = sandbox.resolve_existing("junc/secret.txt");
        let res_write = sandbox.resolve_for_write("junc/new.txt");

        let _ = fs::remove_dir(&junction);

        assert!(matches!(res_existing, Err(SandboxError::OutsideRoot(_))));
        assert!(matches!(res_write, Err(SandboxError::OutsideRoot(_))));
    }

    #[test]
    fn extra_read_roots_three_state_and_validation() {
        use super::{ReadRootSpec, is_sensitive_filename};

        let temp = tempdir().unwrap();
        let root = temp.path().join("workspace");
        let shots = temp.path().join("shots");
        let target_parent = temp.path().join("target").join("dist").join("imgs");
        let control = temp.path().join("control");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(shots.join("sub")).unwrap();
        fs::create_dir_all(&target_parent).unwrap();
        fs::create_dir_all(control.join(".runtime")).unwrap();
        let allowlist = control.join("allowlist.toml");
        let secret = control.join("secret.key");
        let url_file = control.join("current-mcp-url.txt");
        fs::write(&allowlist, "presets = {}\n").unwrap();
        fs::write(&secret, "key").unwrap();
        fs::write(&url_file, "http://127.0.0.1:3006").unwrap();
        fs::write(shots.join("sub/img.png"), "png").unwrap();
        fs::write(target_parent.join("pic.png"), "png").unwrap();

        let sandbox = SandboxPath::new(&root)
            .unwrap()
            .with_protected_paths(vec![
                allowlist.clone(),
                secret.clone(),
                url_file.clone(),
                control.join(".runtime"),
            ])
            .with_read_roots(vec![
                ReadRootSpec {
                    alias: Some("shots".into()),
                    path: shots.clone(),
                },
                ReadRootSpec {
                    alias: None,
                    path: target_parent.clone(),
                },
            ])
            .unwrap();

        assert_eq!(sandbox.read_root_aliases(), vec!["@shots", "@ro0"]);

        // @alias resolution & display_path
        let readable = sandbox
            .resolve_existing_readable("@shots/sub/img.png")
            .unwrap();
        assert!(readable.in_extra_read_root);
        assert_eq!(readable.display_path, "@shots/sub/img.png");

        // Absolute path under extra_read_root also maps to @alias/...
        let via_abs = sandbox
            .resolve_existing_readable(shots.join("sub/img.png"))
            .unwrap();
        assert!(via_abs.in_extra_read_root);
        assert_eq!(via_abs.display_path, "@shots/sub/img.png");

        // Ancestor named target/dist resolves cleanly
        let under_target = sandbox.resolve_existing_readable("@ro0/pic.png").unwrap();
        assert_eq!(under_target.display_path, "@ro0/pic.png");

        // resolve_existing_in_root & resolve_for_write reject extra_read_roots
        assert!(matches!(
            sandbox.resolve_existing_in_root(shots.join("sub/img.png")),
            Err(SandboxError::OutsideRoot(_))
        ));
        assert!(matches!(
            sandbox.resolve_for_write("@shots/new.png"),
            Err(SandboxError::OutsideRoot(_))
        ));
        assert!(matches!(
            sandbox.resolve_for_write(shots.join("new.png")),
            Err(SandboxError::OutsideRoot(_))
        ));

        // Traversal rejected
        assert!(matches!(
            sandbox.resolve_existing_readable("@shots/../control/secret.key"),
            Err(SandboxError::ParentTraversal(_))
        ));

        // Startup fail-closed: missing path & non-dir
        assert!(matches!(
            SandboxPath::new(&root)
                .unwrap()
                .with_read_roots(vec![ReadRootSpec {
                    alias: None,
                    path: temp.path().join("missing"),
                }]),
            Err(SandboxError::InvalidReadRoot(_))
        ));
        assert!(matches!(
            SandboxPath::new(&root)
                .unwrap()
                .with_read_roots(vec![ReadRootSpec {
                    alias: None,
                    path: allowlist.clone(),
                }]),
            Err(SandboxError::InvalidReadRoot(_))
        ));

        // Startup fail-closed: covering control paths & residing inside .runtime
        assert!(matches!(
            SandboxPath::new(&root)
                .unwrap()
                .with_protected_paths(vec![allowlist, secret, url_file, control.join(".runtime")])
                .with_read_roots(vec![ReadRootSpec {
                    alias: None,
                    path: control.clone(),
                }]),
            Err(SandboxError::InvalidReadRoot(_))
        ));
        assert!(matches!(
            SandboxPath::new(&root)
                .unwrap()
                .with_protected_paths(vec![control.join(".runtime")])
                .with_read_roots(vec![ReadRootSpec {
                    alias: None,
                    path: control.join(".runtime"),
                }]),
            Err(SandboxError::InvalidReadRoot(_))
        ));

        // Broad roots rejected unless allow_broad_read_root
        let fs_root = if cfg!(windows) {
            PathBuf::from(r"C:\")
        } else {
            PathBuf::from("/")
        };
        assert!(matches!(
            SandboxPath::new(&root)
                .unwrap()
                .with_read_roots(vec![ReadRootSpec {
                    alias: None,
                    path: fs_root.clone(),
                }]),
            Err(SandboxError::InvalidReadRoot(_))
        ));
        assert!(
            SandboxPath::new(&root)
                .unwrap()
                .with_allow_broad_read_root(true)
                .with_read_roots(vec![ReadRootSpec {
                    alias: None,
                    path: fs_root,
                }])
                .is_ok()
        );

        // Sensitive filenames & credential directory segments
        assert!(is_sensitive_filename(Path::new(".env")));
        assert!(is_sensitive_filename(Path::new(".ENV.local")));
        assert!(is_sensitive_filename(Path::new("id_rsa")));
        assert!(is_sensitive_filename(Path::new("id_ed25519.pub")));
        assert!(is_sensitive_filename(Path::new("cert.PEM")));
        assert!(is_sensitive_filename(Path::new("secret.key")));
        assert!(is_sensitive_filename(Path::new("bundle.p12")));
        assert!(is_sensitive_filename(Path::new("bundle.pfx")));
        assert!(is_sensitive_filename(Path::new(".npmrc")));
        assert!(is_sensitive_filename(Path::new(".pypirc")));
        assert!(is_sensitive_filename(Path::new("_netrc")));
        assert!(is_sensitive_filename(Path::new("credentials.json")));
        assert!(is_sensitive_filename(Path::new(
            "application_default_credentials.json"
        )));
        assert!(is_sensitive_filename(Path::new("/home/u/.ssh/config")));
        assert!(is_sensitive_filename(Path::new("/home/u/.aws/credentials")));
        assert!(is_sensitive_filename(Path::new("/home/u/.kube/config")));
        assert!(!is_sensitive_filename(Path::new("screenshot.png")));

        // Extra read roots always block credential directories as defense-in-depth.
        fs::create_dir_all(shots.join(".ssh")).unwrap();
        fs::write(shots.join(".ssh/config"), "Host *").unwrap();
        assert!(matches!(
            sandbox.resolve_existing_readable("@shots/.ssh/config"),
            Err(SandboxError::ProtectedPath(_))
        ));
        assert!(matches!(
            sandbox.resolve_existing_readable(shots.join(".ssh/config")),
            Err(SandboxError::ProtectedPath(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn resolve_existing_in_root_rejects_symlink_into_extra_read_root() {
        use super::ReadRootSpec;
        use std::os::unix::fs::symlink;

        let temp = tempdir().unwrap();
        let root = temp.path().join("root");
        let shots = temp.path().join("shots");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&shots).unwrap();
        fs::write(shots.join("a.png"), "png").unwrap();
        symlink(shots.join("a.png"), root.join("link.png")).unwrap();

        let sandbox = SandboxPath::new(&root)
            .unwrap()
            .with_read_roots(vec![ReadRootSpec {
                alias: Some("shots".into()),
                path: shots,
            }])
            .unwrap();

        assert!(matches!(
            sandbox.resolve_existing_in_root("link.png"),
            Err(SandboxError::OutsideRoot(_))
        ));
        let readable = sandbox.resolve_existing_readable("link.png").unwrap();
        assert!(readable.in_extra_read_root);
        assert_eq!(readable.display_path, "@shots/a.png");
    }
}
