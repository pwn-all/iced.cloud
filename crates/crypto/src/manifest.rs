use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;

pub const MAX_MANIFEST_FILES: usize = 10_000;
pub const MAX_PATH_BYTES: usize = 1024;
pub const MAX_DIRECTORY_DEPTH: usize = 32;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ManifestError {
    #[error("unsupported transfer protocol version: {0}")]
    UnsupportedVersion(u16),
    #[error("manifest contains too many files (max {MAX_MANIFEST_FILES})")]
    TooManyFiles,
    #[error("manifest is empty")]
    EmptyManifest,
    #[error("unsafe file path rejected: {0}")]
    UnsafePath(String),
    #[error("duplicate file ID: {0}")]
    DuplicateFileId(u32),
    #[error("case-insensitive path collision detected: {0}")]
    PathCollision(String),
    #[error("total size mismatch")]
    TotalSizeMismatch,
    #[error("file manifest entry has malformed sha256_hex digest")]
    InvalidSha256Hex,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestEntry {
    pub file_id: u32,
    /// Normalized forward-slash relative path (NEVER absolute, NEVER contains '..').
    pub relative_path: String,
    pub size: u64,
    pub mime_type: Option<String>,
    /// Optional expected SHA-256 hex digest verified after final chunk.
    pub sha256_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileManifest {
    pub protocol_version: u16,
    pub total_files: u64,
    pub total_bytes: u64,
    pub entries: Vec<ManifestEntry>,
}

const WINDOWS_RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validate and normalize a relative file path against:
/// - Path traversal (`..`, `.`)
/// - Absolute paths (`/etc/passwd`, `\windows`)
/// - Windows drive letters (`C:\foo`, `D:bar`)
/// - UNC paths (`\\server\share`)
/// - NUL bytes & control characters
/// - Unicode bidirectional override attacks
/// - Windows reserved device filenames (`CON`, `NUL`, `AUX`, `PRN`, `COM1..9`, `LPT1..9`)
/// - Excessive depth (> 32) or length (> 1024 bytes)
pub fn sanitize_relative_path(raw: &str) -> Result<String, ManifestError> {
    if raw.is_empty() || raw.len() > MAX_PATH_BYTES {
        return Err(ManifestError::UnsafePath("empty or oversized path".into()));
    }
    if raw.contains('\0') || raw.contains('\\') {
        return Err(ManifestError::UnsafePath(
            "NUL byte or backslash not allowed".into(),
        ));
    }
    if raw.starts_with('/') || raw.ends_with('/') {
        return Err(ManifestError::UnsafePath(
            "leading or trailing slash not allowed".into(),
        ));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || is_bidi_or_ambiguous(c))
    {
        return Err(ManifestError::UnsafePath(
            "control or Unicode bidi character rejected".into(),
        ));
    }

    // Reject Windows drive letter prefixes (e.g. "C:foo" or "c:/foo")
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ManifestError::UnsafePath(
            "Windows drive path rejected".into(),
        ));
    }

    let segments: Vec<&str> = raw.split('/').collect();
    if segments.len() > MAX_DIRECTORY_DEPTH {
        return Err(ManifestError::UnsafePath("directory depth exceeded".into()));
    }

    let mut clean_segments = Vec::with_capacity(segments.len());
    for seg in segments {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ManifestError::UnsafePath(
                "empty or traversal segment rejected".into(),
            ));
        }
        if seg.contains(':') {
            return Err(ManifestError::UnsafePath(
                "colon not allowed in portable path segment".into(),
            ));
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(ManifestError::UnsafePath(
                "trailing dot or space in filename rejected".into(),
            ));
        }
        let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
        if WINDOWS_RESERVED.contains(&stem.as_str()) {
            return Err(ManifestError::UnsafePath(format!(
                "reserved filename rejected: {seg}"
            )));
        }
        clean_segments.push(seg);
    }

    Ok(clean_segments.join("/"))
}

fn is_bidi_or_ambiguous(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{061C}'
            | '\u{FEFF}'
    )
}

impl FileManifest {
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.protocol_version != crate::PROTOCOL_VERSION {
            return Err(ManifestError::UnsupportedVersion(self.protocol_version));
        }
        if self.entries.is_empty() {
            return Err(ManifestError::EmptyManifest);
        }
        if self.entries.len() > MAX_MANIFEST_FILES {
            return Err(ManifestError::TooManyFiles);
        }
        if self.total_files != self.entries.len() as u64 {
            return Err(ManifestError::TotalSizeMismatch);
        }

        let mut seen_ids = HashSet::with_capacity(self.entries.len());
        let mut seen_files_ci = HashSet::with_capacity(self.entries.len());
        let mut seen_dirs_ci = HashSet::new();
        let mut sum_bytes: u64 = 0;

        for entry in &self.entries {
            if entry.file_id == 0 || !seen_ids.insert(entry.file_id) {
                return Err(ManifestError::DuplicateFileId(entry.file_id));
            }
            let normalized = sanitize_relative_path(&entry.relative_path)?;
            // Normalize to Unicode NFC and full Unicode lowercase so NFC/NFD equivalents
            // (e.g. "café" U+00E9 vs "cafe\u{0301}") are detected as collisions on APFS/Windows.
            let folded: String = normalized.nfc().collect::<String>().to_lowercase();
            // Reject exact duplicate file path or file colliding with an existing directory prefix
            if seen_dirs_ci.contains(&folded) || !seen_files_ci.insert(folded.clone()) {
                return Err(ManifestError::PathCollision(normalized));
            }
            // Reject any ancestor directory prefix colliding with an existing file path
            let mut prefix = String::new();
            let segments: Vec<&str> = folded.split('/').collect();
            for seg in &segments[..segments.len().saturating_sub(1)] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                if seen_files_ci.contains(&prefix) {
                    return Err(ManifestError::PathCollision(normalized));
                }
                seen_dirs_ci.insert(prefix.clone());
            }
            if let Some(ref digest) = entry.sha256_hex {
                if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ManifestError::InvalidSha256Hex);
                }
            }
            sum_bytes = sum_bytes
                .checked_add(entry.size)
                .ok_or(ManifestError::TotalSizeMismatch)?;
        }

        if sum_bytes != self.total_bytes {
            return Err(ManifestError::TotalSizeMismatch);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_absolute_windows_unc_nul_reserved_bidi_collisions() {
        let bad = [
            "../secret.txt",
            "folder/../../etc/passwd",
            "/etc/passwd",
            "\\windows\\system32\\cmd.exe",
            "C:/Users/root/key",
            "C:foo.txt",
            "\\\\server\\share\\file.txt",
            "file\0.txt",
            "folder/CON.txt",
            "folder/nul",
            "folder/COM1",
            "folder/doc\u{202E}gpj.exe",
            "a//b.txt",
            "file. ",
            "file.",
        ];
        for p in bad {
            assert!(
                sanitize_relative_path(p).is_err(),
                "Malicious path should be rejected: {p:?}"
            );
        }

        // Deep path > 32
        let deep = vec!["dir"; 34].join("/");
        assert!(sanitize_relative_path(&deep).is_err());

        // Safe nested path
        assert_eq!(
            sanitize_relative_path("photos/2026/glacier.png").unwrap(),
            "photos/2026/glacier.png"
        );

        // Case-insensitive collision in manifest rejected
        let m = FileManifest {
            protocol_version: 1,
            total_files: 2,
            total_bytes: 20,
            entries: vec![
                ManifestEntry {
                    file_id: 1,
                    relative_path: "Docs/Report.pdf".into(),
                    size: 10,
                    mime_type: None,
                    sha256_hex: None,
                },
                ManifestEntry {
                    file_id: 2,
                    relative_path: "docs/report.pdf".into(),
                    size: 10,
                    mime_type: None,
                    sha256_hex: None,
                },
            ],
        };
        assert!(matches!(m.validate(), Err(ManifestError::PathCollision(_))));

        // Unicode NFC vs NFD equivalent filenames must be detected as a collision
        let m_unicode = FileManifest {
            protocol_version: 1,
            total_files: 2,
            total_bytes: 20,
            entries: vec![
                ManifestEntry {
                    file_id: 1,
                    relative_path: "docs/caf\u{00E9}.txt".into(),
                    size: 10,
                    mime_type: None,
                    sha256_hex: None,
                },
                ManifestEntry {
                    file_id: 2,
                    relative_path: "docs/cafe\u{0301}.txt".into(),
                    size: 10,
                    mime_type: None,
                    sha256_hex: None,
                },
            ],
        };
        assert!(matches!(
            m_unicode.validate(),
            Err(ManifestError::PathCollision(_))
        ));
    }

    #[test]
    fn rejects_malformed_optional_sha256_hex() {
        let bad_manifest = FileManifest {
            protocol_version: 1,
            total_files: 1,
            total_bytes: 12,
            entries: vec![ManifestEntry {
                file_id: 1,
                relative_path: "doc.txt".into(),
                size: 12,
                mime_type: None,
                sha256_hex: Some("not-a-valid-sha256".into()),
            }],
        };
        assert_eq!(
            bad_manifest.validate(),
            Err(ManifestError::InvalidSha256Hex)
        );

        let good_manifest = FileManifest {
            protocol_version: 1,
            total_files: 1,
            total_bytes: 12,
            entries: vec![ManifestEntry {
                file_id: 1,
                relative_path: "doc.txt".into(),
                size: 12,
                mime_type: None,
                sha256_hex: Some("a".repeat(64)),
            }],
        };
        assert!(good_manifest.validate().is_ok());
    }

    #[test]
    fn file_count_ids_and_byte_totals_must_agree_without_overflow() {
        use ManifestError::*;
        let mut manifest = FileManifest {
            protocol_version: crate::PROTOCOL_VERSION,
            total_files: 0,
            total_bytes: 0,
            entries: vec![],
        };
        assert_eq!(manifest.validate(), Err(EmptyManifest));
        let entry = |id| ManifestEntry {
            file_id: id,
            relative_path: format!("one/two/file-{id}"),
            size: 1,
            mime_type: None,
            sha256_hex: None,
        };
        manifest.entries = vec![entry(1), entry(2)];
        manifest.total_bytes = 2;
        assert_eq!(manifest.validate(), Err(TotalSizeMismatch));
        manifest.total_files = 2;
        assert_eq!(manifest.validate(), Ok(()));
        for id in [0, 1] {
            manifest.entries[1].file_id = id;
            assert_eq!(manifest.validate(), Err(DuplicateFileId(id)));
        }
        manifest.entries[1] = entry(2);
        manifest.total_bytes = 0;
        assert_eq!(manifest.validate(), Err(TotalSizeMismatch));
        manifest.entries[0].size = u64::MAX;
        assert_eq!(manifest.validate(), Err(TotalSizeMismatch));
        manifest.entries = (1..=10_000).map(entry).collect();
        manifest.total_files = 10_000;
        manifest.total_bytes = 10_000;
        assert_eq!(manifest.validate(), Ok(()));
        manifest.entries.push(entry(10_001));
        manifest.total_files += 1;
        manifest.total_bytes += 1;
        assert_eq!(manifest.validate(), Err(TooManyFiles));
    }

    #[test]
    fn portable_path_limits_count_bytes_and_segments_separately() {
        let bytes = "é".repeat(512);
        let deep = format!("{}file", "d/".repeat(31));
        for path in [&bytes, &deep] {
            assert_eq!(sanitize_relative_path(path).unwrap(), *path);
        }
        for path in [
            bytes + "a",
            format!("d/{deep}"),
            "docs/item:part".into(),
            "folder./file".into(),
        ] {
            assert!(matches!(
                sanitize_relative_path(&path),
                Err(ManifestError::UnsafePath(_))
            ));
        }
    }
}
