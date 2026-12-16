//! Bounded, streaming `.zip` extraction for uploaded source code repositories.
//!
//! Unlike the browser installer extractor (which preserves relative `.framework` symlinks and
//! executable bits for signed Chrome bundles), this extractor is hardened for untrusted source
//! archives up to 5 GiB:
//! - Streams entries through a fixed 256 KiB buffer (never buffers entire files in RAM).
//! - Rejects path traversal (`..`, absolute paths, drive prefixes, backslashes, NUL bytes) via
//!   `zip::read::ZipFile::enclosed_name`.
//! - Never creates symlinks or special device/FIFO/socket files (skips and counts them so real
//!   repositories containing e.g. `node_modules/.bin` symlinks still import cleanly).
//! - Verifies every intermediate directory component is a real directory (not a symlink) and opens
//!   output files with `O_NOFOLLOW` on Unix and safe `0o644` permissions (non-executable,
//!   owner-writable so Case deletion always succeeds).
//! - Enforces entry count, single-file size, total extracted size, and hybrid compression-ratio
//!   limits against **actual** decompressed bytes rather than trusting ZIP header metadata.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use zip::result::ZipError;

use crate::{Result, RuntimeError};

/// Default maximum compressed `.zip` upload size (5 GiB).
pub const DEFAULT_MAX_UPLOAD_ZIP_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Default maximum cumulative decompressed size across an extraction (25 GiB).
pub const DEFAULT_MAX_UPLOAD_UNPACK_BYTES: u64 = 25 * 1024 * 1024 * 1024;
/// Default maximum decompressed size of any single file entry (5 GiB).
pub const DEFAULT_MAX_UPLOAD_SINGLE_FILE_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Default maximum number of ZIP entries allowed in a single archive.
pub const DEFAULT_MAX_UPLOAD_ENTRIES: usize = 500_000;
/// Minimum extracted bytes before the aggregate compression-ratio guard engages (256 MiB).
/// Allows tiny highly-compressible fixtures (e.g. JSON/SQL) while halting large zip bombs early.
pub const DEFAULT_MAX_UPLOAD_RATIO_FLOOR_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum allowed `extracted_bytes / archive_file_bytes` ratio once past the floor.
pub const DEFAULT_MAX_UPLOAD_COMPRESSION_RATIO: u64 = 100;

const COPY_BUF_BYTES: usize = 256 * 1024;

/// Safety limits enforced while extracting an uploaded source `.zip` archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceZipExtractLimits {
    pub max_entries: usize,
    pub max_total_bytes: u64,
    pub max_single_file_bytes: u64,
    pub ratio_check_floor_bytes: u64,
    pub max_compression_ratio: u64,
}

impl Default for SourceZipExtractLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_UPLOAD_ENTRIES,
            max_total_bytes: DEFAULT_MAX_UPLOAD_UNPACK_BYTES,
            max_single_file_bytes: DEFAULT_MAX_UPLOAD_SINGLE_FILE_BYTES,
            ratio_check_floor_bytes: DEFAULT_MAX_UPLOAD_RATIO_FLOOR_BYTES,
            max_compression_ratio: DEFAULT_MAX_UPLOAD_COMPRESSION_RATIO,
        }
    }
}

/// Summary returned after safely extracting a source `.zip` archive.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceZipExtractReport {
    pub extracted_files: u64,
    pub extracted_dirs: u64,
    pub extracted_bytes: u64,
    pub skipped_symlinks: u64,
    pub skipped_special_files: u64,
    pub skipped_metadata_entries: u64,
}

/// Extract a `.zip` archive into `dest_root` under strict Zip-Slip, symlink, and zip-bomb limits.
///
/// The caller should pass a private staging directory and delete it on any returned `Err`.
pub fn extract_source_zip_safely(
    zip_path: &Path,
    dest_root: &Path,
    limits: SourceZipExtractLimits,
) -> Result<SourceZipExtractReport> {
    extract_source_zip_safely_with_password(zip_path, dest_root, limits, None)
}

/// Extract a (possibly password-protected) `.zip` archive into `dest_root` under strict Zip-Slip,
/// symlink, and zip-bomb limits. Supports both traditional ZipCrypto and WinZip AES entries; when
/// `password` is supplied, unencrypted entries (such as directory records) are still read normally.
pub fn extract_source_zip_safely_with_password(
    zip_path: &Path,
    dest_root: &Path,
    limits: SourceZipExtractLimits,
    password: Option<&[u8]>,
) -> Result<SourceZipExtractReport> {
    if limits.max_entries == 0 || limits.max_total_bytes == 0 || limits.max_single_file_bytes == 0 {
        return Err(RuntimeError::Denied(
            "source zip extraction limits must be positive".into(),
        ));
    }

    fs::create_dir_all(dest_root)?;
    let root_meta = fs::symlink_metadata(dest_root)?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(RuntimeError::Denied(
            "extraction destination must be a real directory".into(),
        ));
    }
    let canon_dest = fs::canonicalize(dest_root)?;
    let archive_file_bytes = fs::metadata(zip_path)?.len();

    let file = File::open(zip_path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| RuntimeError::Sandbox(format!("invalid zip archive: {e}")))?;

    if archive.len() > limits.max_entries {
        return Err(RuntimeError::Denied(format!(
            "zip archive contains {} entries, exceeding limit of {}",
            archive.len(),
            limits.max_entries
        )));
    }

    let mut report = SourceZipExtractReport::default();
    let mut verified_dirs: HashSet<PathBuf> = HashSet::new();
    verified_dirs.insert(PathBuf::new());
    let mut buf = vec![0u8; COPY_BUF_BYTES];

    for idx in 0..archive.len() {
        let entry_res = match password {
            Some(pw) if !pw.is_empty() => archive.by_index_decrypt(idx, pw),
            _ => archive.by_index(idx),
        };
        let mut entry = entry_res.map_err(|e| match e {
            ZipError::InvalidPassword => RuntimeError::Denied(
                "ZIP 解压密码错误 / provided ZIP password is incorrect".into(),
            ),
            ZipError::UnsupportedArchive(msg) if msg == ZipError::PASSWORD_REQUIRED => {
                RuntimeError::Denied(
                    "ZIP 已加密，请提供解压密码 / ZIP archive is password-protected; please supply a password"
                        .into(),
                )
            }
            ZipError::UnsupportedArchive(msg) => RuntimeError::Denied(format!(
                "zip entry {idx} uses an unsupported archive feature or compression method (only store/deflate are supported): {msg}"
            )),
            other => RuntimeError::Sandbox(format!("zip entry {idx} error: {other}")),
        })?;

        let Some(enclosed_rel) = entry.enclosed_name() else {
            return Err(RuntimeError::Denied(format!(
                "zip entry '{}' attempted path traversal outside destination",
                entry.name()
            )));
        };
        if enclosed_rel.as_os_str().is_empty() {
            continue;
        }
        if matches!(
            enclosed_rel.components().next(),
            Some(Component::Normal(first)) if first == "__MACOSX"
        ) {
            report.skipped_metadata_entries = report.skipped_metadata_entries.saturating_add(1);
            continue;
        }

        let file_type_bits = entry.unix_mode().map(|m| m & 0o170000);
        if entry.is_symlink() || file_type_bits == Some(0o120000) {
            report.skipped_symlinks = report.skipped_symlinks.saturating_add(1);
            continue;
        }
        if matches!(
            file_type_bits,
            Some(0o010000 | 0o020000 | 0o060000 | 0o140000)
        ) {
            report.skipped_special_files = report.skipped_special_files.saturating_add(1);
            continue;
        }

        if entry.is_dir() {
            let created = ensure_real_dir_chain(&canon_dest, &enclosed_rel, &mut verified_dirs)?;
            report.extracted_dirs = report.extracted_dirs.saturating_add(created);
            continue;
        }

        if let Some(parent_rel) = enclosed_rel.parent()
            && !parent_rel.as_os_str().is_empty()
        {
            let created = ensure_real_dir_chain(&canon_dest, parent_rel, &mut verified_dirs)?;
            report.extracted_dirs = report.extracted_dirs.saturating_add(created);
        }

        let out_path = canon_dest.join(&enclosed_rel);
        if let Ok(existing) = fs::symlink_metadata(&out_path)
            && (existing.file_type().is_symlink() || existing.file_type().is_dir())
        {
            return Err(RuntimeError::Denied(format!(
                "zip entry '{}' conflicts with an existing directory or symlink",
                enclosed_rel.display()
            )));
        }

        let mut out_file = open_nofollow_source_file(&out_path)?;
        let mut file_written: u64 = 0;
        loop {
            let n = entry.read(&mut buf).map_err(|err| {
                if password.is_some_and(|pw| !pw.is_empty())
                    && err.kind() == std::io::ErrorKind::InvalidData
                {
                    RuntimeError::Denied(format!(
                        "ZIP 解密或校验失败（请确认解压密码是否正确）/ failed to decrypt zip entry (check password): {err}"
                    ))
                } else {
                    RuntimeError::from(err)
                }
            })?;
            if n == 0 {
                break;
            }
            let chunk_len = n as u64;
            file_written = file_written.saturating_add(chunk_len);
            if file_written > limits.max_single_file_bytes {
                return Err(RuntimeError::Denied(format!(
                    "zip entry '{}' exceeds maximum single-file size limit ({} bytes)",
                    enclosed_rel.display(),
                    limits.max_single_file_bytes
                )));
            }
            report.extracted_bytes = report.extracted_bytes.saturating_add(chunk_len);
            if report.extracted_bytes > limits.max_total_bytes {
                return Err(RuntimeError::Denied(format!(
                    "extracted archive size exceeds limit of {} bytes",
                    limits.max_total_bytes
                )));
            }
            if limits.max_compression_ratio > 0
                && report.extracted_bytes > limits.ratio_check_floor_bytes
                && report.extracted_bytes
                    > archive_file_bytes
                        .max(1)
                        .saturating_mul(limits.max_compression_ratio)
            {
                return Err(RuntimeError::Denied(format!(
                    "zip archive exceeds maximum safe decompression ratio ({}:1)",
                    limits.max_compression_ratio
                )));
            }
            out_file.write_all(&buf[..n])?;
        }
        report.extracted_files = report.extracted_files.saturating_add(1);
    }

    if report.extracted_files == 0 {
        return Err(RuntimeError::Denied(
            "zip archive contains no extractable regular files".into(),
        ));
    }

    Ok(report)
}

fn ensure_real_dir_chain(
    canon_dest: &Path,
    rel_dir: &Path,
    verified_dirs: &mut HashSet<PathBuf>,
) -> Result<u64> {
    if verified_dirs.contains(rel_dir) {
        return Ok(0);
    }
    let mut cur_rel = PathBuf::new();
    let mut created: u64 = 0;
    for comp in rel_dir.components() {
        let Component::Normal(seg) = comp else {
            return Err(RuntimeError::Denied(format!(
                "zip path '{}' contains unsupported directory component",
                rel_dir.display()
            )));
        };
        cur_rel.push(seg);
        if verified_dirs.contains(&cur_rel) {
            continue;
        }
        let abs = canon_dest.join(&cur_rel);
        match fs::symlink_metadata(&abs) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(RuntimeError::Denied(format!(
                        "zip directory '{}' conflicts with a non-directory or symlink",
                        cur_rel.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&abs)?;
                created = created.saturating_add(1);
            }
            Err(err) => return Err(err.into()),
        }
        verified_dirs.insert(cur_rel.clone());
    }
    Ok(created)
}

fn open_nofollow_source_file(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use zip::CompressionMethod;
    use zip::unstable::write::FileOptionsExt;
    use zip::write::SimpleFileOptions;

    fn build_zip(entries: &[(&str, &[u8], Option<u32>, CompressionMethod)]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut writer = zip::ZipWriter::new(Cursor::new(&mut out));
            for (name, data, mode, method) in entries {
                let mut opts = SimpleFileOptions::default().compression_method(*method);
                if let Some(m) = mode {
                    opts = opts.unix_permissions(*m);
                }
                if name.ends_with('/') {
                    writer.add_directory(*name, opts).unwrap();
                } else if mode.is_some_and(|m| (m & 0o170000) == 0o120000) {
                    writer
                        .add_symlink(*name, std::str::from_utf8(data).unwrap(), opts)
                        .unwrap();
                } else {
                    writer.start_file(*name, opts).unwrap();
                    writer.write_all(data).unwrap();
                }
            }
            writer.finish().unwrap();
        }
        out
    }

    #[test]
    fn extracts_valid_zip_skips_symlinks_and_macosx_and_strips_exec_bit() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("repo.zip");
        let dest = tmp.path().join("out");
        let bytes = build_zip(&[
            ("app/", b"", Some(0o40555), CompressionMethod::Stored),
            (
                "app/main.py",
                b"print('hi')\n",
                Some(0o100755),
                CompressionMethod::Deflated,
            ),
            (
                "app/link",
                b"/etc/passwd",
                Some(0o120777),
                CompressionMethod::Stored,
            ),
            (
                "__MACOSX/._main.py",
                b"junk",
                Some(0o100644),
                CompressionMethod::Stored,
            ),
        ]);
        fs::write(&zip_path, bytes).unwrap();

        let rep =
            extract_source_zip_safely(&zip_path, &dest, SourceZipExtractLimits::default()).unwrap();
        assert_eq!(rep.extracted_files, 1);
        assert_eq!(rep.skipped_symlinks, 1);
        assert_eq!(rep.skipped_metadata_entries, 1);
        assert_eq!(
            fs::read_to_string(dest.join("app/main.py")).unwrap(),
            "print('hi')\n"
        );
        assert!(!dest.join("app/link").exists());
        assert!(fs::symlink_metadata(dest.join("app/link")).is_err());
        assert!(!dest.join("__MACOSX").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dest.join("app/main.py"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode & 0o111, 0, "executable bits must be stripped");
        }
    }

    #[test]
    fn rejects_zip_slip_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("evil.zip");
        let dest = tmp.path().join("out");
        let bytes = build_zip(&[("../escape.txt", b"nope", None, CompressionMethod::Stored)]);
        fs::write(&zip_path, bytes).unwrap();

        let err = extract_source_zip_safely(&zip_path, &dest, SourceZipExtractLimits::default())
            .unwrap_err();
        assert!(matches!(err, RuntimeError::Denied(_)));
        assert!(!tmp.path().join("escape.txt").exists());
    }

    #[test]
    fn rejects_zip_bomb_by_total_bytes_and_ratio() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("bomb.zip");
        let dest = tmp.path().join("out");
        let zeros = vec![b'A'; 512 * 1024];
        let bytes = build_zip(&[("big.txt", &zeros, None, CompressionMethod::Deflated)]);
        assert!(bytes.len() < 4096, "fixture should compress heavily");
        fs::write(&zip_path, bytes).unwrap();

        let err_total = extract_source_zip_safely(
            &zip_path,
            &dest,
            SourceZipExtractLimits {
                max_total_bytes: 64 * 1024,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(err_total.to_string().contains("exceeds limit"));

        let dest2 = tmp.path().join("out2");
        let err_ratio = extract_source_zip_safely(
            &zip_path,
            &dest2,
            SourceZipExtractLimits {
                ratio_check_floor_bytes: 32 * 1024,
                max_compression_ratio: 10,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(err_ratio.to_string().contains("decompression ratio"));
    }

    #[test]
    fn rejects_empty_zip_archive() {
        let tmp = tempfile::tempdir().unwrap();
        let zip_path = tmp.path().join("empty.zip");
        let dest = tmp.path().join("out");
        let bytes = build_zip(&[("only_dir/", b"", None, CompressionMethod::Stored)]);
        fs::write(&zip_path, bytes).unwrap();

        let err = extract_source_zip_safely(&zip_path, &dest, SourceZipExtractLimits::default())
            .unwrap_err();
        assert!(err.to_string().contains("no extractable regular files"));
    }

    #[test]
    fn decrypts_aes_and_zipcrypto_archives_and_rejects_missing_or_wrong_password() {
        for use_aes in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let zip_path = tmp.path().join("secret.zip");
            let mut raw = Vec::new();
            {
                let mut writer = zip::ZipWriter::new(Cursor::new(&mut raw));
                writer
                    .add_directory("pkg/", SimpleFileOptions::default())
                    .unwrap();
                let base =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
                let opts = if use_aes {
                    base.with_aes_encryption(zip::AesMode::Aes256, "s3cr3t-pass")
                } else {
                    #[allow(deprecated)]
                    base.with_deprecated_encryption(b"s3cr3t-pass")
                };
                writer.start_file("pkg/app.php", opts).unwrap();
                writer.write_all(b"<?php echo 'ok'; ?>\n").unwrap();
                writer.finish().unwrap();
            }
            fs::write(&zip_path, raw).unwrap();

            let err_missing = extract_source_zip_safely_with_password(
                &zip_path,
                &tmp.path().join("no-pw"),
                SourceZipExtractLimits::default(),
                None,
            )
            .unwrap_err();
            assert!(err_missing.to_string().contains("password-protected"));

            let err_wrong = extract_source_zip_safely_with_password(
                &zip_path,
                &tmp.path().join("bad-pw"),
                SourceZipExtractLimits::default(),
                Some(b"wrong-pass"),
            )
            .unwrap_err();
            assert!(matches!(err_wrong, RuntimeError::Denied(_)));

            let ok_dir = tmp.path().join("ok");
            let rep = extract_source_zip_safely_with_password(
                &zip_path,
                &ok_dir,
                SourceZipExtractLimits::default(),
                Some(b"s3cr3t-pass"),
            )
            .unwrap();
            assert_eq!(rep.extracted_files, 1);
            assert_eq!(
                fs::read_to_string(ok_dir.join("pkg/app.php")).unwrap(),
                "<?php echo 'ok'; ?>\n"
            );
        }
    }
}
