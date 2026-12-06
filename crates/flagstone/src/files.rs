//! Files in records. A `files` field maps paths to entries, `{"figures/rig.png": {"sha256": "...",
//! "size": 1234, "type": "image/png"}}`, and the contents are on disk, named by their SHA-256. So
//! each revision of a record lists exactly the files it had, and the same contents are kept once.
//!
//! Knowing a hash gives nobody the file:
//!
//! - to list a file in a record, you must have uploaded it in the last 24 hours, or the record must
//!   already list it, now or in a revision it keeps;
//! - to read one, you need to be able to read a record that lists it, at the revision you ask for.
//!
//! To add a file over the REST API:
//!
//! 1. Send the contents as the body of `POST /api/files`. The answer is `{"sha256", "size"}`.
//! 2. Within 24 hours, put that in a record's `files` field under a path, with a `type` if you want one.
//!
//! Uploading needs someone signed in (a session or an API key), an editor's share link, or the
//! system principal. Without `[files]`, the upload route is a 404. Files are sent as downloads, so a browser never
//! runs one as a page of the site. Files that no record has ever listed are removed after 24 hours; the
//! rest are kept, including those of deleted records. If you serve a file from your own handler, set
//! your own headers: its contents and type come from whoever uploaded it.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use axum::body::Body;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::Flagstone;
use crate::access::Role;
use crate::audit::{self, Entry};
use crate::config::{Collection, Field, FieldType, FileStore};
use crate::error::{ApiError, ApiResult, FieldError};
use crate::principal::{Principal, Via};

/// One file in a `files` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    /// The SHA-256 of the contents, in lowercase hex.
    pub sha256: String,
    pub size: i64,
    /// The media type to serve it as. Whoever writes the record says what it is.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

/// A file read from a record (see [`crate::Records::file`]).
#[derive(Debug)]
pub struct Attachment {
    pub entry: FileEntry,
    pub file: tokio::fs::File,
}

impl Attachment {
    /// The contents, as a response body.
    pub fn into_body(self) -> Body {
        Body::from_stream(futures_util::stream::try_unfold(
            self.file,
            |mut file| async move {
                let mut chunk = vec![0u8; 64 * 1024];
                let n = file.read(&mut chunk).await?;
                chunk.truncate(n);
                Ok::<_, std::io::Error>((n > 0).then_some((chunk, file)))
            },
        ))
    }
}

/// The folder the contents are in: `ab/cdef...` for each file, and `tmp/` for uploads under way.
pub struct Store {
    dir: PathBuf,
    max: u64,
}

impl Store {
    pub(crate) fn open(config: &FileStore) -> anyhow::Result<Store> {
        let tmp = config.dir.join("tmp");
        std::fs::create_dir_all(&tmp).with_context(|| format!("making {}", tmp.display()))?;
        Ok(Store {
            dir: config.dir.clone(),
            max: config.max_file_bytes,
        })
    }

    /// `sha256` has always been checked by then: it's one we made, or it came from a checked record.
    fn path(&self, sha256: &str) -> PathBuf {
        self.dir.join(&sha256[..2]).join(&sha256[2..])
    }

    /// Moves a finished upload into place, so that it's still there after a crash.
    async fn place(&self, tmp: &Path, sha256: &str) -> anyhow::Result<()> {
        let to = self.path(sha256);
        let parent = to.parent().expect("a folder");
        tokio::fs::create_dir_all(parent).await?;
        tokio::fs::rename(tmp, &to).await?;
        for dir in [parent, &self.dir] {
            tokio::fs::File::open(dir).await?.sync_all().await?;
        }
        Ok(())
    }
}

/// An upload under way, deleted if it isn't moved into place.
struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Uploading. Get one with [`Flagstone::files`].
pub struct Files<'a> {
    fs: &'a Flagstone,
    store: &'a Store,
}

impl<'a> Files<'a> {
    pub(crate) fn new(fs: &'a Flagstone) -> ApiResult<Self> {
        let store = fs.store.as_ref().ok_or(ApiError::NotFound)?;
        Ok(Files { fs, store })
    }

    /// Stores some contents (a `Vec<u8>`, a request's `Body`, ...) and gives the entry to put in a
    /// `files` field, without a type. This principal then has 24 hours to list it in a record. It
    /// takes someone signed in, an editor's share link, or the system principal.
    pub async fn put(&self, p: &Principal, contents: impl Into<Body>) -> ApiResult<FileEntry> {
        let who = uploaders(p);
        if who.is_empty() {
            return Err(ApiError::signed_out());
        }
        let tmp = Temp(self.store.dir.join("tmp").join(Uuid::now_v7().to_string()));
        let mut out = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp.0)
            .await
            .context("starting an upload")?;
        let mut hash = Sha256::new();
        let mut size = 0u64;
        let mut contents = contents.into().into_data_stream();
        while let Some(chunk) = contents.next().await {
            let chunk =
                chunk.map_err(|e| ApiError::bad(format!("the upload stopped part way: {e}")))?;
            size += chunk.len() as u64;
            if size > self.store.max {
                return Err(ApiError::TooLarge(self.store.max));
            }
            hash.update(&chunk);
            out.write_all(&chunk).await.context("writing an upload")?;
        }
        out.flush().await.context("writing an upload")?;
        out.sync_all().await.context("writing an upload")?;
        drop(out);
        let entry = FileEntry {
            sha256: hash.finalize().iter().map(|b| format!("{b:02x}")).collect(),
            size: size as i64,
            content_type: None,
        };

        let mut tx = self.fs.db.begin().await?;
        lock(&mut tx, &entry.sha256).await?;
        self.store
            .place(&tmp.0, &entry.sha256)
            .await
            .context("storing an upload")?;
        sqlx::query("insert into files (sha256, size) values ($1, $2) on conflict do nothing")
            .bind(&entry.sha256)
            .bind(entry.size)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "insert into file_uploads (sha256, uploader) select $1, unnest($2::text[])
             on conflict (sha256, uploader) do update set at = now()",
        )
        .bind(&entry.sha256)
        .bind(&who)
        .execute(&mut *tx)
        .await?;
        audit::write(
            &mut *tx,
            p,
            Entry::new("file.upload").detail(json!({"sha256": entry.sha256, "size": entry.size})),
        )
        .await?;
        tx.commit().await?;
        Ok(entry)
    }

    /// Only for an entry from a record the caller may read: this checks nothing.
    pub(crate) async fn open(&self, entry: FileEntry) -> ApiResult<Attachment> {
        let file = tokio::fs::File::open(self.store.path(&entry.sha256))
            .await
            .with_context(|| format!("opening file {}", entry.sha256))?;
        Ok(Attachment { entry, file })
    }
}

/// The names a principal's uploads are kept under.
fn uploaders(p: &Principal) -> Vec<String> {
    let mut who = vec![];
    if matches!(p.via, Via::System) {
        who.push("system".to_string());
    }
    if let Some(id) = p.user_id() {
        who.push(format!("user:{id}"));
    }
    if let Some(share) = p.share.as_ref().filter(|s| s.role >= Role::Editor) {
        who.push(format!("share:{}", share.id));
    }
    who
}

/// Held by whoever is storing or removing these contents, until their transaction ends, so a file
/// can't be removed just after it's been stored again.
async fn lock(conn: &mut PgConnection, sha256: &str) -> Result<(), sqlx::Error> {
    sqlx::query("select pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(sha256)
        .execute(conn)
        .await?;
    Ok(())
}

// In records ------------------------------------------------------------------------------------

/// A relative path with no way out of its folder.
fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 400
        && !path.chars().any(|c| c.is_control() || c == '\\')
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// Checks the shape of a `files` field. Whether its files may be listed is up to [`check`].
pub(crate) fn check_shape(field: &Field, value: &Value) -> Result<(), String> {
    let Some(map) = value.as_object() else {
        return Err("should be an object of paths and files".into());
    };
    if let Some(max) = field.max_items.filter(|m| map.len() > *m) {
        return Err(format!("should have at most {max} files"));
    }
    for (path, entry) in map {
        if !valid_path(path) {
            return Err(format!(
                "has the path {path:?}: use a relative one, up to 400 bytes, without . or .. parts or backslashes"
            ));
        }
        let entry = FileEntry::deserialize(entry)
            .map_err(|_| format!("{path}: a file is {{sha256, size}} and optionally type"))?;
        let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
        if entry.sha256.len() != 64 || !entry.sha256.bytes().all(hex) {
            return Err(format!("{path}: sha256 should be 64 lowercase hex digits"));
        }
        if let Some(t) = &entry.content_type {
            let ok = |b: u8| b.is_ascii_graphic() || b == b' ';
            if t.is_empty() || t.len() > 100 || !t.contains('/') || !t.bytes().all(ok) {
                return Err(format!(
                    "{path}: type should be a media type, like image/png"
                ));
            }
        }
    }
    Ok(())
}

/// Every file some record data lists, with its field and path.
fn listed(c: &Collection, data: &Value) -> Vec<(String, String, FileEntry)> {
    let mut out = vec![];
    for (name, _) in c.fields.iter().filter(|(_, f)| f.kind == FieldType::Files) {
        for (path, entry) in data
            .get(name)
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if let Ok(entry) = FileEntry::deserialize(entry) {
                out.push((name.clone(), path.clone(), entry));
            }
        }
    }
    out
}

/// One file from a record's data.
pub(crate) fn find(c: &Collection, data: &Value, field: &str, path: &str) -> Option<FileEntry> {
    let declared = c.fields.get(field)?;
    if declared.kind != FieldType::Files {
        return None;
    }
    // Data from before the field was a `files` field hasn't been checked.
    let value = data.get(field)?;
    check_shape(declared, value).ok()?;
    FileEntry::deserialize(value.get(path)?).ok()
}

/// Checks this principal may list every file in `data`, which has passed the schema's checks.
/// `record` is the record being changed and its data now. Gives the hashes for [`link`], and holds
/// those files against being cleaned up until the transaction ends.
pub(crate) async fn check(
    conn: &mut PgConnection,
    c: &Collection,
    p: &Principal,
    record: Option<(Uuid, &Value)>,
    data: &Value,
) -> ApiResult<Vec<String>> {
    let wanted = listed(c, data);
    if wanted.is_empty() {
        return Ok(vec![]);
    }
    let hashes: BTreeSet<String> = wanted.iter().map(|(_, _, e)| e.sha256.clone()).collect();
    let hashes: Vec<String> = hashes.into_iter().collect();
    let stored: Vec<(String, i64)> = sqlx::query_as(
        "select sha256, size from files where sha256 = any($1) order by sha256 for key share",
    )
    .bind(&hashes)
    .fetch_all(&mut *conn)
    .await?;
    let stored: HashMap<String, i64> = stored.into_iter().collect();

    let mut allowed: HashSet<String> = if matches!(p.via, Via::System) {
        stored.keys().cloned().collect()
    } else {
        let uploaded: Vec<String> = sqlx::query_scalar(
            "select sha256 from file_uploads
             where sha256 = any($1) and uploader = any($2) and at > now() - interval '24 hours'",
        )
        .bind(&hashes)
        .bind(uploaders(p))
        .fetch_all(&mut *conn)
        .await?;
        uploaded.into_iter().collect()
    };
    if let Some((id, current)) = record {
        allowed.extend(listed(c, current).into_iter().map(|(_, _, e)| e.sha256));
        // Without revisions, a file the record used to list can't be read any more.
        if c.revisions {
            let before: Vec<String> = sqlx::query_scalar(
                "select sha256 from record_files where record_id = $1 and sha256 = any($2)",
            )
            .bind(id)
            .bind(&hashes)
            .fetch_all(&mut *conn)
            .await?;
            allowed.extend(before);
        }
    }

    let mut errors = vec![];
    for (field, path, entry) in wanted {
        let message = match stored.get(&entry.sha256) {
            Some(size) if allowed.contains(&entry.sha256) => {
                if *size == entry.size {
                    continue;
                }
                format!("{path}: size should be {size}")
            }
            // The same answer whether or not it exists.
            _ => format!("{path}: upload this file first"),
        };
        errors.push(FieldError { field, message });
    }
    if errors.is_empty() {
        Ok(hashes)
    } else {
        Err(ApiError::Invalid(errors))
    }
}

/// Notes that a record lists these files, so they're kept.
pub(crate) async fn link(
    conn: &mut PgConnection,
    record: Uuid,
    hashes: &[String],
) -> Result<(), sqlx::Error> {
    if hashes.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "insert into record_files (record_id, sha256) select $1, unnest($2::text[])
         on conflict do nothing",
    )
    .bind(record)
    .bind(hashes)
    .execute(conn)
    .await?;
    Ok(())
}

/// Lets this principal list the files in `data`, as if they'd just uploaded them. Only for data
/// they can read: they could download the files and upload them again anyway.
pub(crate) async fn reuse(
    conn: &mut PgConnection,
    c: &Collection,
    p: &Principal,
    record: Uuid,
    data: &Value,
) -> Result<(), sqlx::Error> {
    let hashes: BTreeSet<String> = listed(c, data)
        .into_iter()
        .map(|(_, _, e)| e.sha256)
        .collect();
    let hashes: Vec<String> = hashes.into_iter().collect();
    for uploader in uploaders(p) {
        // Only stored ones: data from before its field was a `files` field hasn't been checked.
        sqlx::query(
            "insert into file_uploads (sha256, uploader) select f.sha256, $2 from files f
             join record_files r on r.sha256 = f.sha256 and r.record_id = $3
             where f.sha256 = any($1) on conflict (sha256, uploader) do update set at = now()",
        )
        .bind(&hashes)
        .bind(&uploader)
        .bind(record)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

// Checking --------------------------------------------------------------------------------------

/// What [`Flagstone::verify_files`] found. The files are given by their SHA-256.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FileCheck {
    /// How many files were read, and their size in all.
    pub files: u64,
    pub bytes: u64,
    /// Not in the folder.
    pub missing: Vec<String>,
    /// There, but with other contents, or they can't be read.
    pub damaged: Vec<String>,
}

impl FileCheck {
    pub fn ok(&self) -> bool {
        self.missing.is_empty() && self.damaged.is_empty()
    }
}

pub(crate) async fn verify(fs: &Flagstone) -> anyhow::Result<FileCheck> {
    let mut found = FileCheck::default();
    let Some(store) = &fs.store else {
        return Ok(found);
    };
    // Those are never removed, so this can run while the server does.
    let mut after = String::new();
    loop {
        let some: Vec<(String, i64)> = sqlx::query_as(
            "select f.sha256, f.size from files f
             where f.sha256 > $1 and exists (select 1 from record_files r where r.sha256 = f.sha256)
             order by f.sha256 limit 500",
        )
        .bind(&after)
        .fetch_all(&fs.db)
        .await?;
        let Some((last, _)) = some.last() else {
            return Ok(found);
        };
        after = last.clone();
        for (sha256, size) in some {
            match contents(&store.path(&sha256)).await {
                Ok((hash, read)) if hash == sha256 && i64::try_from(read) == Ok(size) => {
                    found.files += 1;
                    found.bytes += read;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => found.missing.push(sha256),
                _ => found.damaged.push(sha256),
            }
        }
    }
}

/// A file's SHA-256 and size.
async fn contents(path: &Path) -> std::io::Result<(String, u64)> {
    let mut file = tokio::fs::File::open(path).await?;
    let (mut hash, mut size) = (Sha256::new(), 0);
    let mut chunk = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        hash.update(&chunk[..n]);
        size += n as u64;
    }
    let hash = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    Ok((hash, size))
}

// Cleaning up -----------------------------------------------------------------------------------

const UNUSED: &str = "not exists (select 1 from record_files r where r.sha256 = f.sha256)
    and not exists (select 1 from file_uploads u where u.sha256 = f.sha256)";

/// Removes files uploaded over 24 hours ago that no record has ever listed, and what's left of
/// uploads that never finished. Gives the number of files removed.
pub async fn tidy(fs: &Flagstone) -> anyhow::Result<usize> {
    let Some(store) = &fs.store else {
        return Ok(0);
    };
    sqlx::query("delete from file_uploads where at < now() - interval '24 hours'")
        .execute(&fs.db)
        .await?;
    let unused: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "select f.sha256 from files f where {UNUSED}"
    )))
    .fetch_all(&fs.db)
    .await?;
    let mut removed = 0;
    for sha256 in &unused {
        if remove(fs, store, sha256).await? {
            removed += 1;
        }
    }
    let mut tmp = tokio::fs::read_dir(store.dir.join("tmp")).await?;
    while let Some(file) = tmp.next_entry().await? {
        // It may finish, and be gone, while we look.
        let Ok(meta) = file.metadata().await else {
            continue;
        };
        let age = meta.modified()?.elapsed().unwrap_or_default();
        if age > Duration::from_secs(24 * 3600) {
            let _ = tokio::fs::remove_file(file.path()).await;
        }
    }
    Ok(removed)
}

async fn remove(fs: &Flagstone, store: &Store, sha256: &str) -> anyhow::Result<bool> {
    let mut tx = fs.db.begin().await?;
    lock(&mut tx, sha256).await?;
    // This waits for a record being saved with the file. Once that's saved, the foreign key from
    // record_files stops the delete (this statement's own check can be too old to see it).
    let deleted = sqlx::query(sqlx::AssertSqlSafe(format!(
        "delete from files f where f.sha256 = $1 and {UNUSED}"
    )))
    .bind(sha256)
    .execute(&mut *tx)
    .await;
    match deleted {
        Ok(done) if done.rows_affected() == 0 => return Ok(false),
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("23503") => return Ok(false),
        Err(e) => return Err(e.into()),
    }
    // Before the commit, while the lock still keeps anyone from storing it again.
    match tokio::fs::remove_file(store.path(sha256)).await {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    tx.commit().await?;
    Ok(true)
}

pub(crate) fn spawn_tidy(fs: Flagstone) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(Duration::from_secs(600));
        loop {
            every.tick().await;
            if let Err(e) = tidy(&fs).await {
                tracing::warn!(error = format!("{e:#}"), "tidying the files failed");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_stay_in_their_folder() {
        for ok in [
            "a.png",
            "figures/rig 2.png",
            "Übersicht.svg",
            "..a/b..",
            ".hidden",
        ] {
            assert!(valid_path(ok), "{ok}");
        }
        let long = "a".repeat(401);
        for bad in [
            "", "/a", "a/", "a//b", ".", "..", "../a", "a/../b", "a/./b", "a\\b", "a\nb", "a\0",
            &long,
        ] {
            assert!(!valid_path(bad), "{bad:?}");
        }
    }
}
