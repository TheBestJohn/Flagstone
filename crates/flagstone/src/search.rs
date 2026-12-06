//! Searching a collection's `searchable` fields. Use [`Records::search`](crate::Records::search).
//!
//! Only records someone can read are found, counted or shown in a preview, by the same SQL as
//! lists. Words match by their stem, such as `test` and `testing`, in the `[search]` language.
//! `"quoted words"` have to be together, `or` finds either, and `-word` leaves some out.
//!
//! Postgres limits how many words it can index. The first 10,000 characters of all of a record's
//! string, enum and array fields count most, then the first 100,000 of its text fields. Both go
//! through the fields in order of name, and nothing after that can be found.

use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

use crate::config::{Collection, Config, FieldType};
use crate::records::Record;

/// Some of a record's text, in pieces. Join them, and mark those that matched. It's as people
/// wrote it, so escape it in HTML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Piece {
    pub text: String,
    pub matched: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    #[serde(flatten)]
    pub record: Record,
    pub preview: Vec<Piece>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hits {
    /// The best matches first.
    pub items: Vec<Hit>,
    /// How many there are in all, of those that can be read.
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
    pub next_offset: Option<i64>,
}

/// Around what matched, in a preview from Postgres. Private-use characters, which are taken out
/// of the text first.
const START: char = '\u{e000}';
const STOP: char = '\u{e001}';

/// How to search one collection. It's all SQL made from checked names, with nothing from users.
pub(crate) struct Search {
    pub language: String,
    /// The text of a record `r`, for previews.
    text: String,
    /// The words of a record `r`.
    words: String,
    /// Changes when `words` does.
    pub spec: String,
}

impl Search {
    /// `None` if nothing in the collection is searchable.
    pub(crate) fn new(config: &Config, c: &Collection) -> Option<Search> {
        let part = |long: bool, most: u32| {
            // Field names passed config::valid_name: a-z, 0-9 and _.
            let fields: Vec<String> = c
                .fields
                .iter()
                .filter(|(_, f)| f.searchable && (f.kind == FieldType::Text) == long)
                .map(|(name, _)| format!("coalesce(r.data ->> '{name}', '')"))
                .collect();
            let all = fields.join(" || ' ' || ");
            (!all.is_empty()).then(|| format!("left({all}, {most})"))
        };
        let parts = [(part(false, 10_000), 'A'), (part(true, 100_000), 'D')];
        let parts: Vec<(String, char)> = parts
            .into_iter()
            .filter_map(|(text, weight)| Some((text?, weight)))
            .collect();
        if parts.is_empty() {
            return None;
        }
        // Config::check allows only a-z and _ in it.
        let language = format!("'{}'::regconfig", config.search.language);
        let text: Vec<&str> = parts.iter().map(|(text, _)| text.as_str()).collect();
        let text = text.join(" || ' ' || ");
        let words: Vec<String> = parts
            .iter()
            .map(|(text, weight)| format!("setweight(to_tsvector({language}, {text}), '{weight}')"))
            .collect();
        let words = words.join(" || ");
        let hash = Sha256::digest(words.as_bytes());
        let spec = hash[..8].iter().map(|b| format!("{b:02x}")).collect();
        Some(Search {
            language,
            text,
            words,
            spec,
        })
    }

    /// A preview of the record `r`, where `q` is the query.
    pub(crate) fn preview(&self) -> String {
        format!(
            "ts_headline({}, translate({}, '{START}{STOP}', ''), q,
               'StartSel={START}, StopSel={STOP}, MaxFragments=2, MaxWords=24, MinWords=8, FragmentDelimiter=\" … \"')",
            self.language, self.text
        )
    }

    /// Updates a record's words, in the transaction that changed it.
    pub(crate) async fn save(&self, conn: &mut PgConnection, id: Uuid) -> Result<(), sqlx::Error> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "insert into record_search (record_id, revision, spec, words)
             select r.id, r.revision, $2, {} from records r where r.id = $1
             on conflict (record_id) do update
               set revision = excluded.revision, spec = excluded.spec, words = excluded.words",
            self.words
        )))
        .bind(id)
        .bind(&self.spec)
        .execute(conn)
        .await?;
        Ok(())
    }
}

/// Makes the words for records that don't have them, or whose are out of date, and removes those
/// that aren't needed. Records being changed are left for their own change, or the next time.
pub async fn refresh(db: &PgPool, config: &Config) -> Result<u64, sqlx::Error> {
    config
        .check()
        .map_err(|e| sqlx::Error::Protocol(e.to_string()))?;
    let mut made = 0;
    let mut searchable = vec![];
    for (name, c) in &config.collections {
        let Some(search) = Search::new(config, c) else {
            continue;
        };
        searchable.push(name.clone());
        // A literal, so that the collection's partial index can be used. See Records::push_select.
        let find = format!(
            "select r.id from records r
             where r.collection = '{name}' and r.deleted_at is null
               and not exists (select 1 from record_search s where s.record_id = r.id
                               and s.revision = r.revision and s.spec = $1)
             and ($2::uuid is null or r.id > $2)
             order by r.id limit 100 for no key update of r skip locked"
        );
        // Once through them in order. A server with other settings may be changing them back.
        let mut after: Option<Uuid> = None;
        loop {
            let mut tx = db.begin().await?;
            let ids: Vec<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(find.as_str()))
                .bind(&search.spec)
                .bind(after)
                .fetch_all(&mut *tx)
                .await?;
            for id in &ids {
                search.save(&mut tx, *id).await?;
            }
            tx.commit().await?;
            made += ids.len() as u64;
            match ids.last() {
                Some(last) => after = Some(*last),
                None => break,
            }
        }
    }
    sqlx::query(
        "delete from record_search s using records r
         where r.id = s.record_id and (r.deleted_at is not null or not (r.collection = any($1)))",
    )
    .bind(&searchable)
    .execute(db)
    .await?;
    Ok(made)
}

/// Splits up a preview from Postgres.
pub(crate) fn pieces(preview: &str) -> Vec<Piece> {
    let mut out = vec![];
    for (i, part) in preview.split(START).enumerate() {
        let (hit, rest) = match part.split_once(STOP) {
            Some((hit, rest)) if i > 0 => (hit, rest),
            _ => ("", part),
        };
        for (text, matched) in [(hit, true), (rest, false)] {
            if !text.is_empty() {
                let text = text.to_string();
                out.push(Piece { text, matched });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn previews_are_split_at_what_matched() {
        let show = |preview: &str| -> String {
            let mark = |p: &Piece| match p.matched {
                true => format!("[{}]", p.text),
                false => p.text.clone(),
            };
            pieces(preview).iter().map(mark).collect()
        };
        assert_eq!(show("a \u{e000}b\u{e001} c"), "a [b] c");
        assert_eq!(show("\u{e000}a\u{e001}\u{e000}b\u{e001}"), "[a][b]");
        assert_eq!(show("<b>a</b>"), "<b>a</b>");
        assert_eq!(show(""), "");
    }
}
