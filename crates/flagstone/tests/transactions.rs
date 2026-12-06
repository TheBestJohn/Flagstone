//! Changes to several records that all happen or don't (`Flagstone::begin` and the `_in` methods).

mod support;

use std::time::Duration;

use flagstone::principal::{User, Via};
use flagstone::{ApiError, Flagstone, ListQuery, Principal, Role};
use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use support::{Harness, person};
use uuid::Uuid;

/// Someone who has signed in, as a principal with no groups and no admin rights.
async fn principal(h: &Harness, name: &str) -> Principal {
    let token = h.sign_in(person(name, &[])).await;
    let me = h.get("/auth/me", Some(&token)).await.ok(200);
    Principal {
        user: Some(User {
            id: me["user"]["id"].as_str().unwrap().parse().unwrap(),
            kind: "person".into(),
            email: Some(format!("{name}@example.com")),
            email_verified: true,
            name: Some(name.into()),
            is_admin: false,
        }),
        via: Via::Session(Uuid::nil()),
        ..Principal::anonymous()
    }
}

/// A second Flagstone on the same database, with a pool of its own.
async fn beside(h: &Harness, connections: u32, options: &[(&str, &str)]) -> Flagstone {
    let connect =
        h.db.connect_options()
            .as_ref()
            .clone()
            .options(options.iter().copied());
    let pool = PgPoolOptions::new()
        .max_connections(connections)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(connect)
        .await
        .unwrap();
    Flagstone::new(h.config.clone(), pool).unwrap()
}

async fn count(h: &Harness, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&h.db).await.unwrap()
}

#[tokio::test]
async fn changes_in_several_collections_are_saved_together() {
    let h = support::start().await;
    let ann = principal(&h, "ann").await;
    let (decks, notes) = (
        h.fs.records("decks").unwrap(),
        h.fs.records("notes").unwrap(),
    );

    let mut tx = h.fs.begin().await.unwrap();
    let deck = decks
        .create_in(&mut tx, &ann, json!({"title": "Q4", "slug": "q4"}))
        .await
        .unwrap();
    let note = notes
        .create_in(&mut tx, &ann, json!({"body": "made with it"}))
        .await
        .unwrap();
    decks
        .edit_in(&mut tx, &ann, deck.id(), Some(1), |d| {
            let mut d = d.clone();
            d["status"] = json!("issued");
            d
        })
        .await
        .unwrap();
    // The transaction sees its own changes; nothing else does yet.
    let seen = decks.get_in(&mut tx, &ann, deck.id()).await.unwrap();
    assert_eq!((seen.revision(), seen.role), (2, Role::Owner));
    let q = ListQuery::new().filter("slug", "q4");
    assert_eq!(
        decks.list_in(&mut tx, &ann, &q).await.unwrap().items.len(),
        1
    );
    assert!(matches!(
        decks.get(&ann, deck.id()).await,
        Err(ApiError::NotFound)
    ));
    tx.commit().await.unwrap();

    assert_eq!(
        decks.get(&ann, deck.id()).await.unwrap().data()["status"],
        "issued"
    );
    assert_eq!(decks.revisions(&ann, deck.id()).await.unwrap().len(), 2);
    assert_eq!(notes.get(&ann, note.id()).await.unwrap().revision(), 1);
}

#[tokio::test]
async fn dropping_or_rolling_back_undoes_everything_with_its_audit_log() {
    let h = support::start().await;
    let ann = principal(&h, "ann").await;
    let notes = h.fs.records("notes").unwrap();
    let kept = notes.create(&ann, json!({"body": "kept"})).await.unwrap();

    let mut tx = h.fs.begin().await.unwrap();
    notes
        .create_in(&mut tx, &ann, json!({"body": "x"}))
        .await
        .unwrap();
    notes
        .delete_in(&mut tx, &ann, kept.id(), None)
        .await
        .unwrap();
    drop(tx);
    let mut tx = h.fs.begin().await.unwrap();
    notes
        .replace_in(&mut tx, &ann, kept.id(), json!({"body": "y"}), None)
        .await
        .unwrap();
    tx.rollback().await.unwrap();

    let now = notes.get(&ann, kept.id()).await.unwrap();
    assert_eq!((now.revision(), &now.data()["body"]), (1, &json!("kept")));
    assert_eq!(count(&h, "select count(*) from records").await, 1);
    assert_eq!(count(&h, "select count(*) from record_revisions").await, 1);
    assert_eq!(
        count(
            &h,
            "select count(*) from audit where action like 'record.%'"
        )
        .await,
        1
    );
}

#[tokio::test]
async fn a_failed_write_spends_the_transaction() {
    let h = support::start().await;
    let ann = principal(&h, "ann").await;
    let (decks, notes) = (
        h.fs.records("decks").unwrap(),
        h.fs.records("notes").unwrap(),
    );
    decks
        .create(&ann, json!({"title": "First", "slug": "taken"}))
        .await
        .unwrap();

    // A unique conflict (the database refuses it) and a failed check (Flagstone does).
    for bad in [
        json!({"title": "Second", "slug": "taken"}),
        json!({"slug": "no-title"}),
    ] {
        let mut tx = h.fs.begin().await.unwrap();
        let note = notes
            .create_in(&mut tx, &ann, json!({"body": "lost"}))
            .await
            .unwrap();
        let err = decks.create_in(&mut tx, &ann, bad).await.unwrap_err();
        assert!(
            matches!(err, ApiError::Conflict(_) | ApiError::Invalid(_)),
            "{err:?}"
        );
        assert!(
            notes.get_in(&mut tx, &ann, note.id()).await.is_err(),
            "nothing more can be done in it"
        );
        assert!(
            tx.commit().await.is_err(),
            "committing doesn't look like it worked"
        );
        assert!(matches!(
            notes.get(&ann, note.id()).await,
            Err(ApiError::NotFound)
        ));
    }
}

#[tokio::test]
async fn access_rules_hold_inside_a_transaction() {
    let h = support::start().await;
    let (ann, ben) = (principal(&h, "ann").await, principal(&h, "ben").await);
    let notes = h.fs.records("notes").unwrap();
    let hers = notes
        .create(&ann, json!({"body": "private"}))
        .await
        .unwrap();

    let mut tx = h.fs.begin().await.unwrap();
    for _ in 0..2 {
        assert!(matches!(
            notes.get_in(&mut tx, &ben, hers.id()).await,
            Err(ApiError::NotFound)
        ));
        assert!(matches!(
            notes.lock_in(&mut tx, &ben, hers.id(), Role::Viewer).await,
            Err(ApiError::NotFound)
        ));
    }
    // Reads that find nothing don't spend it.
    let his = notes
        .create_in(&mut tx, &ben, json!({"body": "mine"}))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(notes.get(&ben, his.id()).await.is_ok());

    let mut tx = h.fs.begin().await.unwrap();
    assert!(matches!(
        notes.delete_in(&mut tx, &ben, hers.id(), None).await,
        Err(ApiError::NotFound)
    ));
    assert!(tx.commit().await.is_err());
    assert!(notes.get(&ann, hers.id()).await.is_ok());
}

#[tokio::test]
async fn one_connection_is_enough() {
    let h = support::start().await;
    // Not an admin, so the checks look for grants in the database.
    let ann = principal(&h, "ann").await;
    let fs = beside(&h, 1, &[]).await;
    let (decks, notes) = (fs.records("decks").unwrap(), fs.records("notes").unwrap());

    let mut tx = fs.begin().await.unwrap();
    let deck = decks
        .create_in(&mut tx, &ann, json!({"title": "Q4"}))
        .await
        .unwrap();
    decks
        .lock_in(&mut tx, &ann, deck.id(), Role::Editor)
        .await
        .unwrap();
    decks
        .list_in(&mut tx, &ann, &ListQuery::new())
        .await
        .unwrap();
    let note = notes
        .create_in(&mut tx, &ann, json!({"body": "x"}))
        .await
        .unwrap();
    notes
        .delete_in(&mut tx, &ann, note.id(), None)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // The ordinary methods too.
    decks
        .patch(&ann, deck.id(), json!({"status": "draft"}), Some(1))
        .await
        .unwrap();
    decks
        .transfer(&ann, deck.id(), ann.user_id().unwrap())
        .await
        .unwrap();
    decks.delete(&ann, deck.id(), None).await.unwrap();
}

#[tokio::test]
async fn a_lock_makes_others_wait_so_numbers_are_never_given_twice() {
    let h = support::start().await;
    let system = Principal::system();
    let decks = h.fs.records("decks").unwrap();
    let counter = decks
        .create(&system, json!({"title": "counter", "pages": 1}))
        .await
        .unwrap()
        .id();

    let mut jobs = tokio::task::JoinSet::new();
    for n in 0..20 {
        let fs = h.fs.clone();
        jobs.spawn(async move {
            let system = Principal::system();
            let decks = fs.records("decks").unwrap();
            let mut tx = fs.begin().await.unwrap();
            let at = decks
                .lock_in(&mut tx, &system, counter, Role::Editor)
                .await
                .unwrap();
            let next = at.data()["pages"].as_i64().unwrap() + 1;
            decks
                .replace_in(
                    &mut tx,
                    &system,
                    counter,
                    json!({"title": "counter", "pages": next}),
                    Some(at.revision()),
                )
                .await
                .unwrap();
            // Every fourth one changes its mind, and gives its number back.
            if n % 4 == 0 {
                tx.rollback().await.unwrap();
                None
            } else {
                tx.commit().await.unwrap();
                Some(next)
            }
        });
    }
    let mut given: Vec<i64> = jobs.join_all().await.into_iter().flatten().collect();
    given.sort();
    assert_eq!(given, (2..=16).collect::<Vec<i64>>());
}

#[tokio::test]
async fn a_read_the_database_fails_spends_the_transaction() {
    let h = support::start().await;
    let ann = principal(&h, "ann").await;
    let notes = h.fs.records("notes").unwrap();
    let busy = notes.create(&ann, json!({"body": "busy"})).await.unwrap();
    let mut holder = h.fs.begin().await.unwrap();
    notes
        .lock_in(&mut holder, &ann, busy.id(), Role::Editor)
        .await
        .unwrap();

    let impatient = beside(&h, 2, &[("lock_timeout", "200ms")]).await;
    let theirs = impatient.records("notes").unwrap();
    let mut tx = impatient.begin().await.unwrap();
    let lost = theirs
        .create_in(&mut tx, &ann, json!({"body": "lost"}))
        .await
        .unwrap();
    assert!(matches!(
        theirs.lock_in(&mut tx, &ann, busy.id(), Role::Editor).await,
        Err(ApiError::Internal(_))
    ));
    assert!(
        tx.commit().await.is_err(),
        "Postgres would roll this back and call it a commit"
    );
    assert!(matches!(
        notes.get(&ann, lost.id()).await,
        Err(ApiError::NotFound)
    ));
}

#[tokio::test]
async fn a_cancelled_call_spends_the_transaction() {
    let h = support::start().await;
    let ann = principal(&h, "ann").await;
    let notes = h.fs.records("notes").unwrap();
    let busy = notes.create(&ann, json!({"body": "busy"})).await.unwrap();
    let mut holder = h.fs.begin().await.unwrap();
    notes
        .lock_in(&mut holder, &ann, busy.id(), Role::Editor)
        .await
        .unwrap();

    let mut tx = h.fs.begin().await.unwrap();
    let waiting = notes.replace_in(&mut tx, &ann, busy.id(), json!({"body": "late"}), None);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), waiting)
            .await
            .is_err(),
        "it waits for the lock"
    );
    holder.rollback().await.unwrap();
    assert!(tx.commit().await.is_err());
    assert_eq!(
        notes.get(&ann, busy.id()).await.unwrap().data()["body"],
        "busy"
    );
}

/// Why `Tx` keeps track of failures itself: a plain sqlx transaction doesn't report this one.
#[tokio::test]
async fn a_plain_commit_after_a_failed_statement_looks_like_it_worked() {
    let h = support::start().await;
    let mut tx = h.db.begin().await.unwrap();
    sqlx::query("insert into groups (id, name, source) values ($1, 'lost', 'local')")
        .bind(Uuid::now_v7())
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(sqlx::query("select 1 / 0").execute(&mut *tx).await.is_err());
    assert!(tx.commit().await.is_ok(), "no error from the commit");
    assert_eq!(
        count(&h, "select count(*) from groups where name = 'lost'").await,
        0,
        "but nothing was saved"
    );
}
