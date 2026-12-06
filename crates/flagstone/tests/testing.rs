//! The test tools, and through them, the calls that work inside a transaction. The pool has one
//! connection, so any of them that needed another would fail.

use flagstone::config::{Collection, Config, Field, Subject};
use flagstone::{ApiError, Flagstone, ListQuery, NewLink, Role, testing};
use serde_json::json;

async fn start() -> Flagstone {
    let server = std::env::var("FLAGSTONE_TEST_DATABASE_URL").expect("run scripts/test.sh");
    let db = testing::database(&server, 1).await.unwrap();
    let dir = std::env::temp_dir().join(format!("fs-testing-{}", uuid::Uuid::new_v4()));
    let config = Config::new("http://127.0.0.1".parse().unwrap())
        .admin_group("admins")
        .files_dir(dir);
    let notes = Collection::new()
        .field("title", Field::string().searchable())
        .field("files", Field::files())
        .permissions(["release"])
        .create([Subject::authenticated()]);
    Flagstone::builder(config)
        .collection("notes", notes)
        .pool(db)
        .tidy(false)
        .build()
        .await
        .unwrap()
}

#[tokio::test]
async fn people_can_be_signed_in_without_a_provider() {
    let fs = start().await;
    let ann = testing::sign_in(&fs, "ann@example.com", &["staff"])
        .await
        .unwrap();
    assert_eq!(ann.principal.groups[0].1, "staff");
    assert!(!ann.principal.is_admin);
    let again = testing::sign_in(&fs, "ann@example.com", &["admins"])
        .await
        .unwrap();
    assert_eq!(again.principal.user_id(), ann.principal.user_id());
    assert_eq!(again.principal.groups.len(), 1);
    assert!(again.principal.is_admin);
    let by_token = fs.authenticate(Some(&ann.token), None, None).await.unwrap();
    assert_eq!(by_token.user_id(), ann.principal.user_id());
}

#[tokio::test]
async fn every_call_in_a_transaction_sees_it_and_needs_no_other_connection() {
    let fs = start().await;
    let ann = testing::sign_in(&fs, "ann@example.com", &[])
        .await
        .unwrap()
        .principal;
    let ben = testing::sign_in(&fs, "ben@example.com", &[])
        .await
        .unwrap()
        .principal;
    let notes = fs.records("notes").unwrap();
    let entry = fs
        .files()
        .unwrap()
        .put(&ann, b"hello".to_vec())
        .await
        .unwrap();
    let mut tx = fs.begin().await.unwrap();
    let tx = &mut tx;
    assert!(notes.may_create_in(tx, &ann).await.unwrap());
    assert_eq!(notes.collection_role_in(tx, &ann).await.unwrap(), None);
    let data = json!({"title": "first", "files": {"a.txt": entry}});
    let id = notes.create_in(tx, &ann, data).await.unwrap().id();
    let patch = json!({"title": "second", "files": null});
    let patched = notes.patch_in(tx, &ann, id, patch, Some(1)).await.unwrap();
    assert_eq!(patched.data(), &json!({"title": "second"}));

    assert_eq!(notes.revisions_in(tx, &ann, id).await.unwrap().len(), 2);
    let first = notes.revision_in(tx, &ann, id, 1).await.unwrap();
    assert_eq!(first.data["title"], "first");
    let file = notes.file_in(tx, &ann, id, Some(1), "files", "a.txt").await;
    assert_eq!(file.unwrap().entry.size, 5);
    notes.require_in(tx, &ann, id, Role::Owner).await.unwrap();
    let release = notes.require_permission_in(tx, &ann, id, "release").await;
    release.unwrap();
    let found = notes.search_in(tx, &ann, "second", &ListQuery::new()).await;
    assert_eq!(found.unwrap().total, 1);
    let sharing = fs.records("notes").unwrap().sharing(id);
    sharing
        .add_link_in(tx, &ann, &NewLink::new(Role::Viewer))
        .await
        .unwrap();
    assert_eq!(sharing.links_in(tx, &ann).await.unwrap().len(), 1);

    // Someone who can't read it finds nothing, and that doesn't spend the transaction.
    macro_rules! hidden {
        ($($call:expr),+) => {$(assert!(matches!($call.await, Err(ApiError::NotFound)));)+};
    }
    hidden!(
        notes.revisions_in(tx, &ben, id),
        notes.revision_in(tx, &ben, id, 1),
        notes.file_in(tx, &ben, id, Some(1), "files", "a.txt"),
        notes.file_in(tx, &ann, id, None, "files", "a.txt"),
        notes.require_in(tx, &ben, id, Role::Viewer),
        notes.require_permission_in(tx, &ben, id, "release"),
        sharing.links_in(tx, &ben)
    );

    let to = ben.user_id().unwrap();
    let moved = notes.transfer_in(tx, &ann, id, to).await.unwrap();
    assert_eq!((moved.row.owner_id, moved.role), (Some(to), Role::Viewer));
    hidden!(notes.require_in(tx, &ann, id, Role::Viewer));
    notes.require_in(tx, &ben, id, Role::Owner).await.unwrap();

    // A write that's refused does.
    let refused = notes.patch_in(tx, &ben, id, json!([]), None).await;
    assert!(matches!(refused, Err(ApiError::BadRequest(_))));
    let spent = notes.get_in(tx, &ben, id).await;
    assert!(matches!(spent, Err(ApiError::Internal(_))));
}
