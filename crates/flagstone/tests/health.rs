//! Health checks, and who can read the metrics.

mod support;

use flagstone::{NewJob, api::admin, keys::NewKey};
use serde_json::{Value, json};
use support::*;

#[tokio::test]
async fn ready_means_the_database_and_files_work() {
    let dir = std::env::temp_dir().join(format!("fs-ready-{}", uuid::Uuid::new_v4()));
    let files = format!("[files]\ndir = {:?}", dir.display().to_string());
    let h = start_with(COLLECTIONS, &files).await;
    h.get("/healthz", None).await.ok(200);
    assert_eq!(h.get("/readyz", None).await.ok(200), "ready");
    let moved = dir.with_extension("moved");
    std::fs::rename(&dir, &moved).unwrap();
    let r = h.get("/readyz", None).await;
    let text = r.body.to_string();
    assert_eq!(r.code(), "unavailable");
    assert!(
        !text.contains("fs-ready"),
        "it doesn't say where things are"
    );
    std::fs::rename(&moved, &dir).unwrap();
    h.fs.ready().await.unwrap();
    h.db.close().await;
    h.get("/readyz", None).await.ok(503);
    h.get("/healthz", None).await.ok(200);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn only_admins_and_metrics_keys_can_read_the_metrics() {
    // The requests limit checks tokens too, and mustn't refuse metrics keys.
    let h = start_with(
        COLLECTIONS,
        "[limits]\nrequests = { count = 99, per = \"1h\" }",
    )
    .await;
    let ann = h.sign_in(person("ann", &[])).await;
    let boss = h.sign_in(person("admin", &[])).await;
    h.get("/metrics", None).await.ok(401);
    h.get("/metrics", Some(&ann)).await.ok(403);
    h.get("/metrics", Some("fsk_wrong")).await.ok(401);

    let bot = json!({"name": "prometheus"});
    let bot = h
        .post("/admin/service-accounts", Some(&boss), bot)
        .await
        .ok(201);
    let path = format!(
        "/admin/users/{}/api-keys",
        bot["user"]["id"].as_str().unwrap()
    );
    let key = json!({"name": "scrape", "audience": "metrics"});
    let key = h.post(&path, Some(&boss), key).await.ok(201);
    let key = key["token"].as_str().unwrap();
    for other in [
        json!({"name": "x", "audience": "mcp"}),
        json!({"name": "x"}),
    ] {
        let other = h.post(&path, Some(&boss), other).await.ok(201);
        let r = h.get("/metrics", other["token"].as_str()).await;
        assert!([401, 403].contains(&r.status.as_u16()));
    }
    let bad = json!({"name": "x", "audience": "a b"});
    h.post(&path, Some(&boss), bad).await.ok(400);
    h.get("/auth/me", Some(key)).await.ok(401);
    h.get("/admin/users", Some(key)).await.ok(401);

    // A person's own key for metrics doesn't work, whatever the host lets them make.
    let p = h.fs.authenticate(Some(&ann), None, None).await.unwrap();
    let new = NewKey {
        name: "mine".into(),
        audience: Some("metrics".into()),
        expires_in: None,
    };
    let mine = h.fs.keys().create(&p, &new).await.unwrap();
    h.get("/metrics", Some(&mine.token)).await.ok(401);

    let jobs = h.fs.jobs();
    for _ in 0..3 {
        jobs.add(&NewJob::new("x", Value::Null)).await.unwrap();
    }
    sqlx::query(
        "update jobs set failed_at = now() where id = (select min(id::text)::uuid from jobs)",
    )
    .execute(&h.db)
    .await
    .unwrap();
    sqlx::query("update jobs set run_at = now() - interval '90 seconds'")
        .execute(&h.db)
        .await
        .unwrap();
    let text = h.get("/metrics", Some(key)).await.ok(200);
    let text = text.as_str().unwrap();
    let value = |name: &str| -> f64 {
        let line = text
            .lines()
            .find_map(|l| l.strip_prefix(&format!("flagstone_{name} ")));
        line.unwrap_or_else(|| panic!("no {name} in {text}"))
            .parse()
            .unwrap()
    };
    assert_eq!(value("jobs{state=\"waiting\"}"), 2.0);
    assert_eq!(value("jobs{state=\"failed\"}"), 1.0);
    assert!((90.0..100.0).contains(&value("job_late_seconds")));
    assert_eq!((value("sessions"), value("users")), (2.0, 3.0));
    assert!(value("requests_total{status=\"4xx\"}") >= 8.0);
    assert!(value("request_seconds_total") > 0.0);
    assert!(value("database_connections") >= 1.0);
    h.get("/metrics", Some(&boss)).await.ok(200);

    let id = bot["user"]["id"].as_str().unwrap().parse().unwrap();
    admin::issue_api_key(&h.db, id, "plain", None, None)
        .await
        .unwrap();
    let off = json!({"disabled": true});
    h.patch(&format!("/admin/users/{id}"), Some(&boss), off)
        .await
        .ok(200);
    h.get("/metrics", Some(key)).await.ok(401);
}
