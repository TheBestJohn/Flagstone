//! Background jobs, jobs that repeat, and events.

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flagstone::audit::Entry;
use flagstone::{ApiError, NewJob, Principal, Workers};
use serde_json::{Value, json};
use support::*;

const LONG: Duration = Duration::from_secs(3600);

type Log = Arc<Mutex<Vec<String>>>;

fn said(log: &Log) -> Vec<String> {
    std::mem::take(&mut log.lock().unwrap())
}

async fn count(h: &Harness, sql: &'static str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "select count(*) from jobs where {sql}"
    )))
    .fetch_one(&h.db)
    .await
    .unwrap()
}

async fn run(h: &Harness, sql: &'static str) {
    sqlx::query(sql).execute(&h.db).await.unwrap();
}

async fn until(what: impl Fn() -> bool) {
    for _ in 0..300 {
        if what() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("it didn't happen in time");
}

#[tokio::test]
async fn jobs_run_once_and_are_saved_with_the_change() {
    let h = start().await;
    let log = Log::default();
    let l = log.clone();
    let workers = Workers::new(h.fs.clone()).job("say", move |job| {
        l.lock().unwrap().push(job.payload["it"].to_string());
        async { Ok(()) }
    });
    let jobs = h.fs.jobs();
    let say = |n: i32| NewJob::new("say", json!({"it": n}));
    let mut tx = h.fs.begin().await.unwrap();
    jobs.add_in(&mut tx, &say(1)).await.unwrap();
    tx.rollback().await.unwrap();
    let mut tx = h.fs.begin().await.unwrap();
    jobs.add_in(&mut tx, &say(2)).await.unwrap();
    assert_eq!(workers.run_due().await.unwrap(), 0, "not until it's saved");
    tx.commit().await.unwrap();
    let later = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
    jobs.add(&say(3).run_at(later)).await.unwrap();
    jobs.add(&NewJob::new("unknown", Value::Null))
        .await
        .unwrap();
    assert_eq!(workers.run_due().await.unwrap(), 1);
    assert_eq!(workers.run_due().await.unwrap(), 0);
    assert_eq!(said(&log), ["2"]);
    assert_eq!(count(&h, "true").await, 2);
}

#[tokio::test]
async fn failures_and_panics_are_tried_again_then_kept() {
    let h = start().await;
    let workers = Workers::new(h.fs.clone())
        .job("bad", |job| async move {
            assert_eq!(job.last_attempt, job.attempt == 2);
            anyhow::bail!("no\0 luck")
        })
        .job("early", |_| -> std::future::Ready<anyhow::Result<()>> {
            panic!("before")
        })
        .job("late", |_| async { panic!("during") });
    let jobs = h.fs.jobs();
    for kind in ["bad", "early", "late"] {
        let job = NewJob::new(kind, Value::Null).attempts(2);
        jobs.add(&job).await.unwrap();
    }
    assert_eq!(workers.run_due().await.unwrap(), 3);
    let waiting = "run_at between now() + interval '5 seconds' and now() + interval '10 seconds'";
    assert_eq!(count(&h, waiting).await, 3);
    assert_eq!(workers.run_due().await.unwrap(), 0);
    run(&h, "update jobs set run_at = now()").await;
    assert_eq!(workers.run_due().await.unwrap(), 3);

    let admin = h.sign_in(person("admin", &[])).await;
    let ann = h.sign_in(person("ann", &[])).await;
    let path = "/admin/jobs/failed";
    h.get(path, None).await.ok(401);
    h.get(path, Some(&ann)).await.ok(403);
    let failed = h.get(path, Some(&admin)).await.ok(200);
    let failed = failed["jobs"].as_array().unwrap();
    assert_eq!(failed.len(), 3);
    let bad = failed.iter().find(|j| j["kind"] == "job:bad").unwrap();
    assert_eq!(
        (&bad["error"], &bad["attempts"]),
        (&json!("no luck"), &json!(2))
    );
    let others = failed.iter().filter(|j| j["kind"] != "job:bad");
    assert!(
        others
            .clone()
            .all(|j| j["error"].as_str().unwrap().contains("panicked"))
    );

    let one = format!("{path}/{}", bad["id"].as_str().unwrap());
    let retry = format!("{one}/retry");
    h.post(&retry, Some(&ann), Value::Null).await.ok(403);
    h.delete(&one, Some(&ann)).await.ok(403);
    h.post(&retry, Some(&admin), Value::Null).await.ok(204);
    h.post(&retry, Some(&admin), Value::Null).await.ok(404);
    h.delete(&one, Some(&admin)).await.ok(404);
    assert_eq!(workers.run_due().await.unwrap(), 1);
    for job in others {
        let one = format!("{path}/{}", job["id"].as_str().unwrap());
        h.delete(&one, Some(&admin)).await.ok(204);
    }
    assert_eq!(count(&h, "failed_at is not null").await, 0);
    run(&h, "update jobs set failed_at = now() - interval '31 days'").await;
    flagstone::db::tidy(&h.db).await.unwrap();
    assert_eq!(count(&h, "true").await, 0);
}

#[tokio::test]
async fn a_unique_job_waits_once_but_isnt_lost_while_one_runs() {
    let h = start().await;
    let job = || NewJob::new("index", Value::Null).unique("a");
    let fs = h.fs.clone();
    let runs = Arc::new(AtomicUsize::new(0));
    let r = runs.clone();
    let workers = Workers::new(h.fs.clone()).job("index", move |_| {
        let (fs, first) = (fs.clone(), r.fetch_add(1, Ordering::SeqCst) == 0);
        async move {
            if first {
                // Something changes while this runs, so it has to run again. And this fails.
                let job = NewJob::new("index", Value::Null).unique("a");
                assert!(fs.jobs().add(&job).await.unwrap().is_some());
                assert!(fs.jobs().add(&job).await.unwrap().is_none());
                anyhow::bail!("failed");
            }
            Ok(())
        }
    });
    let jobs = h.fs.jobs();
    assert!(jobs.add(&job()).await.unwrap().is_some());
    assert!(jobs.add(&job()).await.unwrap().is_none());
    assert!(jobs.add(&job().unique("b")).await.unwrap().is_some());
    assert_eq!(workers.run_due().await.unwrap(), 3);
    assert_eq!(count(&h, "true").await, 0);

    // A failed one can't be tried again while the same one waits.
    jobs.add(&job()).await.unwrap();
    run(&h, "update jobs set failed_at = now()").await;
    jobs.add(&job()).await.unwrap();
    let system = Principal::system();
    let failed = jobs.failed(&system, 10).await.unwrap();
    let retried = jobs.retry(&system, failed[0].id).await;
    assert!(matches!(retried, Err(ApiError::Conflict(_))), "{retried:?}");
}

#[tokio::test]
async fn many_workers_run_each_job_once() {
    let h = start().await;
    let log = Log::default();
    let mut running = vec![];
    for _ in 0..2 {
        let l = log.clone();
        let workers = Workers::new(h.fs.clone()).job("n", move |job| {
            let l = l.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(3)).await;
                l.lock().unwrap().push(job.payload.to_string());
                Ok(())
            }
        });
        let poll = Duration::from_millis(20);
        running.push(workers.poll(poll).start().await.unwrap());
    }
    for n in 0..60 {
        h.fs.jobs().add(&NewJob::new("n", json!(n))).await.unwrap();
    }
    until(|| log.lock().unwrap().len() >= 60).await;
    for r in running {
        assert!(r.stop(Duration::from_secs(5)).await);
    }
    let mut all = said(&log);
    all.sort();
    all.dedup();
    assert_eq!(all.len(), 60);
    assert_eq!(count(&h, "true").await, 0);
}

#[tokio::test]
async fn a_long_job_is_kept_and_a_lost_one_is_stopped() {
    let h = start().await;
    let (started, ended) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let make = |wait: u64| {
        let (s, e) = (started.clone(), ended.clone());
        Workers::new(h.fs.clone())
            .poll(Duration::from_millis(20))
            .lease(Duration::from_millis(400))
            .job("slow", move |_| {
                s.fetch_add(1, Ordering::SeqCst);
                let e = e.clone();
                async move {
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                    e.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            })
    };
    let counts = || (started.load(Ordering::SeqCst), ended.load(Ordering::SeqCst));
    // Three times as long as the lease, with others looking for it.
    h.fs.jobs()
        .add(&NewJob::new("slow", Value::Null))
        .await
        .unwrap();
    let running = make(1200).start().await.unwrap();
    until(|| counts().1 == 1).await;
    assert!(running.stop(Duration::from_secs(5)).await);
    assert_eq!(counts(), (1, 1));

    // Taken by another run, so this one is stopped, and doesn't remove it.
    h.fs.jobs()
        .add(&NewJob::new("slow", Value::Null))
        .await
        .unwrap();
    let running = make(1500).start().await.unwrap();
    until(|| counts().0 == 2).await;
    run(
        &h,
        "update jobs set lease = gen_random_uuid(), leased_until = now() + interval '1 hour'",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1800)).await;
    assert!(running.stop(Duration::from_secs(5)).await);
    assert_eq!((counts(), count(&h, "true").await), ((2, 1), 1));
}

#[tokio::test]
async fn jobs_survive_a_server_stopping_but_not_forever() {
    let h = start().await;
    let started = Arc::new(AtomicUsize::new(0));
    let s = started.clone();
    let workers = Workers::new(h.fs.clone())
        .poll(Duration::from_millis(20))
        .lease(Duration::from_millis(300))
        .job("stuck", move |_| {
            s.fetch_add(1, Ordering::SeqCst);
            std::future::pending()
        });
    let job = NewJob::new("stuck", Value::Null).attempts(2);
    h.fs.jobs().add(&job).await.unwrap();
    for n in 1..=2 {
        let running = workers.clone().start().await.unwrap();
        until(|| started.load(Ordering::SeqCst) == n).await;
        if n == 1 {
            drop(running);
        } else {
            assert!(!running.stop(Duration::from_millis(50)).await, "it's stuck");
        }
    }
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(workers.run_due().await.unwrap(), 1, "only gives up");
    assert_eq!(started.load(Ordering::SeqCst), 2);
    let failed = h.fs.jobs().failed(&Principal::system(), 10).await.unwrap();
    assert_eq!(failed[0].attempts, 2);
    assert!(
        failed[0]
            .error
            .as_deref()
            .unwrap()
            .contains("server stopped")
    );
}

#[tokio::test]
async fn repeating_jobs_run_once_however_many_servers_or_misses() {
    let h = start().await;
    let runs = Arc::new(AtomicUsize::new(0));
    let make = |every: Duration| {
        let r = runs.clone();
        Workers::new(h.fs.clone()).every("tidy", every, move |_| {
            r.fetch_add(1, Ordering::SeqCst);
            async { anyhow::bail!("always") }
        })
    };
    let (a, b) = (make(LONG), make(LONG));
    let (x, y) = tokio::join!(a.run_due(), b.run_due());
    assert_eq!(x.unwrap() + y.unwrap(), 1);
    assert_eq!(a.run_due().await.unwrap(), 0);
    // Many were missed.
    for _ in 0..6 {
        run(
            &h,
            "update job_schedules set next_at = now() - interval '2 days'",
        )
        .await;
        run(&h, "update jobs set run_at = now()").await;
        assert_eq!(a.run_due().await.unwrap(), 1);
    }
    assert_eq!(runs.load(Ordering::SeqCst), 7);
    assert_eq!(
        count(&h, "failed_at is not null").await,
        1,
        "only the latest"
    );

    // More often now, so it doesn't wait for the hour.
    make(Duration::from_secs(5)).register().await.unwrap();
    let soon: bool =
        sqlx::query_scalar("select next_at < now() + interval '6 seconds' from job_schedules")
            .fetch_one(&h.db)
            .await
            .unwrap();
    assert!(soon);
    Workers::new(h.fs.clone()).register().await.unwrap();
    assert_eq!(count(&h, "true").await, 0);
    assert!(make(Duration::ZERO).start().await.is_err());
}

#[tokio::test]
async fn events_come_with_changes_and_only_for_those_saved() {
    let h = start().await;
    let token = h.sign_in(person("ann", &["staff"])).await;
    let log = Log::default();
    let note = |log: &Log, name: &'static str| {
        let log = log.clone();
        move |e: flagstone::Event| {
            let record = e.record_id.is_some();
            assert!(
                e.id > 0 && e.at <= jiff::Timestamp::now() + jiff::SignedDuration::from_secs(5)
            );
            log.lock()
                .unwrap()
                .push(format!("{name} {} {record}", e.action));
            async { Ok(()) }
        }
    };
    let workers = Workers::new(h.fs.clone())
        .on("all", ["record.*", "app.x"], note(&log, "all"))
        .on("exact", ["record.update"], note(&log, "exact"));
    let before = json!({"body": "before there were any handlers"});
    h.post("/api/c/notes", Some(&token), before).await.ok(201);
    workers.register().await.unwrap();

    let system = Principal::system();
    let notes = h.fs.records("notes").unwrap();
    let made = notes.create(&system, json!({"body": "a"})).await.unwrap();
    let mut tx = h.fs.begin().await.unwrap();
    notes
        .create_in(&mut tx, &system, json!({"body": "undone"}))
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    let same = notes.replace(&system, made.id(), json!({"body": "a"}), None);
    same.await.unwrap();
    let change = notes.replace(&system, made.id(), json!({"body": "b"}), None);
    change.await.unwrap();
    h.sign_in(person("ann", &[])).await;
    let mut tx = h.fs.begin().await.unwrap();
    h.fs.record_in(&mut tx, &system, Entry::new("app.x"))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = h.fs.begin().await.unwrap();
    let forged = h.fs.record_in(&mut tx, &system, Entry::new("user.update"));
    forged.await.unwrap_err();
    drop(tx);

    assert_eq!(workers.run_due().await.unwrap(), 4);
    let mut got = said(&log);
    got.sort();
    let want = [
        "all app.x false",
        "all record.create true",
        "all record.update true",
        "exact record.update true",
    ];
    assert_eq!(got, want);

    // One that's gone stops getting them, and what it hadn't handled is removed.
    notes.create(&system, json!({"body": "c"})).await.unwrap();
    let left = Workers::new(h.fs.clone()).on("exact", ["record.*"], note(&log, "exact"));
    assert_eq!(left.run_due().await.unwrap(), 0);
    notes.create(&system, json!({"body": "d"})).await.unwrap();
    assert_eq!(left.run_due().await.unwrap(), 1);
    assert_eq!(said(&log), ["exact record.create true"]);
    assert_eq!(count(&h, "true").await, 0);
}

#[tokio::test]
async fn two_handlers_for_one_kind_is_a_mistake() {
    let h = start().await;
    let workers = Workers::new(h.fs.clone())
        .job("a", |_| async { Ok(()) })
        .job("a", |_| async { Ok(()) });
    assert!(workers.start().await.is_err());
}
