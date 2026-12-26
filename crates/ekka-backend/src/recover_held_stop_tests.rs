//! The stop of a desk an interrupted job holds: sent to the one sandbox the
//! Enclave names, never for another change, held to that sandbox through a
//! restart, and the job's hold is never the adapter's to end.
use super::*;

/// `rig()` with its desk held by an interrupted job on its own sandbox id.
async fn held() -> Rig {
    let r = rig().await;
    let id = r.desk_id(DESK);
    let mut e = r.w.enc.lock().unwrap();
    e.busy.insert(DESK.into());
    e.interrupted.insert(DESK.into(), id);
    drop(e);
    r
}

fn stops_open(r: &Rig) -> usize {
    r.w.enc.lock().unwrap().stops.len()
}

fn owed(r: &Rig, n: u64) -> bool {
    let rec = r.r.store().get(&rid(n)).unwrap().unwrap();
    rec.release_pending.is_some()
}

/// Make the desk's sandbox another one, under the same name.
fn replace_sandbox(r: &Rig) {
    let mut g = r.w.gw.lock().unwrap();
    let meta = g
        .sandboxes
        .get_mut(DESK)
        .unwrap()
        .metadata
        .as_mut()
        .unwrap();
    meta.id = "7f1c2d3e-0000-4000-8000-0000000000ee".into();
}

#[tokio::test]
async fn a_held_desk_is_stopped_once_and_the_enclave_keeps_the_jobs_hold() {
    let r = held().await;
    let a = r.stop(DESK, 1).await;
    assert_eq!(a.outcome, Outcome::Ready, "{a:?}");
    assert_eq!(r.sent("StopSandbox"), [rid(1)]);
    let calls = r.w.enc.lock().unwrap().calls();
    let ask = &calls
        .iter()
        .find(|(m, _)| m == "runner_desk_stop_claim")
        .unwrap()
        .1;
    assert_eq!(
        *ask,
        json!({ "desk": DESK, "operation_id": rid(1), "call_id": op_id(1) })
    );
    let end = &calls.last().unwrap().1;
    assert_eq!(end["read_back"]["sandbox_id"], r.desk_id(DESK).as_str());
    assert!(stops_open(&r) == 0 && !owed(&r, 1));
    assert!(r.w.enc.lock().unwrap().busy.contains(DESK));
    // A redelivery of the same call repeats its answer and sends nothing.
    assert_eq!(r.stop(DESK, 1).await.outcome, Outcome::Ready);
    assert_eq!(r.sent("StopSandbox"), [rid(1)]);
}

/// Every other change stays refused, and never even asks for the stop claim.
#[tokio::test]
async fn a_start_or_a_delete_of_a_held_desk_is_refused_as_before() {
    let r = held().await;
    for (n, op) in [(1, Operation::Start), (2, Operation::Delete)] {
        let a = r.call(op, DESK, n, b"", &signed(n, "write", None)).await;
        assert_eq!(a.code, Some(Code::DeskBusy), "{op:?}: {a:?}");
    }
    let calls = r.w.enc.lock().unwrap().calls();
    assert!(calls.iter().all(|(m, _)| m != "runner_desk_stop_claim"));
    assert!(r.sent("StartSandbox").is_empty() && r.sent("DeleteSandbox").is_empty());
}

/// An unproven hold, and an Enclave too old to know the claim: refused
/// `DESK_BUSY`, nothing sent, nothing owed.
#[tokio::test]
async fn a_stop_the_enclave_does_not_allow_is_desk_busy_as_before() {
    for old in [false, true] {
        let r = held().await;
        {
            let mut e = r.w.enc.lock().unwrap();
            e.no_stop_claim = old;
            if !old {
                e.interrupted.clear();
            }
        }
        let a = r.stop(DESK, 1).await;
        assert_eq!(a.code, Some(Code::DeskBusy), "old={old}: {a:?}");
        assert!(r.sent("StopSandbox").is_empty() && !owed(&r, 1));
    }
}

/// The desk's sandbox is not the one the job was admitted on: nothing is
/// sent, and the claim ends.
#[tokio::test]
async fn a_replaced_sandbox_is_never_stopped_for_the_old_one() {
    let r = held().await;
    replace_sandbox(&r);
    let a = r.stop(DESK, 1).await;
    assert_eq!(a.code, Some(Code::DeskBusy), "{a:?}");
    assert!(r.sent("StopSandbox").is_empty());
    assert!(stops_open(&r) == 0 && !owed(&r, 1));
}

/// The claim was taken and its answer lost: nothing is sent, and the claim is
/// released, so it does not keep the desk from recovery.
#[tokio::test]
async fn a_stop_claim_whose_answer_is_lost_is_released_and_sends_nothing() {
    let r = held().await;
    r.w.enc.lock().unwrap().lose_stop_answer = true;
    let a = r.stop(DESK, 1).await;
    assert_eq!(a.code, Some(Code::BackendUnavailable), "{a:?}");
    assert!(r.sent("StopSandbox").is_empty());
    assert!(stops_open(&r) == 0 && !owed(&r, 1));
}

/// The stop's reply is lost and the adapter restarts: the next status
/// re-issues the same request to the SAME sandbox and settles it. With the
/// sandbox replaced meanwhile it sends nothing and stays running, and a marker
/// for the new sandbox does not settle it.
#[tokio::test]
async fn an_interrupted_stop_is_continued_on_its_own_sandbox_only() {
    for replaced in [false, true] {
        let mut r = held().await;
        r.w.gw
            .lock()
            .unwrap()
            .lose_reply
            .insert("StopSandbox".into());
        assert_eq!(r.stop(DESK, 1).await.outcome, Outcome::Running);
        r.w.gw.lock().unwrap().lose_reply.clear();
        assert_eq!(stops_open(&r), 1, "open until it is settled");
        r.restart();
        if replaced {
            replace_sandbox(&r);
            assert_eq!(r.status(DESK, 2).await.outcome, Outcome::Running);
            assert_eq!(r.sent("StopSandbox"), [rid(1)], "never to another sandbox");
            r.marker(&rid(1), DESK, |_| {});
            r.advance(Duration::hours(2));
            r.status(DESK, 3).await;
            assert_eq!(r.state(&rid(1)), State::Running);
            assert_eq!(stops_open(&r), 1);
            continue;
        }
        r.status(DESK, 2).await;
        assert_eq!(r.sent("StopSandbox"), [rid(1), rid(1)]);
        assert_eq!(r.answer_of(&rid(1)).outcome, Outcome::Ready);
        assert!(stops_open(&r) == 0 && !owed(&r, 1));
    }
}

/// Stopped between its claim and its send: never sent, and the claim ends.
#[tokio::test]
async fn a_held_stop_never_sent_is_not_applied_and_its_claim_ends() {
    let r = held().await;
    let route = Route {
        operation: Operation::Stop,
        desk: Some(DESK.into()),
        provider: None,
    };
    let rec = crate::store::running(&route, DESK, &rid(1), &op_id(1), b"", "token", at(NOW));
    r.r.store().begin(&rec).unwrap();
    r.w.enc.lock().unwrap().stops.insert(DESK.into(), rid(1));
    r.status(DESK, 2).await;
    assert_eq!(r.answer_of(&rid(1)).code, Some(Code::NotApplied));
    assert!(r.sent("StopSandbox").is_empty());
    assert_eq!(stops_open(&r), 0);
}
