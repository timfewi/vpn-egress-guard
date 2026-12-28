use vpn_egress_guard::domain::machine::{Decision, Machine, State};

fn selecting() -> Machine<u8> {
    let mut m = Machine::with_session(uuid::Uuid::from_u128(1));
    assert_eq!(m.state(0), State::Unknown);
    assert!(m.select().is_none());
    assert!(m.confirm_close(m.epoch(), true));
    assert_eq!(m.state(0), State::Locked);
    let barrier = m.select().unwrap();
    assert_eq!(m.state(0), State::Unknown);
    assert!(m.confirm_close(barrier, true));
    assert_eq!(m.state(0), State::Selecting);
    m
}

#[test]
fn no_selection_after_a_failed_or_superseded_close() {
    let mut m = selecting();
    let first = m.select().unwrap();
    let next = m.lock();
    assert!(!m.confirm_close(first, true));
    assert!(!m.confirm_close(next, false));
    assert!(!m.confirm_close(next, true));
    assert_eq!(m.state(1), State::Unknown);
    assert!(m.select().is_none());
    let reconcile = m.begin(1, 2).unwrap_err();
    assert!(m.confirm_close(reconcile, true));
    assert_eq!(m.state(2), State::Locked);
}

#[test]
fn stale_observations_never_submit() {
    for event in 0..4 {
        let mut m = selecting();
        let old = m.begin(1, 4).unwrap();
        let barrier = match event {
            0 => m.lock(),
            1 => m.select().unwrap(),
            _ => m.restart(uuid::Uuid::from_u128(2)), // resume also rekeys the session
        };
        assert!(m.confirm_close(barrier, true));
        let state = m.state(5);
        assert_ne!(barrier, old.epoch);
        if event >= 2 {
            assert_ne!(barrier.session, old.epoch.session);
        }
        assert_eq!(m.observe(old, &1, true, 6), Decision::Ignore);
        assert_eq!(m.state(6), state);
    }
}

#[test]
fn only_latest_attempt_for_same_snapshot_can_submit() {
    let mut m = selecting();
    let superseded = m.begin(1, 3).unwrap();
    let latest = m.begin(1, 4).unwrap();
    assert_eq!(m.observe(superseded, &1, true, 5), Decision::Ignore);
    assert_eq!(m.observe(latest, &1, true, 6), Decision::Submit(latest));
    assert_eq!(m.observe(latest, &1, true, 6), Decision::Ignore);
    assert_eq!(m.state(6), State::Verifying);
    m.confirm_grant(latest, Some(99), 7).unwrap();
    let refresh = m.begin(1, 10).unwrap();
    assert_eq!(m.state(98), State::Ready);
    assert_eq!(m.state(99), State::Unknown);
    let barrier = m.expire(99).unwrap();
    assert!(m.confirm_close(barrier, true));
    assert_eq!(m.observe(refresh, &1, true, 100), Decision::Ignore);
    assert_eq!(m.state(100), State::Locked);
}

#[test]
fn write_uncertainty_requires_a_new_close_even_after_lock() {
    for stale in [true, false] {
        let mut m = selecting();
        let t = m.begin(1, 2).unwrap();
        assert_eq!(m.observe(t, &1, true, 3), Decision::Submit(t));
        if stale {
            let barrier = m.lock();
            assert!(m.confirm_close(barrier, true));
        }
        let reconcile = m.confirm_grant(t, stale.then_some(20), 4).unwrap_err();
        assert_eq!(m.state(4), State::Unknown);
        assert!(m.confirm_close(reconcile, true));
        assert_eq!(m.state(4), State::Locked);
    }
}

#[test]
fn changed_identity_path_or_negative_evidence_invalidates() {
    for (after, pass, now) in [(2, true, 2), (1, false, 2), (1, true, 0)] {
        let mut m = selecting();
        let t = m.begin(1, 1).unwrap();
        let Decision::Close(barrier) = m.observe(t, &after, pass, now) else {
            panic!()
        };
        assert!(m.confirm_close(barrier, true));
        assert_eq!(m.state(2), State::Locked);
    }
    let mut m = selecting();
    m.begin(1, 1).unwrap();
    assert!(m.begin(2, 2).is_err());
}
