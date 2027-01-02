use std::collections::BTreeSet;
use std::io;
use std::time::Duration;

use aioduct::__fuzz::clock::MonoTime;
use aioduct::__fuzz::happy_eyeballs::{
    AdmissionOutcome, AttemptOutcome, HAPPY_EYEBALLS_DELAY, HappyEyeballsAction,
    HappyEyeballsEvent, HappyEyeballsMachine, MIN_ATTEMPT_DELAY, RaceOutcome, interleave,
};
use aioduct::error::{AioductError, IoError};

use crate::race_scenarios::FuzzMember;
use crate::runtime_mock::{FuzzAddrSpec, FuzzAttemptOutcome};

// ── Part 5: Direct synchronous `HappyEyeballsMachine` oracle ─────────────────

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzMachineAdmission {
    Ready,
    SkipMember,
    Reroute,
    IoError,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum FuzzMachineOp {
    Start,
    AdvanceAndTimeout {
        delta_ms: u16,
    },
    FireNextTimeout,
    Admit {
        use_arbitrary_id: bool,
        arbitrary_id: u8,
        outcome: FuzzMachineAdmission,
    },
    ImmediateWin {
        use_arbitrary_id: bool,
        arbitrary_id: u8,
    },
    AttemptStarted {
        use_arbitrary_id: bool,
        arbitrary_id: u8,
        skew_ms: i16,
    },
    AttemptStartRevoked {
        use_arbitrary_id: bool,
        arbitrary_id: u8,
    },
    AttemptCompleted {
        use_arbitrary_id: bool,
        index: u8,
        outcome: FuzzAttemptOutcome,
    },
    ParallelAllowed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExpectedFinish {
    Winner(usize),
    Reroute,
    Fatal(AioductError),
    AdmissionFailed(AioductError),
    EmptyAddrs,
}

struct MachineOracleState {
    expected_order: Vec<FuzzMember>,
    next_admit_expected: usize,
    in_flight_admission: Option<usize>,
    expected_start_attempt: Option<usize>,
    active_attempts: BTreeSet<usize>,
    started_ever: BTreeSet<usize>,
    awaiting_start: Option<usize>,
    latest_active: Option<usize>,
    last_observed_start: Option<(usize, MonoTime)>,
    unobserved_since_last_observed: bool,
    parallel_allowed: bool,
    last_retryable: Option<AioductError>,
    expected_finish: Option<ExpectedFinish>,
    saw_finish: bool,
    checked_last_failure: bool,
    started_machine: bool,
}

impl MachineOracleState {
    fn new(expected_order: Vec<FuzzMember>) -> Self {
        Self {
            expected_order,
            next_admit_expected: 0,
            in_flight_admission: None,
            expected_start_attempt: None,
            active_attempts: BTreeSet::new(),
            started_ever: BTreeSet::new(),
            awaiting_start: None,
            latest_active: None,
            last_observed_start: None,
            unobserved_since_last_observed: false,
            parallel_allowed: false,
            last_retryable: None,
            expected_finish: None,
            saw_finish: false,
            checked_last_failure: false,
            started_machine: false,
        }
    }

    fn assert_last_failure_matches(&mut self, machine: &mut HappyEyeballsMachine<FuzzMember>) {
        self.checked_last_failure = true;
        let actual = machine.take_last_failure();
        assert_eq!(
            actual, self.last_retryable,
            "preserved last retryable failure diverged from expected"
        );
    }

    fn drain_and_verify(&mut self, machine: &mut HappyEyeballsMachine<FuzzMember>, now: MonoTime) {
        if !self.started_machine {
            assert!(
                !machine.is_finished(),
                "machine finished before Start event"
            );
            assert_eq!(
                machine.next_timeout(),
                None,
                "machine armed timeout before Start event"
            );
            assert!(
                !machine.awaiting_parallel_gate(),
                "machine awaited parallel gate before Start event"
            );
            assert!(
                machine.poll_action().is_none(),
                "machine emitted action before Start event"
            );
            return;
        }

        while let Some(action) = machine.poll_action() {
            assert!(
                !self.saw_finish,
                "machine emitted action {action:?} after Finish"
            );
            match action {
                HappyEyeballsAction::Admit { id, member } => {
                    assert!(
                        self.in_flight_admission.is_none(),
                        "overlapping Admit({id}) while admission {:?} is in flight",
                        self.in_flight_admission
                    );
                    assert!(
                        self.awaiting_start.is_none(),
                        "Admit({id}) emitted while awaiting start receipt for {:?}",
                        self.awaiting_start
                    );
                    assert_eq!(
                        id, self.next_admit_expected,
                        "Admit id must advance monotonically along interleaved order"
                    );
                    assert_eq!(
                        self.expected_order.get(id).copied(),
                        Some(member),
                        "Admit member mismatch at id {id}"
                    );
                    if id == 1 && !self.active_attempts.is_empty() {
                        assert!(
                            self.parallel_allowed,
                            "candidate 1 admitted while candidate 0 active without ParallelAllowed"
                        );
                    }
                    if let Some((prev_id, prev_at)) = self.last_observed_start {
                        let min_at = prev_at.saturating_add(MIN_ATTEMPT_DELAY);
                        assert!(
                            now >= min_at,
                            "RFC 8305 §5 violation: Admit({id}) at {now:?} < min spacing {min_at:?} after {prev_id}"
                        );
                        if !self.unobserved_since_last_observed
                            && self.active_attempts.contains(&prev_id)
                            && self.latest_active == Some(prev_id)
                        {
                            let stagger_at = prev_at.saturating_add(HAPPY_EYEBALLS_DELAY);
                            assert!(
                                now >= stagger_at,
                                "RFC 8305 §5 violation: Admit({id}) at {now:?} < 250ms stagger {stagger_at:?} while {prev_id} is latest active"
                            );
                        }
                    }
                    self.in_flight_admission = Some(id);
                    self.next_admit_expected += 1;
                }
                HappyEyeballsAction::CancelAdmission { id } => {
                    assert!(
                        self.expected_finish.is_some(),
                        "spurious CancelAdmission({id}) without terminal transition"
                    );
                    assert_eq!(
                        self.in_flight_admission,
                        Some(id),
                        "CancelAdmission({id}) did not match in-flight {:?}",
                        self.in_flight_admission
                    );
                    self.in_flight_admission = None;
                }
                HappyEyeballsAction::StartAttempt {
                    id,
                    member,
                    observe_start,
                } => {
                    assert_eq!(
                        self.expected_start_attempt.take(),
                        Some(id),
                        "unexpected or mismatched StartAttempt({id})"
                    );
                    assert_eq!(self.expected_order.get(id).copied(), Some(member));
                    assert_eq!(
                        observe_start,
                        id + 1 < self.expected_order.len(),
                        "observe_start must be true iff a successor candidate exists"
                    );
                    assert!(
                        self.started_ever.insert(id),
                        "duplicate StartAttempt for id {id}"
                    );
                    assert!(self.active_attempts.insert(id));
                    self.latest_active = Some(id);
                    if observe_start {
                        assert!(self.awaiting_start.is_none());
                        self.awaiting_start = Some(id);
                    }
                }
                HappyEyeballsAction::CancelAttempt { id } => {
                    assert!(
                        self.expected_finish.is_some(),
                        "spurious CancelAttempt({id}) without terminal transition"
                    );
                    assert!(
                        self.in_flight_admission.is_none(),
                        "CancelAttempt({id}) emitted before CancelAdmission({:?})",
                        self.in_flight_admission
                    );
                    assert!(
                        self.active_attempts.remove(&id),
                        "CancelAttempt({id}) for non-active attempt"
                    );
                    if self.latest_active == Some(id) {
                        self.latest_active = None;
                    }
                    if self.awaiting_start == Some(id) {
                        self.awaiting_start = None;
                    }
                }
                HappyEyeballsAction::Finish(outcome) => {
                    self.saw_finish = true;
                    self.awaiting_start = None;
                    self.latest_active = None;
                    assert!(
                        self.active_attempts.is_empty(),
                        "Finish emitted with leaked active attempts: {:?}",
                        self.active_attempts
                    );
                    assert!(
                        self.in_flight_admission.is_none(),
                        "Finish emitted with leaked in-flight admission: {:?}",
                        self.in_flight_admission
                    );
                    assert!(machine.is_finished());
                    assert_eq!(machine.next_timeout(), None);
                    assert!(!machine.awaiting_parallel_gate());

                    match self.expected_finish.take() {
                        Some(ExpectedFinish::Winner(expected_id)) => {
                            assert_eq!(
                                outcome,
                                RaceOutcome::Winner {
                                    id: expected_id,
                                    member: self.expected_order[expected_id],
                                }
                            );
                            assert!(self.started_ever.contains(&expected_id));
                            self.assert_last_failure_matches(machine);
                        }
                        Some(ExpectedFinish::Reroute) => {
                            assert_eq!(outcome, RaceOutcome::Reroute);
                            self.assert_last_failure_matches(machine);
                        }
                        Some(ExpectedFinish::Fatal(expected_err))
                        | Some(ExpectedFinish::AdmissionFailed(expected_err)) => {
                            assert_eq!(
                                outcome,
                                RaceOutcome::Failed(expected_err),
                                "Finish error did not match expected fatal or admission failure"
                            );
                            self.assert_last_failure_matches(machine);
                        }
                        Some(ExpectedFinish::EmptyAddrs) => {
                            assert!(matches!(
                                outcome,
                                RaceOutcome::Failed(AioductError::Io(ref io_err))
                                    if io_err.kind() == io::ErrorKind::AddrNotAvailable
                            ));
                            self.checked_last_failure = true;
                            assert!(machine.take_last_failure().is_none());
                        }
                        None => {
                            assert_eq!(
                                self.next_admit_expected,
                                self.expected_order.len(),
                                "unexpected exhaustion Finish before all candidates were tried"
                            );
                            match &self.last_retryable {
                                Some(expected_err) => {
                                    assert_eq!(
                                        outcome,
                                        RaceOutcome::Failed(expected_err.clone()),
                                        "exhaustion error did not match last retryable failure"
                                    );
                                }
                                None => {
                                    assert_eq!(
                                        outcome,
                                        RaceOutcome::Reroute,
                                        "all-skipped exhaustion must emit RaceOutcome::Reroute"
                                    );
                                }
                            }
                            // Exhaustion consumes last_failure into RaceOutcome::Failed.
                            self.checked_last_failure = true;
                            assert!(
                                machine.take_last_failure().is_none(),
                                "exhaustion must consume last_failure"
                            );
                        }
                    }
                }
            }
        }

        assert!(
            self.expected_start_attempt.is_none(),
            "Admitted(Ready) did not emit StartAttempt({:?})",
            self.expected_start_attempt
        );

        if let Some(pending_finish) = &self.expected_finish {
            assert!(
                self.saw_finish,
                "expected terminal Finish({pending_finish:?}) was not emitted"
            );
        }

        if self.saw_finish {
            assert!(machine.is_finished());
            assert_eq!(machine.next_timeout(), None);
            assert!(!machine.awaiting_parallel_gate());
            return;
        }

        assert!(
            !machine.is_finished(),
            "machine marked finished without emitting Finish action"
        );

        if self.in_flight_admission.is_some() || self.awaiting_start.is_some() {
            assert_eq!(
                machine.next_timeout(),
                None,
                "next_timeout must be None when admitting or awaiting start receipt"
            );
            assert!(
                !machine.awaiting_parallel_gate(),
                "awaiting_parallel_gate must be false while admitting or awaiting start receipt"
            );
        } else if machine.awaiting_parallel_gate() {
            assert!(
                self.expected_order.len() > 1,
                "awaiting_parallel_gate must be false when no second candidate exists"
            );
            assert_eq!(self.next_admit_expected, 1);
            assert!(!self.active_attempts.is_empty());
            assert!(!self.parallel_allowed);
            assert_eq!(machine.next_timeout(), None);
            if let Some((prev_id, prev_at)) = self.last_observed_start {
                let expected_spacing = if !self.unobserved_since_last_observed
                    && self.active_attempts.contains(&prev_id)
                    && self.latest_active == Some(prev_id)
                {
                    HAPPY_EYEBALLS_DELAY
                } else {
                    MIN_ATTEMPT_DELAY
                };
                let required_at = prev_at.saturating_add(expected_spacing);
                assert!(
                    now >= required_at,
                    "awaiting_parallel_gate set at {now:?} before required delay {required_at:?}"
                );
            }
        } else if self.next_admit_expected < self.expected_order.len() {
            let next_timeout = machine.next_timeout();
            assert!(
                next_timeout.is_some(),
                "non-terminal machine stalled with remaining candidates ({}/{})",
                self.next_admit_expected,
                self.expected_order.len()
            );
            assert!(
                self.last_observed_start.is_some(),
                "stagger timeout armed without a prior observed start"
            );
            if let (Some(deadline), Some((prev_id, prev_at))) =
                (next_timeout, self.last_observed_start)
            {
                assert!(
                    deadline > now,
                    "armed next_timeout {deadline:?} must be strictly after now {now:?}"
                );
                let expected_spacing = if !self.unobserved_since_last_observed
                    && self.active_attempts.contains(&prev_id)
                    && self.latest_active == Some(prev_id)
                {
                    HAPPY_EYEBALLS_DELAY
                } else {
                    MIN_ATTEMPT_DELAY
                };
                let expected_deadline = prev_at.saturating_add(expected_spacing);
                assert_eq!(
                    deadline, expected_deadline,
                    "next_timeout {deadline:?} diverged from expected RFC 8305 deadline {expected_deadline:?}"
                );
            }
        } else {
            assert!(
                !self.active_attempts.is_empty(),
                "machine failed to emit exhaustion Finish with no active attempts or remaining candidates"
            );
            assert_eq!(
                machine.next_timeout(),
                None,
                "next_timeout must be None when no candidates remain"
            );
        }
    }
}

pub(crate) fn run_machine_sequence(
    specs: &[FuzzAddrSpec],
    ops: &[FuzzMachineOp],
    near_mono_max: bool,
) {
    let members: Vec<FuzzMember> = specs
        .iter()
        .take(12)
        .enumerate()
        .map(|(spec_idx, spec)| FuzzMember {
            addr: spec.into_socket_addr(),
            spec_idx,
            generation: (spec_idx as u64) + 1,
        })
        .collect();
    let expected_order = interleave(&members);

    let mut machine = HappyEyeballsMachine::new(&members);
    assert_eq!(
        machine.candidates(),
        expected_order.as_slice(),
        "machine candidates must match RFC 8305 interleave"
    );

    let mut now = if near_mono_max {
        MonoTime::MAX
            .checked_sub(Duration::from_millis(500))
            .unwrap_or(MonoTime::ZERO)
    } else {
        MonoTime::ZERO
    };

    let mut oracle = MachineOracleState::new(expected_order);
    oracle.drain_and_verify(&mut machine, now);

    for (step, &op) in ops.iter().take(64).enumerate() {
        match op {
            FuzzMachineOp::Start => {
                if !oracle.started_machine {
                    oracle.started_machine = true;
                    if oracle.expected_order.is_empty() {
                        oracle.expected_finish = Some(ExpectedFinish::EmptyAddrs);
                    }
                }
                machine.handle_event(HappyEyeballsEvent::Start { now });
            }
            FuzzMachineOp::AdvanceAndTimeout { delta_ms } => {
                let delta = Duration::from_millis(u64::from(delta_ms.min(1_000)));
                now = now.saturating_add(delta);
                machine.handle_event(HappyEyeballsEvent::Timeout { now });
            }
            FuzzMachineOp::FireNextTimeout => {
                if let Some(target) = machine.next_timeout() {
                    now = now.max(target);
                }
                machine.handle_event(HappyEyeballsEvent::Timeout { now });
            }
            FuzzMachineOp::Admit {
                use_arbitrary_id,
                arbitrary_id,
                outcome,
            } => {
                let id = if use_arbitrary_id {
                    usize::from(arbitrary_id)
                } else if let Some(id) = oracle.in_flight_admission {
                    id
                } else {
                    usize::from(arbitrary_id)
                };
                let valid = oracle.started_machine
                    && !oracle.saw_finish
                    && oracle.in_flight_admission == Some(id);
                let admit_err = AioductError::Io(IoError::new(
                    io::ErrorKind::WouldBlock,
                    format!("fuzz admit {id}#{step}"),
                ));
                let adm = match outcome {
                    FuzzMachineAdmission::Ready => AdmissionOutcome::Ready,
                    FuzzMachineAdmission::SkipMember => AdmissionOutcome::SkipMember,
                    FuzzMachineAdmission::Reroute => AdmissionOutcome::Reroute,
                    FuzzMachineAdmission::IoError => AdmissionOutcome::Failed(admit_err.clone()),
                };
                if valid {
                    oracle.in_flight_admission = None;
                    match outcome {
                        FuzzMachineAdmission::Reroute => {
                            oracle.expected_finish = Some(ExpectedFinish::Reroute);
                        }
                        FuzzMachineAdmission::IoError => {
                            oracle.expected_finish =
                                Some(ExpectedFinish::AdmissionFailed(admit_err));
                        }
                        FuzzMachineAdmission::Ready => {
                            oracle.expected_start_attempt = Some(id);
                        }
                        FuzzMachineAdmission::SkipMember => {}
                    }
                }
                machine.handle_event(HappyEyeballsEvent::Admitted {
                    id,
                    outcome: adm,
                    now,
                });
            }
            FuzzMachineOp::ImmediateWin {
                use_arbitrary_id,
                arbitrary_id,
            } => {
                let id = if use_arbitrary_id {
                    usize::from(arbitrary_id)
                } else {
                    oracle
                        .latest_active
                        .or_else(|| oracle.active_attempts.iter().next_back().copied())
                        .unwrap_or_else(|| usize::from(arbitrary_id))
                };
                if oracle.started_machine
                    && !oracle.saw_finish
                    && oracle.active_attempts.remove(&id)
                {
                    if oracle.latest_active == Some(id) {
                        oracle.latest_active = None;
                    }
                    if oracle.awaiting_start == Some(id) {
                        oracle.awaiting_start = None;
                    }
                    oracle.expected_finish = Some(ExpectedFinish::Winner(id));
                }
                machine.handle_event(HappyEyeballsEvent::ImmediateWin { id });
            }
            FuzzMachineOp::AttemptStarted {
                use_arbitrary_id,
                arbitrary_id,
                skew_ms,
            } => {
                let id = if use_arbitrary_id {
                    usize::from(arbitrary_id)
                } else {
                    oracle
                        .awaiting_start
                        .unwrap_or_else(|| usize::from(arbitrary_id))
                };
                let at = if skew_ms >= 0 {
                    let ahead = Duration::from_millis(u64::from(skew_ms.unsigned_abs().min(50)));
                    now.saturating_add(ahead)
                } else {
                    let behind = Duration::from_millis(u64::from(skew_ms.unsigned_abs().min(500)));
                    now.checked_sub(behind).unwrap_or(MonoTime::MIN)
                };
                if oracle.started_machine && !oracle.saw_finish && oracle.awaiting_start == Some(id)
                {
                    oracle.awaiting_start = None;
                    let effective_at = oracle
                        .last_observed_start
                        .map_or(at, |(_, prev)| prev.max(at));
                    oracle.last_observed_start = Some((id, effective_at));
                    oracle.unobserved_since_last_observed = false;
                }
                machine.handle_event(HappyEyeballsEvent::AttemptStarted { id, at, now });
            }
            FuzzMachineOp::AttemptStartRevoked {
                use_arbitrary_id,
                arbitrary_id,
            } => {
                let id = if use_arbitrary_id {
                    usize::from(arbitrary_id)
                } else {
                    oracle
                        .awaiting_start
                        .unwrap_or_else(|| usize::from(arbitrary_id))
                };
                if oracle.started_machine && !oracle.saw_finish && oracle.awaiting_start == Some(id)
                {
                    oracle.awaiting_start = None;
                    oracle.unobserved_since_last_observed = true;
                }
                machine.handle_event(HappyEyeballsEvent::AttemptStartRevoked { id, now });
            }
            FuzzMachineOp::AttemptCompleted {
                use_arbitrary_id,
                index,
                outcome,
            } => {
                let id = if use_arbitrary_id || oracle.active_attempts.is_empty() {
                    usize::from(index)
                } else {
                    let pos = usize::from(index) % oracle.active_attempts.len();
                    *oracle.active_attempts.iter().nth(pos).unwrap_or(&0)
                };
                let retryable_err = AioductError::Io(IoError::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("fuzz retryable {id}#{step}"),
                ));
                let fatal_err = AioductError::Io(IoError::new(
                    io::ErrorKind::PermissionDenied,
                    format!("fuzz fatal {id}#{step}"),
                ));
                let mapped = match outcome {
                    FuzzAttemptOutcome::Connected => AttemptOutcome::Connected,
                    FuzzAttemptOutcome::RetryableFailure | FuzzAttemptOutcome::Hang => {
                        AttemptOutcome::RetryableFailure(retryable_err.clone())
                    }
                    FuzzAttemptOutcome::Fatal => AttemptOutcome::Fatal(fatal_err.clone()),
                    FuzzAttemptOutcome::SkipMember => AttemptOutcome::SkipMember,
                    FuzzAttemptOutcome::Reroute => AttemptOutcome::Reroute,
                };
                if oracle.started_machine
                    && !oracle.saw_finish
                    && oracle.active_attempts.remove(&id)
                {
                    if oracle.latest_active == Some(id) {
                        oracle.latest_active = None;
                    }
                    match outcome {
                        FuzzAttemptOutcome::Connected => {
                            oracle.expected_finish = Some(ExpectedFinish::Winner(id));
                        }
                        FuzzAttemptOutcome::Reroute => {
                            oracle.expected_finish = Some(ExpectedFinish::Reroute);
                        }
                        FuzzAttemptOutcome::Fatal => {
                            oracle.expected_finish = Some(ExpectedFinish::Fatal(fatal_err));
                        }
                        FuzzAttemptOutcome::RetryableFailure | FuzzAttemptOutcome::Hang => {
                            oracle.last_retryable = Some(retryable_err);
                        }
                        FuzzAttemptOutcome::SkipMember => {}
                    }
                }
                machine.handle_event(HappyEyeballsEvent::AttemptCompleted {
                    id,
                    outcome: mapped,
                    now,
                });
            }
            FuzzMachineOp::ParallelAllowed => {
                if oracle.started_machine && !oracle.saw_finish {
                    oracle.parallel_allowed = true;
                }
                machine.handle_event(HappyEyeballsEvent::ParallelAllowed { now });
            }
        }

        oracle.drain_and_verify(&mut machine, now);
    }

    if !oracle.checked_last_failure {
        oracle.assert_last_failure_matches(&mut machine);
    } else {
        assert!(
            machine.take_last_failure().is_none(),
            "post-terminal event mutated last_failure"
        );
    }
}
