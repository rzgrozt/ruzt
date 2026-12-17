//! Test-only wake placement for one ring-3 task's empty, timed wait.
use super::{current_cpu, lock_scheduler, Scheduler, ThreadId, ThreadState, CPU_SLOTS};

pub(super) fn arm(sched: &mut Scheduler, id: ThreadId, origin: usize) -> Option<usize> {
    let user = sched.threads[id].user.as_ref()?;
    if user.name != "consoled" {
        return None;
    }
    let destination = (0..CPU_SLOTS)
        .find(|&slot| slot != origin && sched.cpus[slot].is_some())
        .expect("ring-3 migration fixture requires another online CPU");
    let task = &mut sched.threads[id];
    assert!(task.migratable);
    // This blocked thread is no longer in any ready queue and the scheduler
    // lock is held until FXSAVE finishes. Normal timeout wake-up will queue
    // it on the destination. Prevent other idle CPUs stealing it before
    // the test observes the actual transfer.
    task.cpu = destination;
    task.migratable = false;
    Some(destination)
}

pub(super) fn verify_resume(id: ThreadId, origin: usize, destination: usize) {
    let mut guard = lock_scheduler();
    let sched = guard.as_mut().expect("scheduler initialized");
    assert_eq!(current_cpu(), destination);
    assert_eq!(sched.cpu(destination).current, id);
    assert!(
        sched.threads.iter().any(|thread| {
            thread
                .user
                .as_ref()
                .is_some_and(|user| user.name == "rootsrv")
                && matches!(thread.state, ThreadState::BlockedRecv(_))
        }),
        "peer must have an outstanding receive while the console migrates"
    );
    sched.threads[id].migratable = true;
    crate::serial_println!("SMP ring-3 timed wait migrated from CPU {origin} to CPU {destination}");
}
