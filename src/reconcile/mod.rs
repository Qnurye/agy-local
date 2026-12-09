pub mod execute;
pub mod observe;
pub mod plan;
pub mod snapshot;

use time::OffsetDateTime;

pub use execute::{Executor, Report, StepError, StepFailure};
pub use observe::{Observed, observe};
pub use plan::{FailureKind, Plan, PlanError, Step, plan};

use crate::domain::{Generation, Policy, Snapshot, Target, TxnCommand, TxnFile, TxnGoal};
use crate::legacy::LegacyFindings;
use crate::system::{Machine, SysError};

#[derive(Clone, Debug)]
pub struct Request {
    pub command: TxnCommand,
    pub target: Target,
    pub now: OffsetDateTime,
}

#[derive(Debug)]
pub struct Outcome {
    pub report: Report,
    pub generation: Option<Generation>,
    pub legacy: LegacyFindings,
    pub recovered: Option<TxnCommand>,
    pub residue: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("system access failed before any change: {0}")]
    System(#[from] SysError),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error("{error}")]
    Failed {
        error: Box<StepError>,
        residue: Vec<String>,
        report: Box<Report>,
    },
    #[error("{} step(s) failed: {}", .errors.len(), .errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Incomplete {
        errors: Vec<StepError>,
        residue: Vec<String>,
        report: Box<Report>,
    },
}

impl EngineError {
    pub fn residue(&self) -> &[String] {
        match self {
            EngineError::Failed { residue, .. } | EngineError::Incomplete { residue, .. } => residue,
            _ => &[],
        }
    }
}

pub fn converge(m: &Machine<'_>, request: &Request) -> Result<Outcome, EngineError> {
    let recovered = recover(m, request.now)?;
    let observed = observe(m, request.target.legacy_ca_sha256())?;
    let plan = plan::plan(&observed, &request.target, request.now)?;
    let mut executor = Executor::new(m, request.now, true);
    let mut residue = plan.residue.clone();
    let created_state_dir = !observed.state_dir;
    if !plan.steps.is_empty() {
        let txn = snapshot::begin(
            m,
            snapshot::capture(&observed),
            request.command,
            goal_of(&request.target, plan.generation),
            request.now,
        )
        .inspect_err(|_| {
            if created_state_dir {
                let _ = m.files.remove_dir_all(&m.layout.state_dir);
            }
        })?;
        drive(m, &txn, &plan, &mut executor, request.now).inspect_err(|_| {
            if created_state_dir {
                let _ = m.files.remove_dir_if_empty(&m.layout.state_dir);
            }
        })?;
        snapshot::finish(m)?;
    }
    for step in &plan.cleanup {
        if let Err(error) = executor.run(step) {
            residue.push(format!("post-commit cleanup: {error}"));
        }
    }
    if !plan.steps.is_empty() && created_state_dir && !matches!(request.target, Target::Active(_)) {
        m.files.remove_dir_if_empty(&m.layout.state_dir).map_err(SysError::from)?;
    }
    Ok(Outcome {
        report: executor.report,
        generation: plan.generation,
        legacy: observed.legacy,
        recovered,
        residue,
    })
}

fn drive(
    m: &Machine<'_>,
    txn: &TxnFile,
    plan: &Plan,
    executor: &mut Executor<'_, '_>,
    now: OffsetDateTime,
) -> Result<(), EngineError> {
    match txn.policy {
        Policy::Rollback => {
            for step in &plan.steps {
                if let Err(error) = executor.run(step) {
                    (m.progress)(&format!("agy-local: {error}; restoring the previous state"));
                    let residue = restore(m, &txn.from, now);
                    let _ = snapshot::finish(m);
                    return Err(EngineError::Failed {
                        error: Box::new(error),
                        residue,
                        report: Box::new(std::mem::take(&mut executor.report)),
                    });
                }
            }
            Ok(())
        }
        Policy::Forward => {
            let errors: Vec<StepError> = plan
                .steps
                .iter()
                .filter_map(|step| executor.run(step).err())
                .collect();
            if errors.is_empty() {
                return Ok(());
            }
            let _ = snapshot::finish(m);
            Err(EngineError::Incomplete {
                errors,
                residue: plan.residue.clone(),
                report: Box::new(std::mem::take(&mut executor.report)),
            })
        }
    }
}

fn goal_of(target: &Target, generation: Option<Generation>) -> TxnGoal {
    match target {
        Target::Active(_) | Target::Restore(_) => TxnGoal::Active {
            generation: generation.unwrap_or(Generation::FIRST),
        },
        Target::Dormant => TxnGoal::Dormant,
        Target::Absent => TxnGoal::Absent,
        Target::PurgeLegacy(purge) => TxnGoal::PurgeLegacy(purge.clone()),
    }
}

fn best_effort(m: &Machine<'_>, plan: &Plan, now: OffsetDateTime) -> Vec<String> {
    let mut residue = plan.residue.clone();
    let mut executor = Executor::new(m, now, false);
    for step in plan.all_steps() {
        if let Err(error) = executor.run(step) {
            residue.push(error.to_string());
        }
    }
    residue
}

pub fn restore(m: &Machine<'_>, from: &Snapshot, now: OffsetDateTime) -> Vec<String> {
    let mut residue = match observe(m, None) {
        Ok(observed) => best_effort(m, &plan::plan_restore(&observed, from), now),
        Err(e) => vec![format!("cannot observe system for rollback: {e}")],
    };
    match observe(m, None) {
        Ok(after) => residue.extend(snapshot::differences(from, &snapshot::capture(&after))),
        Err(e) => residue.push(format!("cannot confirm rollback: {e}")),
    }
    residue.dedup();
    residue
}

fn recover(m: &Machine<'_>, now: OffsetDateTime) -> Result<Option<TxnCommand>, EngineError> {
    let Some(bytes) = m.files.read(&m.layout.txn()).map_err(SysError::from)? else {
        return Ok(None);
    };
    let Ok(txn) = serde_json::from_slice::<TxnFile>(&bytes) else {
        (m.progress)("agy-local: discarding unreadable txn.json");
        snapshot::finish(m)?;
        return Ok(None);
    };
    (m.progress)(&format!(
        "agy-local: recovering interrupted {:?} transaction {} from pid {}",
        txn.command, txn.id, txn.pid
    ));
    let target = txn.recovery_target();
    let observed = observe(m, target.legacy_ca_sha256())?;
    let residue = match plan::plan(&observed, &target, now) {
        Ok(plan) => best_effort(m, &plan, now),
        Err(e) => vec![e.to_string()],
    };
    for note in residue {
        (m.progress)(&format!("agy-local: recovery left residue: {note}"));
    }
    snapshot::finish(m)?;
    Ok(Some(txn.command))
}
