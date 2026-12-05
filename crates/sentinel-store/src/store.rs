use std::fs;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction, params};
use sentinel_core::{
    AggregateObservation, AlertDeliveryState, ConditionEvaluation, ConditionRecord, ConditionState,
    ConditionTransition, Config, DeliveryAction, DeliveryActivity, DnsObservation, ExitReport,
    FilterObservation, Finding, NotificationReport, NotificationStatus, OperationalObservation,
    OutboxCancellation, OutboxMessage, RewriteObservation, RunHealth, RunReport, TargetReport,
    TargetRuntimeState, TargetSample, TargetStatus, TransitionKind, UpstreamCounter,
    UpstreamObservation, UpstreamSample,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use uuid::Uuid;

#[path = "schema.rs"]
mod schema;

const STATE_VERSION: i64 = schema::VERSION;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("state path has no parent directory: {0}")]
    MissingParent(PathBuf),
    #[error("state parent directory does not exist: {0}")]
    ParentMissing(PathBuf),
    #[error("state database is already in use: {0}")]
    AlreadyInUse(PathBuf),
    #[error("cannot open or use state database")]
    Sqlite(#[from] rusqlite::Error),
    #[error("state schema version {observed} is unsupported; expected {expected}")]
    UnsupportedVersion { observed: i64, expected: i64 },
    #[error(
        "state schema v{observed} requires explicit migration; run migrate-state before check or report"
    )]
    MigrationRequired { observed: i64 },
    #[error("unversioned nonempty SQLite state is not supported")]
    UnversionedState,
    #[error("cannot update state file permissions: {0}")]
    Permissions(std::io::Error),
    #[error("state contains invalid serialized data: {0}")]
    InvalidData(String),
    #[error("cannot read state-adjacent data")]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Debug)]
pub enum NotificationAttemptOutcome {
    Delivered {
        http_status: u16,
        remote_request_id: String,
    },
    Retryable {
        http_status: Option<u16>,
        error_class: String,
    },
    Failed {
        http_status: Option<u16>,
        remote_request_id: Option<String>,
        error_class: String,
    },
    Unknown {
        error_class: String,
    },
}

#[derive(Debug)]
pub struct NotificationAttempt {
    pub message: OutboxMessage,
    id: String,
    started_at: String,
    executing_run_id: String,
}

#[derive(Debug)]
struct WriterLock(fs::File);

impl Drop for WriterLock {
    fn drop(&mut self) {
        // A concurrent fork may keep the file description alive until exec.
        // Release ownership now even if that duplicate has not closed yet.
        let _ = self.0.unlock();
    }
}

#[derive(Debug)]
pub struct StateStore {
    pub(crate) connection: Connection,
    path: PathBuf,
    // Declared after the connection so SQLite closes before ownership is released.
    _ownership: Option<WriterLock>,
}

pub fn canonical_state_schema(version: u32) -> Result<String, StoreError> {
    match version {
        1 => Ok(schema::V1.to_owned()),
        2 => Ok(schema::v2_sql()),
        3 => Ok(schema::current_sql()),
        version => Err(StoreError::UnsupportedVersion {
            observed: i64::from(version),
            expected: STATE_VERSION,
        }),
    }
}

impl StateStore {
    pub fn open_existing(path: &Path) -> Result<Self, StoreError> {
        if !path.is_file() {
            return Err(StoreError::InvalidData(format!(
                "state database does not exist: {}",
                path.display()
            )));
        }
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.execute_batch("PRAGMA foreign_keys = ON; PRAGMA trusted_schema = OFF;")?;
        validate_schema(&connection)?;
        Ok(Self {
            connection,
            path: path.to_path_buf(),
            _ownership: None,
        })
    }

    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::open_owned(path, false).map(|(store, _)| store)
    }

    /// Explicitly upgrades released v1 or v2 state after creating a private backup.
    pub fn migrate(path: &Path) -> Result<(Self, Option<PathBuf>), StoreError> {
        Self::open_owned(path, true)
    }

    fn open_owned(
        path: &Path,
        allow_migration: bool,
    ) -> Result<(Self, Option<PathBuf>), StoreError> {
        let parent = path
            .parent()
            .ok_or_else(|| StoreError::MissingParent(path.to_path_buf()))?;
        if !parent.exists() {
            return Err(StoreError::ParentMissing(parent.to_path_buf()));
        }
        let ownership = acquire_ownership(path)?;
        let mut connection = Connection::open(path)?;
        connection.busy_timeout(std::time::Duration::from_secs(5))?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA synchronous = FULL; PRAGMA trusted_schema = OFF;",
        )?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        let mut backup = None;
        match version {
            0 => {
                let table_count: i64 = connection.query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
                    [], |row| row.get(0),
                )?;
                if table_count != 0 {
                    return Err(StoreError::UnversionedState);
                }
                schema::initialize(&mut connection)?;
            }
            1 | 2 if allow_migration => {
                schema::validate(&connection, version)?;
                backup = Some(backup_before_migration(&connection, path, version)?);
                schema::migrate(&mut connection, version)?;
            }
            1 | 2 => return Err(StoreError::MigrationRequired { observed: version }),
            STATE_VERSION => {}
            observed => {
                return Err(StoreError::UnsupportedVersion {
                    observed,
                    expected: STATE_VERSION,
                });
            }
        }
        validate_schema(&connection)?;
        set_private_permissions(path)?;
        Ok((
            Self {
                connection,
                path: path.to_path_buf(),
                _ownership: Some(ownership),
            },
            backup,
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn schema_version(&self) -> u32 {
        u32::try_from(STATE_VERSION).expect("state version is nonnegative")
    }

    pub fn ensure_run_mode(&self, mode: sentinel_core::RunMode) -> Result<(), StoreError> {
        let requested = encode(mode)?;
        let existing: Option<String> = self
            .connection
            .query_row(
                "SELECT run_mode FROM state_identity WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if existing.as_deref().is_some_and(|value| value != requested) {
            return Err(StoreError::InvalidData(format!(
                "state database is bound to {existing:?} runs and cannot be used for {requested:?}"
            )));
        }
        Ok(())
    }

    /// Loads per-target statistics readings inside the retention window,
    /// oldest first, for deriving per-target behavioural rates.
    ///
    /// Only complete observations are returned: an incomplete one has no
    /// counter to difference against, and treating a missing reading as a
    /// value would invent traffic that was never observed.
    /// Ambiguous migrated counts restart that target's learning history. Only
    /// readings after its latest inexact observation are returned, preventing
    /// either target or group windows from bridging an unknown counter reset.
    pub fn load_target_samples(
        &self,
        cutoff_unix_seconds: i64,
    ) -> Result<Vec<TargetSample>, StoreError> {
        let mut statement = self.connection.prepare(
            "WITH latest_barriers AS MATERIALIZED (
               SELECT t.target_id, r.completed_at, r.rowid AS run_order,
                      ROW_NUMBER() OVER (
                        PARTITION BY t.target_id ORDER BY r.completed_at DESC, r.rowid DESC
                      ) AS newest
               FROM target_observations t JOIN runs r ON r.id = t.run_id
               WHERE t.counters_exact = 0
             )
             SELECT r.completed_at, t.run_id, t.target_id, t.queries, t.blocked
             FROM target_observations t
             JOIN runs r ON r.id = t.run_id
             LEFT JOIN latest_barriers barrier ON barrier.target_id = t.target_id AND barrier.newest = 1
             WHERE t.complete = 1 AND t.counters_exact = 1 AND t.queries IS NOT NULL AND t.blocked IS NOT NULL
               AND (barrier.target_id IS NULL OR r.completed_at > barrier.completed_at
                    OR (r.completed_at = barrier.completed_at AND r.rowid > barrier.run_order))
             ORDER BY r.completed_at ASC, r.rowid ASC, t.target_id ASC",
        )?;
        let rows = statement.query_map([], |row| {
            let timestamp: String = row.get(0)?;
            let run_id: String = row.get(1)?;
            let target_id: String = row.get(2)?;
            let queries: String = row.get(3)?;
            let blocked: String = row.get(4)?;
            Ok((timestamp, run_id, target_id, queries, blocked))
        })?;
        let mut samples = Vec::new();
        for row in rows {
            let (timestamp, run_id, target_id, queries, blocked) = row?;
            let timestamp = parse_timestamp(&timestamp)?;
            if timestamp < cutoff_unix_seconds {
                continue;
            }
            samples.push(TargetSample {
                run_id,
                target_id,
                timestamp,
                queries: parse_counter(&queries, "query count")?,
                blocked: parse_counter(&blocked, "blocked count")?,
            });
        }
        Ok(samples)
    }

    /// Loads complete targets' upstream counters from runs completed at or
    /// after `since_unix_seconds`, oldest first.
    ///
    /// A reading recorded before state v3 has no response counts. It is
    /// omitted rather than read as zero responses, so no latency window can
    /// start from it.
    pub fn load_upstream_samples(
        &self,
        since_unix_seconds: i64,
    ) -> Result<Vec<UpstreamSample>, StoreError> {
        let since = Timestamp::from_second(since_unix_seconds)
            .map_err(|error| StoreError::InvalidData(format!("invalid timestamp: {error}")))?;
        let mut statement = self.connection.prepare(
            "SELECT r.started_at, r.completed_at, t.run_id, t.target_id,
                    u.upstream_identity, u.average_seconds, u.responses
             FROM target_observations t
             JOIN runs r ON r.id = t.run_id
             LEFT JOIN upstream_observations u ON u.run_id = t.run_id AND u.target_id = t.target_id
             WHERE t.complete = 1 AND r.completed_at >= ?1
             ORDER BY r.completed_at ASC, r.rowid ASC, t.target_id ASC, u.ordinal ASC",
        )?;
        let rows = statement
            .query_map([canonical_timestamp(&since.to_string())?], |row| {
                Ok((
                    (row.get::<_, String>(0)?, row.get::<_, String>(1)?),
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<f64>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        // (run, target) -> reading, or None once any counter is unknown.
        let mut readings: Vec<((String, String), Option<UpstreamSample>)> = Vec::new();
        for ((started_at, completed_at), run_id, target_id, identity, average, responses) in rows {
            let key = (run_id, target_id.clone());
            if readings.last().is_none_or(|(last, _)| *last != key) {
                readings.push((
                    key,
                    Some(UpstreamSample {
                        target_id,
                        observation_started: parse_timestamp(&started_at)?,
                        timestamp: parse_timestamp(&completed_at)?,
                        upstreams: Vec::new(),
                    }),
                ));
            }
            let Some(identity) = identity else {
                continue;
            };
            let entry = &mut readings.last_mut().expect("pushed above").1;
            let counter = match (average, responses) {
                (Some(average), Some(responses)) => UpstreamCounter::from_average(
                    &identity,
                    average,
                    parse_counter(&responses, "upstream response count")?,
                ),
                _ => None,
            };
            match (entry.as_mut(), counter) {
                (Some(sample), Some(counter)) => sample.upstreams.push(counter),
                _ => *entry = None,
            }
        }
        Ok(readings
            .into_iter()
            .filter_map(|(_, sample)| sample)
            .collect())
    }

    pub fn target_runtime_state(
        &self,
        target_id: &str,
    ) -> Result<Option<TargetRuntimeState>, StoreError> {
        self.connection
            .query_row(
                "SELECT auth_failed_at, auth_retry_after FROM target_runtime_state WHERE target_id = ?1",
                [target_id],
                |row| {
                    Ok(TargetRuntimeState {
                        target_id: target_id.to_owned(),
                        auth_failed_at: row.get(0)?,
                        auth_retry_after: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn latest_completed_at(&self) -> Result<Option<Timestamp>, StoreError> {
        let latest: Option<String> =
            self.connection
                .query_row("SELECT MAX(completed_at) FROM runs", [], |row| row.get(0))?;
        latest
            .map(|value| {
                value
                    .parse::<Timestamp>()
                    .map_err(|error| StoreError::InvalidData(error.to_string()))
            })
            .transpose()
    }

    pub fn commit_run(
        &mut self,
        report: &mut RunReport,
        config: &Config,
        now_unix_seconds: i64,
        retention_cutoff: &str,
        suppress_notifications: bool,
    ) -> Result<Vec<OutboxMessage>, StoreError> {
        let mut candidate = report.clone();
        candidate.started_at = canonical_timestamp(&candidate.started_at)?;
        candidate.completed_at = canonical_timestamp(&candidate.completed_at)?;
        candidate.state_schema_version = self.schema_version();
        if candidate.completed_at < candidate.started_at {
            return Err(StoreError::InvalidData(
                "wall clock regressed during observation; state was not advanced".to_owned(),
            ));
        }
        if let Some(latest) = self.latest_completed_at()? {
            let started = candidate
                .started_at
                .parse::<Timestamp>()
                .map_err(|error| StoreError::InvalidData(error.to_string()))?;
            if started < latest {
                return Err(StoreError::InvalidData(
                    "wall clock regressed behind the latest completed run; state was not advanced"
                        .to_owned(),
                ));
            }
        }
        self.ensure_run_mode(candidate.mode)?;
        let transaction = self.connection.transaction()?;
        transaction.execute(
            "INSERT OR IGNORE INTO state_identity(singleton, run_mode) VALUES (1, ?1)",
            [encode(candidate.mode)?],
        )?;
        let mut transitions = Vec::new();
        let mut states = Vec::new();
        for evaluation in &mut candidate.evaluations {
            let mut state = load_condition_state(&transaction, evaluation)?
                .unwrap_or_else(|| ConditionState::from_evaluation(evaluation));
            let step = state.advance(
                evaluation,
                &candidate.completed_at,
                &candidate.run_id,
                suppress_notifications,
            );
            match step.cancel {
                Some(OutboxCancellation::AllUnsent) => {
                    cancel_unsent_condition(&transaction, &evaluation.id, None)?;
                }
                Some(OutboxCancellation::UnsentAlerts) => {
                    cancel_unsent_condition(
                        &transaction,
                        &evaluation.id,
                        Some(TransitionKind::Alert),
                    )?;
                }
                None => {}
            }
            if let Some(transition) = step.transition {
                transitions.push(transition);
            }
            states.push(state);
        }
        transitions.sort_by(|left, right| {
            (transition_order(left.kind), &left.condition_id)
                .cmp(&(transition_order(right.kind), &right.condition_id))
        });
        candidate.transitions.clone_from(&transitions);
        candidate.findings = candidate
            .evaluations
            .iter()
            .filter(|evaluation| evaluation.outcome == sentinel_core::EvaluationOutcome::Active)
            .map(Finding::from)
            .collect();
        candidate
            .findings
            .sort_by(|left, right| left.id.cmp(&right.id));
        let outbox = build_outbox(&candidate, &transitions, suppress_notifications);
        candidate.notifications = outbox
            .iter()
            .map(|message| NotificationReport {
                id: message.id.clone(),
                transition: message.transition,
                condition_ids: message.condition_ids.clone(),
                status: message.status,
                remote_request_id: None,
                error_class: None,
            })
            .collect();
        insert_run(&transaction, &candidate)?;
        insert_targets(&transaction, &candidate)?;
        insert_aggregate(&transaction, &candidate)?;
        for state in &states {
            upsert_condition_state(&transaction, state)?;
        }
        insert_evaluations(&transaction, &candidate)?;
        update_runtime_states(&transaction, &candidate, config, now_unix_seconds)?;
        insert_outbox(&transaction, &outbox, &candidate.completed_at, &transitions)?;
        prune_runs(&transaction, &canonical_timestamp(retention_cutoff)?)?;
        transaction.commit()?;
        *report = candidate;
        Ok(outbox)
    }

    pub fn pending_outbox(&self, now: &str) -> Result<Vec<OutboxMessage>, StoreError> {
        let now = canonical_timestamp(now)?;
        let mut statement = self.connection.prepare(&format!(
            "SELECT id, run_id, transition, title, message, priority, status
             FROM notification_outbox
             WHERE status IN ({})
               AND (next_retry_at IS NULL OR next_retry_at <= ?1)
             ORDER BY created_at ASC,
                      CASE transition WHEN 'alert' THEN 0 ELSE 1 END ASC,
                      rowid ASC",
            OutboxTransition::CLAIM.sources_sql()?,
        ))?;
        let rows = statement.query_map([&now], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?;
        let mut messages = Vec::new();
        for row in rows {
            let (id, run_id, transition, title, message, priority, status) = row?;
            messages.push(OutboxMessage {
                condition_ids: load_notification_conditions(&self.connection, &id)?,
                id,
                run_id,
                transition: decode(&transition)?,
                title,
                message,
                priority: i8::try_from(priority)
                    .map_err(|_| StoreError::InvalidData("priority out of range".to_owned()))?,
                status: decode(&status)?,
            });
        }
        Ok(messages)
    }

    /// Claims a message durably before any bytes can be transmitted.
    pub fn begin_notification_attempt(
        &mut self,
        message: &OutboxMessage,
        started_at: &str,
        executing_run_id: &str,
    ) -> Result<NotificationAttempt, StoreError> {
        let started_at = canonical_timestamp(started_at)?;
        let transaction = self.connection.transaction()?;
        let mut stored = load_outbox_message(&transaction, &message.id)?;
        let (retry_at, created_at, latest_completed): (Option<String>, String, Option<String>) = transaction.query_row(
            "SELECT next_retry_at, created_at, (SELECT MAX(completed_at) FROM runs) FROM notification_outbox WHERE id = ?1",
            [&stored.id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        let created_at = canonical_timestamp(&created_at)?;
        let latest_completed = latest_completed
            .as_deref()
            .map(canonical_timestamp)
            .transpose()?;
        if started_at < created_at
            || latest_completed
                .as_ref()
                .is_some_and(|latest| started_at < *latest)
        {
            return Err(StoreError::InvalidData(
                "wall clock regressed before notification delivery; no attempt was started"
                    .to_owned(),
            ));
        }
        if OutboxTransition::CLAIM.next(stored.status).is_none()
            || retry_at
                .as_deref()
                .is_some_and(|retry| retry > started_at.as_str())
            || (stored.status == NotificationStatus::Retryable && retry_at.is_none())
        {
            return Err(StoreError::InvalidData(
                "notification is not eligible for a delivery attempt".to_owned(),
            ));
        }
        let members = notification_members(&transaction, &stored.id)?;
        if members.is_empty() || members.iter().any(|(_, episode, _)| episode.is_empty()) {
            return Err(StoreError::InvalidData(
                "notification has no valid episode membership".to_owned(),
            ));
        }
        let expected = members
            .iter()
            .map(|(_, _, summary)| notification_line(summary))
            .collect::<Vec<_>>()
            .join("\n");
        if expected != stored.message || expected.chars().count() > 1_024 {
            return Err(StoreError::InvalidData(
                "notification payload does not match its condition membership".to_owned(),
            ));
        }
        let id = Uuid::new_v4().to_string();
        transaction.execute(
            "INSERT INTO notification_attempts(id, notification_id, started_at, completed_at, outcome, executing_run_id) VALUES (?1, ?2, ?3, NULL, 'in_flight', ?4)",
            params![id, stored.id, started_at, executing_run_id],
        )?;
        transition_outbox(
            &transaction,
            &stored.id,
            &OutboxTransition::Claim { attempt_id: &id },
        )?;
        record_delivery_activity(
            &transaction,
            executing_run_id,
            DeliveryActivity {
                attempt_id: id.clone(),
                origin_run_id: stored.run_id.clone(),
                action: DeliveryAction::Attempt,
                notification: NotificationReport {
                    id: stored.id.clone(),
                    transition: stored.transition,
                    condition_ids: stored.condition_ids.clone(),
                    status: NotificationStatus::InFlight,
                    remote_request_id: None,
                    error_class: None,
                },
            },
        )?;
        transaction.commit()?;
        stored.status = NotificationStatus::InFlight;
        Ok(NotificationAttempt {
            message: stored,
            id,
            started_at,
            executing_run_id: executing_run_id.to_owned(),
        })
    }

    /// Quarantines sends whose process ended without a committed result.
    pub fn recover_interrupted_attempts(
        &mut self,
        recovered_at: &str,
    ) -> Result<Vec<DeliveryActivity>, StoreError> {
        let recovered_at = canonical_timestamp(recovered_at)?;
        let interrupted = {
            let mut statement = self.connection.prepare(
                "SELECT n.id, n.attempt_id, a.started_at, a.executing_run_id FROM notification_outbox n
                 LEFT JOIN notification_attempts a ON a.id = n.attempt_id AND a.notification_id = n.id
                 WHERE n.status = 'in_flight' ORDER BY n.created_at, n.rowid",
            )?;
            statement
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?
        };
        let mut recovered = Vec::new();
        for (message_id, id, started_at, executing_run_id) in interrupted {
            let id = id.ok_or_else(|| {
                StoreError::InvalidData("in-flight notification has no attempt".to_owned())
            })?;
            let started_at = started_at.ok_or_else(|| {
                StoreError::InvalidData("in-flight notification has no durable start".to_owned())
            })?;
            let executing_run_id = executing_run_id.ok_or_else(|| {
                StoreError::InvalidData("in-flight notification has no executing run".to_owned())
            })?;
            let completed_at = recovered_at.as_str().max(started_at.as_str()).to_owned();
            let attempt = NotificationAttempt {
                message: load_outbox_message(&self.connection, &message_id)?,
                id,
                started_at,
                executing_run_id,
            };
            let notification = self.record_notification_attempt(
                &attempt,
                &completed_at,
                &NotificationAttemptOutcome::Unknown {
                    error_class: "process_interrupted_after_possible_transmission".to_owned(),
                },
            )?;
            recovered.push(DeliveryActivity {
                attempt_id: attempt.id,
                origin_run_id: attempt.message.run_id,
                action: DeliveryAction::Recovered,
                notification,
            });
        }
        Ok(recovered)
    }

    pub fn record_notification_attempt(
        &mut self,
        attempt: &NotificationAttempt,
        completed_at: &str,
        outcome: &NotificationAttemptOutcome,
    ) -> Result<NotificationReport, StoreError> {
        let completed_at = canonical_timestamp(completed_at)?;
        if completed_at < attempt.started_at {
            return Err(StoreError::InvalidData(
                "wall clock regressed during notification delivery; outcome remains unconfirmed"
                    .to_owned(),
            ));
        }
        let transaction = self.connection.transaction()?;
        let message = load_outbox_message(&transaction, &attempt.message.id)?;
        let current_attempt: Option<String> = transaction.query_row(
            "SELECT attempt_id FROM notification_outbox WHERE id = ?1",
            [&message.id],
            |row| row.get(0),
        )?;
        if message.status != NotificationStatus::InFlight
            || current_attempt.as_deref() != Some(attempt.id.as_str())
        {
            return Err(StoreError::InvalidData(
                "notification attempt is no longer in flight".to_owned(),
            ));
        }
        let (status, outcome_label, http_status, remote_request_id, error_class) = match outcome {
            NotificationAttemptOutcome::Delivered {
                http_status,
                remote_request_id,
            } => (
                NotificationStatus::Delivered,
                "delivered",
                Some(i64::from(*http_status)),
                Some(remote_request_id.clone()),
                None,
            ),
            NotificationAttemptOutcome::Retryable {
                http_status,
                error_class,
            } => (
                NotificationStatus::Retryable,
                "retryable",
                http_status.map(i64::from),
                None,
                Some(error_class.clone()),
            ),
            NotificationAttemptOutcome::Failed {
                http_status,
                remote_request_id,
                error_class,
            } => (
                NotificationStatus::Failed,
                "failed",
                http_status.map(i64::from),
                remote_request_id.clone(),
                Some(error_class.clone()),
            ),
            NotificationAttemptOutcome::Unknown { error_class } => (
                NotificationStatus::Unknown,
                "unknown",
                None,
                None,
                Some(error_class.clone()),
            ),
        };
        let updated = transaction.execute(
            "UPDATE notification_attempts SET completed_at = ?2, outcome = ?3, http_status = ?4, remote_request_id = ?5, error_class = ?6
             WHERE id = ?1 AND notification_id = ?7 AND outcome = 'in_flight' AND completed_at IS NULL",
            params![attempt.id, completed_at, outcome_label, http_status, remote_request_id, error_class, message.id],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidData(
                "notification attempt lacks an unfinished durable record".to_owned(),
            ));
        }
        transition_outbox(
            &transaction,
            &message.id,
            &OutboxTransition::Settle {
                status,
                completed_at: &completed_at,
                remote_request_id: remote_request_id.as_deref(),
                error_class: error_class.as_deref(),
            },
        )?;
        let delivery_state = match status {
            NotificationStatus::Delivered if message.transition == TransitionKind::Alert => {
                Some(AlertDeliveryState::Delivered)
            }
            NotificationStatus::Delivered => Some(AlertDeliveryState::Resolved),
            NotificationStatus::Failed => Some(AlertDeliveryState::Failed),
            NotificationStatus::Unknown => Some(AlertDeliveryState::Unknown),
            _ => None,
        };
        if let Some(delivery_state) = delivery_state {
            for (condition_id, episode, _) in notification_members(&transaction, &message.id)? {
                transaction.execute(
                    "UPDATE condition_state SET alert_delivery_state = ?3 WHERE condition_id = ?1 AND episode_id = ?2",
                    params![condition_id, episode, encode(delivery_state)?],
                )?;
                refresh_evaluation(
                    &transaction,
                    &message.run_id,
                    &condition_id,
                    &episode,
                    delivery_state,
                )?;
            }
        }
        let report = NotificationReport {
            id: message.id,
            transition: message.transition,
            condition_ids: message.condition_ids,
            status,
            remote_request_id,
            error_class,
        };
        record_delivery_activity(
            &transaction,
            &attempt.executing_run_id,
            DeliveryActivity {
                attempt_id: attempt.id.clone(),
                origin_run_id: message.run_id,
                action: DeliveryAction::Attempt,
                notification: report.clone(),
            },
        )?;
        if status != NotificationStatus::Delivered {
            transaction.execute(
                "UPDATE runs SET exit_code = 4 WHERE id = ?1",
                [&attempt.executing_run_id],
            )?;
        }
        transaction.commit()?;
        Ok(report)
    }

    /// Updates the current report only from condition state belonging to its episode.
    pub fn refresh_run_delivery(&mut self, run_id: &str) -> Result<(), StoreError> {
        let transaction = self.connection.transaction()?;
        let states = {
            let mut statement = transaction.prepare(
                "SELECT e.condition_id, e.episode_id, s.alert_delivery_state FROM condition_evaluations e
                 JOIN condition_state s ON s.condition_id = e.condition_id AND s.episode_id = e.episode_id WHERE e.run_id = ?1",
            )?;
            statement
                .query_map([run_id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?
        };
        for (condition_id, episode, state) in states {
            refresh_evaluation(
                &transaction,
                run_id,
                &condition_id,
                &episode,
                decode(&state)?,
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub fn load_reports(
        &self,
        limit: usize,
        since: Option<&str>,
    ) -> Result<Vec<RunReport>, StoreError> {
        let since = since.map(canonical_timestamp).transpose()?;
        let snapshot = self.connection.unchecked_transaction()?;
        let mut statement = self.connection.prepare(
            "SELECT id FROM runs
             WHERE (?1 IS NULL OR completed_at >= ?1)
             ORDER BY completed_at DESC, rowid DESC
             LIMIT ?2",
        )?;
        let ids = statement
            .query_map(
                params![since, i64::try_from(limit).unwrap_or(i64::MAX)],
                |row| row.get::<_, String>(0),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        drop(statement);
        let reports = ids
            .into_iter()
            .map(|id| self.load_report(&id))
            .collect::<Result<Vec<_>, _>>()?;
        snapshot.commit()?;
        Ok(reports)
    }

    fn load_report(&self, run_id: &str) -> Result<RunReport, StoreError> {
        let (
            started_at,
            completed_at,
            mode,
            config_sha256,
            run_status,
            expected_targets,
            complete_targets,
            minimum_targets,
            exit_code,
            health_issues_json,
            delivery_activity_json,
        ) = self.connection.query_row(
            "SELECT started_at, completed_at, mode, config_sha256, status,
                    expected_targets, complete_targets, minimum_targets, exit_code, health_issues_json, delivery_activity_json
             FROM runs WHERE id = ?1",
            [run_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, String>(10)?,
                ))
            },
        )?;
        let expected_targets = usize_from_i64(expected_targets, "expected target count")?;
        let complete_targets = usize_from_i64(complete_targets, "complete target count")?;
        let minimum_targets = usize_from_i64(minimum_targets, "minimum target count")?;
        let exit_code = u8::try_from(exit_code)
            .map_err(|_| StoreError::InvalidData("exit code out of range".to_owned()))?;
        let evaluations = load_evaluations(&self.connection, run_id)?;
        let findings = evaluations
            .iter()
            .filter(|evaluation| evaluation.outcome == sentinel_core::EvaluationOutcome::Active)
            .map(Finding::from)
            .collect();
        let notifications = load_notification_reports(&self.connection, run_id)?;
        let transitions = load_transitions(&self.connection, run_id, &evaluations)?;
        let met = complete_targets >= minimum_targets;
        Ok(RunReport {
            schema_version: sentinel_core::REPORT_SCHEMA_VERSION,
            run_id: run_id.to_owned(),
            mode: decode(&mode)?,
            started_at,
            completed_at,
            config_sha256,
            state_schema_version: self.schema_version(),
            run_status: decode(&run_status)?,
            expected_targets,
            complete_targets,
            minimum_complete_targets: minimum_targets,
            targets: load_targets(&self.connection, run_id)?,
            aggregate: load_aggregate(&self.connection, run_id)?,
            evaluations,
            findings,
            transitions,
            notifications,
            delivery_activity: serde_json::from_str(&delivery_activity_json)
                .map_err(|error| StoreError::InvalidData(error.to_string()))?,
            health: RunHealth {
                minimum_complete_targets: minimum_targets,
                complete_targets,
                met,
                issues: serde_json::from_str(&health_issues_json)
                    .map_err(|error| StoreError::InvalidData(error.to_string()))?,
            },
            exit: ExitReport::for_code(exit_code),
        })
    }
}

fn validate_schema(connection: &Connection) -> Result<(), StoreError> {
    let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if (1..STATE_VERSION).contains(&version) {
        return Err(StoreError::MigrationRequired { observed: version });
    }
    schema::validate(connection, STATE_VERSION)
}

fn backup_before_migration(
    connection: &Connection,
    path: &Path,
    version: i64,
) -> Result<PathBuf, StoreError> {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".v{version}-{}.bak", Uuid::new_v4()));
    let backup = PathBuf::from(name);
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&backup)?;
    connection.execute(
        "VACUUM main INTO ?1",
        [backup
            .to_str()
            .ok_or_else(|| StoreError::InvalidData("backup path is not UTF-8".to_owned()))?],
    )?;
    let saved = Connection::open_with_flags(&backup, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    schema::validate(&saved, version)?;
    drop(saved);
    file.sync_all()?;
    Ok(backup)
}

fn insert_run(transaction: &Transaction<'_>, report: &RunReport) -> Result<(), StoreError> {
    transaction.execute(
        "INSERT INTO runs(
           id, started_at, completed_at, mode, config_sha256, status,
           expected_targets, complete_targets, minimum_targets, exit_code, health_issues_json, delivery_activity_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            report.run_id,
            report.started_at,
            report.completed_at,
            encode(report.mode)?,
            report.config_sha256,
            encode(report.run_status)?,
            i64_from_usize(report.expected_targets)?,
            i64_from_usize(report.complete_targets)?,
            i64_from_usize(report.minimum_complete_targets)?,
            i64::from(report.exit.code),
            serde_json::to_string(&report.health.issues).map_err(|error| StoreError::InvalidData(error.to_string()))?,
            serde_json::to_string(&report.delivery_activity).map_err(|error| StoreError::InvalidData(error.to_string()))?,
        ],
    )?;
    Ok(())
}

fn prune_runs(transaction: &Transaction<'_>, retention_cutoff: &str) -> Result<(), StoreError> {
    transaction.execute(
        "WITH precision_barriers AS MATERIALIZED (
             SELECT t.run_id, ROW_NUMBER() OVER (
                 PARTITION BY t.target_id ORDER BY r.completed_at DESC, r.rowid DESC
             ) AS newest
             FROM target_observations t JOIN runs r ON r.id = t.run_id
             WHERE t.counters_exact = 0
         )
         DELETE FROM runs WHERE completed_at < ?1
           AND id NOT IN (SELECT run_id FROM precision_barriers WHERE newest = 1)
           AND NOT EXISTS (SELECT 1 FROM notification_outbox n WHERE n.run_id = runs.id
               AND n.status IN ('pending', 'retryable', 'in_flight', 'unknown', 'failed'))",
        [retention_cutoff],
    )?;
    Ok(())
}

fn insert_targets(transaction: &Transaction<'_>, report: &RunReport) -> Result<(), StoreError> {
    for target in &report.targets {
        let operational = target.operational.as_ref();
        transaction.execute(
            "INSERT INTO target_observations(
               run_id, target_id, target_name, status, complete, server_version,
               protection_enabled, queries, blocked, blocked_ratio,
               average_processing_seconds, maximum_upstream_seconds, top_client_share,
               dns_upstream_mode, dns_upstream_json, filtering_enabled, rewrites_enabled,
               error_kind, error_detail
             ) VALUES (
               ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
               ?14, ?15, ?16, ?17, ?18, ?19
             )",
            params![
                report.run_id,
                target.id,
                target.name,
                encode(target.status)?,
                bool_i64(target.complete),
                target.server_version,
                operational.map(|value| bool_i64(value.protection_enabled)),
                operational.map(|value| value.queries.to_string()),
                operational.map(|value| value.blocked.to_string()),
                operational.map(|value| value.blocked_ratio),
                operational.map(|value| value.average_processing_seconds),
                operational.map(|value| value.maximum_upstream_seconds),
                operational.map(|value| value.top_client_share),
                target
                    .dns
                    .as_ref()
                    .map(|value| value.upstream_mode.as_str()),
                target
                    .dns
                    .as_ref()
                    .map(|value| serde_json::to_string(&value.upstream_dns))
                    .transpose()
                    .map_err(|error| StoreError::InvalidData(error.to_string()))?,
                target.filtering_enabled.map(bool_i64),
                target.rewrites_enabled.map(bool_i64),
                target.error_kind,
                target.error_detail,
            ],
        )?;
        for (ordinal, upstream) in target.upstreams.iter().enumerate() {
            transaction.execute(
                "INSERT INTO upstream_observations(
                   run_id, target_id, ordinal, upstream_identity, average_seconds, responses
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    report.run_id,
                    target.id,
                    i64_from_usize(ordinal)?,
                    upstream.identity,
                    upstream.average_seconds,
                    upstream.responses.map(|count| count.to_string()),
                ],
            )?;
        }
        for filter in &target.filters {
            transaction.execute(
                "INSERT INTO filter_observations(
                   run_id, target_id, filter_url, server_id, enabled, rules_count,
                   last_updated, last_updated_unix_seconds
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    report.run_id,
                    target.id,
                    filter.url,
                    filter.server_id,
                    bool_i64(filter.enabled),
                    filter.rules_count.to_string(),
                    filter.last_updated,
                    filter.last_updated_unix_seconds,
                ],
            )?;
        }
        for rewrite in &target.rewrites {
            transaction.execute(
                "INSERT INTO rewrite_observations(
                   run_id, target_id, domain, answer, enabled
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    report.run_id,
                    target.id,
                    rewrite.domain,
                    rewrite.answer,
                    bool_i64(rewrite.enabled),
                ],
            )?;
        }
    }
    Ok(())
}

fn insert_aggregate(transaction: &Transaction<'_>, report: &RunReport) -> Result<(), StoreError> {
    if let Some(aggregate) = &report.aggregate {
        transaction.execute(
            "INSERT INTO aggregate_observations(
               run_id, local_hour, utc_offset_minutes, combined_queries,
               combined_blocked_ratio, baseline_age_seconds, same_hour_samples,
               baseline_ready, resolver_query_share_json, top_client_share_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                report.run_id,
                i64::from(aggregate.local_hour),
                i64::from(aggregate.utc_offset_minutes),
                aggregate.combined_queries.to_string(),
                aggregate.combined_blocked_ratio,
                aggregate.baseline_age_seconds,
                i64_from_usize(aggregate.same_hour_samples)?,
                bool_i64(aggregate.baseline_ready),
                serde_json::to_string(&aggregate.resolver_query_share)
                    .map_err(|error| StoreError::InvalidData(error.to_string()))?,
                serde_json::to_string(&aggregate.top_client_share)
                    .map_err(|error| StoreError::InvalidData(error.to_string()))?,
            ],
        )?;
    }
    Ok(())
}

fn insert_evaluations(transaction: &Transaction<'_>, report: &RunReport) -> Result<(), StoreError> {
    for evaluation in &report.evaluations {
        transaction.execute(
            "INSERT INTO condition_evaluations(
               run_id, condition_id, outcome, expected_json, observed_json,
               evidence_json, complete, episode_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7,
                       (SELECT episode_id FROM condition_state WHERE condition_id = ?2))",
            params![
                report.run_id,
                evaluation.id,
                encode(evaluation.outcome)?,
                serde_json::to_string(&evaluation.expected)
                    .map_err(|error| StoreError::InvalidData(error.to_string()))?,
                serde_json::to_string(&evaluation.observed)
                    .map_err(|error| StoreError::InvalidData(error.to_string()))?,
                serde_json::to_string(evaluation)
                    .map_err(|error| StoreError::InvalidData(error.to_string()))?,
                bool_i64(evaluation.observation_complete),
            ],
        )?;
    }
    Ok(())
}

fn update_runtime_states(
    transaction: &Transaction<'_>,
    report: &RunReport,
    config: &Config,
    now_unix_seconds: i64,
) -> Result<(), StoreError> {
    for target_report in &report.targets {
        match target_report.status {
            TargetStatus::AuthenticationRejected => {
                let target = config
                    .targets
                    .iter()
                    .find(|target| target.id == target_report.id)
                    .ok_or_else(|| {
                        StoreError::InvalidData("target missing from config".to_owned())
                    })?;
                let profile = config
                    .condition_profiles
                    .get(&target.condition_profile)
                    .ok_or_else(|| {
                        StoreError::InvalidData("condition profile missing".to_owned())
                    })?;
                let retry_after = now_unix_seconds.saturating_add(
                    i64::try_from(profile.authentication_retry_seconds).unwrap_or(i64::MAX),
                );
                transaction.execute(
                    "INSERT INTO target_runtime_state(target_id, auth_failed_at, auth_retry_after)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(target_id) DO UPDATE SET
                       auth_failed_at = excluded.auth_failed_at,
                       auth_retry_after = excluded.auth_retry_after",
                    params![target_report.id, now_unix_seconds, retry_after],
                )?;
            }
            TargetStatus::Complete => {
                transaction.execute(
                    "DELETE FROM target_runtime_state WHERE target_id = ?1",
                    [&target_report.id],
                )?;
            }
            TargetStatus::AuthenticationCooldown
            | TargetStatus::Unavailable
            | TargetStatus::InvalidResponse
            | TargetStatus::UnsupportedVersion
            | TargetStatus::ResponseTooLarge => {}
        }
    }
    Ok(())
}

fn build_outbox(
    report: &RunReport,
    transitions: &[ConditionTransition],
    suppressed: bool,
) -> Vec<OutboxMessage> {
    let mut messages = Vec::new();
    for kind in [TransitionKind::Alert, TransitionKind::Resolution] {
        let mut lines = Vec::new();
        let mut condition_ids = Vec::new();
        let mut length = 0;
        for transition in transitions
            .iter()
            .filter(|transition| transition.kind == kind)
        {
            let line = notification_line(&transition.summary);
            let line_length = line.chars().count();
            if !lines.is_empty() && length + 1 + line_length > 1_024 {
                messages.push(notification_batch(
                    report,
                    kind,
                    suppressed,
                    &lines,
                    condition_ids,
                ));
                lines.clear();
                condition_ids = Vec::new();
                length = 0;
            }
            if !lines.is_empty() {
                length += 1;
            }
            length += line_length;
            lines.push(line);
            condition_ids.push(transition.condition_id.clone());
        }
        if !lines.is_empty() {
            messages.push(notification_batch(
                report,
                kind,
                suppressed,
                &lines,
                condition_ids,
            ));
        }
    }
    messages
}

fn notification_line(summary: &str) -> String {
    const SUFFIX: &str = " [truncated; see report]";
    let line = format!("- {summary}");
    if line.chars().count() <= 1_024 {
        line
    } else {
        format!(
            "{}{SUFFIX}",
            truncate_chars(&line, 1_024 - SUFFIX.chars().count())
        )
    }
}

fn notification_batch(
    report: &RunReport,
    kind: TransitionKind,
    suppressed: bool,
    lines: &[String],
    condition_ids: Vec<String>,
) -> OutboxMessage {
    OutboxMessage {
        id: Uuid::new_v4().to_string(),
        run_id: report.run_id.clone(),
        transition: kind,
        title: if kind == TransitionKind::Alert {
            "AdGuard anomaly detected".to_owned()
        } else {
            "AdGuard anomaly resolved".to_owned()
        },
        message: lines.join("\n"),
        priority: if kind == TransitionKind::Alert { 0 } else { -1 },
        status: if suppressed {
            NotificationStatus::Suppressed
        } else {
            NotificationStatus::Pending
        },
        condition_ids,
    }
}

fn insert_outbox(
    transaction: &Transaction<'_>,
    outbox: &[OutboxMessage],
    created_at: &str,
    transitions: &[ConditionTransition],
) -> Result<(), StoreError> {
    for message in outbox {
        transaction.execute(
            "INSERT INTO notification_outbox(
               id, run_id, transition, title, message, priority, status, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                message.id,
                message.run_id,
                encode(message.transition)?,
                message.title,
                message.message,
                i64::from(message.priority),
                encode(message.status)?,
                created_at,
            ],
        )?;
        for condition_id in &message.condition_ids {
            let summary = transitions
                .iter()
                .find(|transition| {
                    &transition.condition_id == condition_id
                        && transition.kind == message.transition
                })
                .ok_or_else(|| {
                    StoreError::InvalidData("notification member lacks its transition".to_owned())
                })?;
            let episode: Option<String> = transaction.query_row(
                "SELECT episode_id FROM condition_state WHERE condition_id = ?1",
                [condition_id],
                |row| row.get(0),
            )?;
            let episode = episode.ok_or_else(|| {
                StoreError::InvalidData("notification member lacks its episode".to_owned())
            })?;
            transaction.execute(
                "INSERT INTO notification_conditions(notification_id, condition_id, episode_id, summary) VALUES (?1, ?2, ?3, ?4)",
                params![message.id, condition_id, episode, summary.summary],
            )?;
        }
    }
    Ok(())
}

fn load_condition_state(
    transaction: &Transaction<'_>,
    evaluation: &ConditionEvaluation,
) -> Result<Option<ConditionState>, StoreError> {
    transaction
        .query_row(
            "SELECT target_id, kind, severity, lifecycle, first_observed_at,
                    last_observed_at, active_count, clear_count, alert_delivery_state,
                    last_transition_run, episode_id
             FROM condition_state WHERE condition_id = ?1",
            [&evaluation.id],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, Option<String>>(9)?,
                    row.get::<_, Option<String>>(10)?,
                ))
            },
        )
        .optional()?
        .map(|row| {
            Ok(ConditionState::restore(ConditionRecord {
                id: evaluation.id.clone(),
                target_id: row.0,
                kind: row.1,
                severity: decode(&row.2)?,
                lifecycle: decode(&row.3)?,
                first_observed_at: row.4,
                last_observed_at: row.5,
                // The state schema pins these column names; the model spells
                // the same values consecutive_active and consecutive_clear.
                consecutive_active: u32_from_i64(row.6, "active count")?,
                consecutive_clear: u32_from_i64(row.7, "clear count")?,
                alert_delivery_state: decode(&row.8)?,
                last_transition_run: row.9,
                episode_id: row.10,
            }))
        })
        .transpose()
}

pub(crate) fn upsert_condition_state(
    transaction: &Transaction<'_>,
    state: &ConditionState,
) -> Result<(), StoreError> {
    let state = state.record();
    transaction.execute(
        "INSERT INTO condition_state(
           condition_id, target_id, kind, severity, lifecycle, first_observed_at,
           last_observed_at, active_count, clear_count, alert_delivery_state,
           last_transition_run, episode_id
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
         ON CONFLICT(condition_id) DO UPDATE SET
           target_id = excluded.target_id,
           kind = excluded.kind,
           severity = excluded.severity,
           lifecycle = excluded.lifecycle,
           first_observed_at = excluded.first_observed_at,
           last_observed_at = excluded.last_observed_at,
           active_count = excluded.active_count,
           clear_count = excluded.clear_count,
           alert_delivery_state = excluded.alert_delivery_state,
           last_transition_run = excluded.last_transition_run,
           episode_id = excluded.episode_id",
        params![
            state.id,
            state.target_id,
            state.kind,
            encode(state.severity)?,
            encode(state.lifecycle)?,
            state.first_observed_at,
            state.last_observed_at,
            i64::from(state.consecutive_active),
            i64::from(state.consecutive_clear),
            encode(state.alert_delivery_state)?,
            state.last_transition_run,
            state.episode_id,
        ],
    )?;
    Ok(())
}

fn cancel_unsent_condition(
    transaction: &Transaction<'_>,
    condition_id: &str,
    kind: Option<TransitionKind>,
) -> Result<(), StoreError> {
    let kind = kind.map(encode).transpose()?;
    let ids = {
        let mut statement = transaction.prepare(&format!(
            "SELECT n.id FROM notification_outbox n JOIN notification_conditions c ON c.notification_id = n.id
             WHERE c.condition_id = ?1 AND (?2 IS NULL OR n.transition = ?2)
               AND n.status IN ({}) ORDER BY n.created_at, n.rowid",
            OutboxTransition::Cancel.sources_sql()?,
        ))?;
        statement
            .query_map(params![condition_id, kind], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for id in ids {
        let original = load_outbox_message(transaction, &id)?;
        let survivors = notification_members(transaction, &id)?
            .into_iter()
            .filter(|(member, _, _)| member != condition_id)
            .collect::<Vec<_>>();
        // Keep original membership, payload and attempts as historical evidence.
        // A replacement contains only surviving immutable summaries.
        if !survivors.is_empty() {
            let replacement = Uuid::new_v4().to_string();
            let payload = survivors
                .iter()
                .map(|(_, _, summary)| notification_line(summary))
                .collect::<Vec<_>>()
                .join("\n");
            transaction.execute(
                "INSERT INTO notification_outbox(id, run_id, transition, title, message, priority, status, created_at, next_retry_at)
                 SELECT ?2, run_id, transition, title, ?3, priority, status, created_at, next_retry_at FROM notification_outbox WHERE id = ?1",
                params![id, replacement, payload],
            )?;
            for (member, episode, summary) in survivors {
                transaction.execute(
                    "INSERT INTO notification_conditions(notification_id, condition_id, episode_id, summary) VALUES (?1, ?2, ?3, ?4)",
                    params![replacement, member, episode, summary],
                )?;
            }
        }
        transition_outbox(transaction, &original.id, &OutboxTransition::Cancel)?;
    }
    Ok(())
}

fn notification_members(
    connection: &Connection,
    id: &str,
) -> Result<Vec<(String, String, String)>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT condition_id, episode_id, summary FROM notification_conditions WHERE notification_id = ?1 ORDER BY condition_id",
    )?;
    statement
        .query_map([id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(StoreError::from)
}

/// A change to a notification's outbox status after its creation.
#[derive(Clone, Copy, Debug)]
enum OutboxTransition<'a> {
    /// A delivery attempt claims the message before sending.
    Claim { attempt_id: &'a str },
    /// The in-flight attempt finished with `status`.
    Settle {
        status: NotificationStatus,
        completed_at: &'a str,
        remote_request_id: Option<&'a str>,
        error_class: Option<&'a str>,
    },
    /// Recovery or a new episode made the unsent message obsolete.
    Cancel,
}

const NOTIFICATION_STATUSES: [NotificationStatus; 8] = [
    NotificationStatus::Pending,
    NotificationStatus::InFlight,
    NotificationStatus::Suppressed,
    NotificationStatus::Delivered,
    NotificationStatus::Retryable,
    NotificationStatus::Failed,
    NotificationStatus::Unknown,
    NotificationStatus::Cancelled,
];

/// An unsent message is retried no sooner than this after a retryable result.
const RETRY_BACKOFF_SECONDS: i64 = 5;

impl OutboxTransition<'_> {
    const CLAIM: Self = Self::Claim { attempt_id: "" };

    /// The status this transition leaves, or `None` when `from` cannot take it.
    fn next(&self, from: NotificationStatus) -> Option<NotificationStatus> {
        use NotificationStatus as S;
        match (self, from) {
            (Self::Claim { .. }, S::Pending | S::Retryable) => Some(S::InFlight),
            (
                Self::Settle {
                    status: to @ (S::Delivered | S::Retryable | S::Failed | S::Unknown),
                    ..
                },
                S::InFlight,
            ) => Some(*to),
            (Self::Cancel, S::Pending | S::Retryable) => Some(S::Cancelled),
            _ => None,
        }
    }

    /// The statuses this transition accepts, as a SQL list for selection.
    fn sources_sql(&self) -> Result<String, StoreError> {
        Ok(NOTIFICATION_STATUSES
            .into_iter()
            .filter(|status| self.next(*status).is_some())
            .map(|status| encode(status).map(|value| format!("'{value}'")))
            .collect::<Result<Vec<_>, _>>()?
            .join(", "))
    }
}

/// The only writer of an existing notification's outbox status (ADR 0014). It
/// derives the columns that depend on the new status from it.
fn transition_outbox(
    transaction: &Transaction<'_>,
    id: &str,
    transition: &OutboxTransition<'_>,
) -> Result<(), StoreError> {
    let stored: String = transaction.query_row(
        "SELECT status FROM notification_outbox WHERE id = ?1",
        [id],
        |row| row.get(0),
    )?;
    let from: NotificationStatus = decode(&stored)?;
    let to = transition.next(from).ok_or_else(|| {
        StoreError::InvalidData(format!(
            "notification in status {stored} cannot take {transition:?}"
        ))
    })?;
    let updated = match transition {
        OutboxTransition::Claim { attempt_id } => transaction.execute(
            "UPDATE notification_outbox SET status = ?3, attempt_id = ?4 WHERE id = ?1 AND status = ?2",
            params![id, stored, encode(to)?, attempt_id],
        )?,
        OutboxTransition::Settle {
            completed_at,
            remote_request_id,
            error_class,
            ..
        } => {
            let delivered_at = (to == NotificationStatus::Delivered).then_some(*completed_at);
            let next_retry_at = (to == NotificationStatus::Retryable)
                .then(|| retry_time(completed_at))
                .transpose()?;
            transaction.execute(
                "UPDATE notification_outbox SET status = ?3, delivered_at = ?4, remote_request_id = ?5, error_class = ?6, next_retry_at = ?7
                 WHERE id = ?1 AND status = ?2",
                params![id, stored, encode(to)?, delivered_at, remote_request_id, error_class, next_retry_at],
            )?
        }
        OutboxTransition::Cancel => transaction.execute(
            "UPDATE notification_outbox SET status = ?3, next_retry_at = NULL WHERE id = ?1 AND status = ?2",
            params![id, stored, encode(to)?],
        )?,
    };
    if updated != 1 {
        return Err(StoreError::InvalidData(
            "notification status changed during its transition".to_owned(),
        ));
    }
    Ok(())
}

fn retry_time(completed_at: &str) -> Result<String, StoreError> {
    let completed = completed_at
        .parse::<Timestamp>()
        .map_err(|error| StoreError::InvalidData(error.to_string()))?;
    let second = completed
        .as_second()
        .checked_add(RETRY_BACKOFF_SECONDS)
        .ok_or_else(|| StoreError::InvalidData("retry timestamp overflows".to_owned()))?;
    Ok(format!(
        "{:.9}",
        Timestamp::new(second, completed.subsec_nanosecond())
            .map_err(|error| StoreError::InvalidData(error.to_string()))?
    ))
}

fn load_outbox_message(connection: &Connection, id: &str) -> Result<OutboxMessage, StoreError> {
    let (run_id, kind, title, message, priority, status) = connection.query_row(
        "SELECT run_id, transition, title, message, priority, status FROM notification_outbox WHERE id = ?1", [id],
        |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?,
                  row.get::<_, String>(3)?, row.get::<_, i64>(4)?, row.get::<_, String>(5)?)),
    )?;
    Ok(OutboxMessage {
        id: id.to_owned(),
        run_id,
        transition: decode(&kind)?,
        title,
        message,
        priority: i8::try_from(priority)
            .map_err(|_| StoreError::InvalidData("priority out of range".to_owned()))?,
        status: decode(&status)?,
        condition_ids: load_notification_conditions(connection, id)?,
    })
}

fn record_delivery_activity(
    transaction: &Transaction<'_>,
    run_id: &str,
    activity: DeliveryActivity,
) -> Result<(), StoreError> {
    let serialized: String = transaction.query_row(
        "SELECT delivery_activity_json FROM runs WHERE id = ?1",
        [run_id],
        |row| row.get(0),
    )?;
    let mut activities: Vec<DeliveryActivity> = serde_json::from_str(&serialized)
        .map_err(|error| StoreError::InvalidData(error.to_string()))?;
    if let Some(existing) = activities
        .iter_mut()
        .find(|existing| existing.attempt_id == activity.attempt_id)
    {
        *existing = activity;
    } else {
        activities.push(activity);
    }
    transaction.execute(
        "UPDATE runs SET delivery_activity_json = ?2 WHERE id = ?1",
        params![
            run_id,
            serde_json::to_string(&activities)
                .map_err(|error| StoreError::InvalidData(error.to_string()))?
        ],
    )?;
    Ok(())
}

fn refresh_evaluation(
    transaction: &Transaction<'_>,
    run_id: &str,
    condition_id: &str,
    episode: &str,
    state: AlertDeliveryState,
) -> Result<(), StoreError> {
    let serialized: Option<String> = transaction.query_row(
        "SELECT evidence_json FROM condition_evaluations WHERE run_id = ?1 AND condition_id = ?2 AND episode_id = ?3",
        params![run_id, condition_id, episode], |row| row.get(0),
    ).optional()?;
    if let Some(serialized) = serialized {
        let mut evaluation: ConditionEvaluation = serde_json::from_str(&serialized)
            .map_err(|error| StoreError::InvalidData(error.to_string()))?;
        evaluation.notification_state = state;
        transaction.execute("UPDATE condition_evaluations SET evidence_json = ?3 WHERE run_id = ?1 AND condition_id = ?2",
            params![run_id, condition_id, serde_json::to_string(&evaluation).map_err(|error| StoreError::InvalidData(error.to_string()))?])?;
    }
    Ok(())
}

fn load_targets(connection: &Connection, run_id: &str) -> Result<Vec<TargetReport>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT target_id, target_name, status, complete, server_version,
                protection_enabled, queries, blocked, blocked_ratio,
                average_processing_seconds, maximum_upstream_seconds, top_client_share,
                dns_upstream_mode, dns_upstream_json, filtering_enabled, rewrites_enabled,
                error_kind, error_detail
         FROM target_observations WHERE run_id = ?1 ORDER BY target_id",
    )?;
    let rows = statement.query_map([run_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, i64>(3)?,
            row.get::<_, Option<String>>(4)?,
            row.get::<_, Option<i64>>(5)?,
            row.get::<_, Option<String>>(6)?,
            row.get::<_, Option<String>>(7)?,
            row.get::<_, Option<f64>>(8)?,
            row.get::<_, Option<f64>>(9)?,
            row.get::<_, Option<f64>>(10)?,
            row.get::<_, Option<f64>>(11)?,
            row.get::<_, Option<String>>(12)?,
            row.get::<_, Option<String>>(13)?,
            row.get::<_, Option<i64>>(14)?,
            row.get::<_, Option<i64>>(15)?,
            row.get::<_, Option<String>>(16)?,
            row.get::<_, Option<String>>(17)?,
        ))
    })?;
    let mut targets = Vec::new();
    for row in rows {
        let row = row?;
        let operational = match (row.5, row.6, row.7, row.8, row.9, row.10, row.11) {
            (
                Some(protection),
                Some(queries),
                Some(blocked),
                Some(ratio),
                Some(processing),
                Some(upstream),
                Some(client),
            ) => Some(OperationalObservation {
                protection_enabled: protection != 0,
                queries: parse_counter(&queries, "query count")?,
                blocked: parse_counter(&blocked, "blocked count")?,
                blocked_ratio: ratio,
                average_processing_seconds: processing,
                maximum_upstream_seconds: upstream,
                top_client_share: client,
            }),
            _ => None,
        };
        let dns = match (row.12, row.13) {
            (Some(mode), Some(upstreams)) => Some(DnsObservation {
                upstream_mode: mode,
                upstream_dns: serde_json::from_str(&upstreams)
                    .map_err(|error| StoreError::InvalidData(error.to_string()))?,
            }),
            _ => None,
        };
        let target_id = row.0;
        targets.push(TargetReport {
            id: target_id.clone(),
            name: row.1,
            status: decode(&row.2)?,
            complete: row.3 != 0,
            server_version: row.4,
            operational,
            dns,
            filtering_enabled: row.14.map(|value| value != 0),
            rewrites_enabled: row.15.map(|value| value != 0),
            upstreams: load_upstreams(connection, run_id, &target_id)?,
            filters: load_filters(connection, run_id, &target_id)?,
            rewrites: load_rewrites(connection, run_id, &target_id)?,
            error_kind: row.16,
            error_detail: row.17,
        });
    }
    Ok(targets)
}

fn load_upstreams(
    connection: &Connection,
    run_id: &str,
    target_id: &str,
) -> Result<Vec<UpstreamObservation>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT upstream_identity, average_seconds, responses FROM upstream_observations
         WHERE run_id = ?1 AND target_id = ?2 ORDER BY ordinal",
    )?;
    let rows = statement
        .query_map(params![run_id, target_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, f64>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(identity, average_seconds, responses)| {
            Ok(UpstreamObservation {
                identity,
                average_seconds,
                responses: responses
                    .map(|count| parse_counter(&count, "upstream response count"))
                    .transpose()?,
            })
        })
        .collect()
}

fn load_filters(
    connection: &Connection,
    run_id: &str,
    target_id: &str,
) -> Result<Vec<FilterObservation>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT filter_url, server_id, enabled, rules_count, last_updated,
                last_updated_unix_seconds
         FROM filter_observations WHERE run_id = ?1 AND target_id = ?2
         ORDER BY filter_url",
    )?;
    let rows = statement.query_map(params![run_id, target_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, Option<String>>(4)?,
            row.get::<_, Option<i64>>(5)?,
        ))
    })?;
    rows.map(|row| {
        let row = row?;
        Ok(FilterObservation {
            url: row.0,
            server_id: row.1,
            enabled: row.2 != 0,
            rules_count: parse_counter(&row.3, "rules count")?,
            last_updated: row.4,
            last_updated_unix_seconds: row.5,
        })
    })
    .collect()
}

fn load_rewrites(
    connection: &Connection,
    run_id: &str,
    target_id: &str,
) -> Result<Vec<RewriteObservation>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT domain, answer, enabled FROM rewrite_observations
         WHERE run_id = ?1 AND target_id = ?2 ORDER BY domain, answer",
    )?;
    statement
        .query_map(params![run_id, target_id], |row| {
            Ok(RewriteObservation {
                domain: row.get(0)?,
                answer: row.get(1)?,
                enabled: row.get::<_, i64>(2)? != 0,
            })
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(StoreError::from)
}

fn load_aggregate(
    connection: &Connection,
    run_id: &str,
) -> Result<Option<AggregateObservation>, StoreError> {
    let row = connection
        .query_row(
            "SELECT local_hour, utc_offset_minutes, combined_queries,
                    combined_blocked_ratio, baseline_age_seconds, same_hour_samples,
                    baseline_ready,
                    -- volume_limit and ratio_limit are no longer read. They held a
                    -- query count and a deviation computed under the old
                    -- thresholds; the limits a run applied now live in each
                    -- condition's expected evidence, named for their units. The
                    -- columns stay because dropping them would change the state
                    -- schema checksum and reject every existing database.
                    resolver_query_share_json, top_client_share_json
             FROM aggregate_observations WHERE run_id = ?1",
            [run_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, f64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                ))
            },
        )
        .optional()?;
    row.map(|row| {
        Ok(AggregateObservation {
            local_hour: u8::try_from(row.0)
                .map_err(|_| StoreError::InvalidData("local hour out of range".to_owned()))?,
            utc_offset_minutes: i32::try_from(row.1)
                .map_err(|_| StoreError::InvalidData("UTC offset out of range".to_owned()))?,
            combined_queries: parse_counter(&row.2, "combined query count")?,
            combined_blocked_ratio: row.3,
            baseline_age_seconds: row.4,
            same_hour_samples: usize_from_i64(row.5, "same-hour sample count")?,
            baseline_ready: row.6 != 0,
            resolver_query_share: serde_json::from_str(&row.7)
                .map_err(|error| StoreError::InvalidData(error.to_string()))?,
            top_client_share: serde_json::from_str(&row.8)
                .map_err(|error| StoreError::InvalidData(error.to_string()))?,
        })
    })
    .transpose()
}

fn load_evaluations(
    connection: &Connection,
    run_id: &str,
) -> Result<Vec<ConditionEvaluation>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT evidence_json FROM condition_evaluations
         WHERE run_id = ?1 ORDER BY condition_id",
    )?;
    let rows = statement.query_map([run_id], |row| row.get::<_, String>(0))?;
    rows.map(|row| {
        serde_json::from_str(&row?).map_err(|error| StoreError::InvalidData(error.to_string()))
    })
    .collect()
}

fn load_notification_reports(
    connection: &Connection,
    run_id: &str,
) -> Result<Vec<NotificationReport>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT id, transition, status, remote_request_id, error_class
         FROM notification_outbox WHERE run_id = ?1 ORDER BY created_at, rowid",
    )?;
    let rows = statement.query_map([run_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, Option<String>>(3)?,
            row.get::<_, Option<String>>(4)?,
        ))
    })?;
    rows.map(|row| {
        let row = row?;
        Ok(NotificationReport {
            condition_ids: load_notification_conditions(connection, &row.0)?,
            id: row.0,
            transition: decode(&row.1)?,
            status: decode(&row.2)?,
            remote_request_id: row.3,
            error_class: row.4,
        })
    })
    .collect()
}

fn load_transitions(
    connection: &Connection,
    run_id: &str,
    _evaluations: &[ConditionEvaluation],
) -> Result<Vec<ConditionTransition>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT DISTINCT n.transition, c.condition_id, c.summary FROM notification_outbox n
         JOIN notification_conditions c ON c.notification_id = n.id WHERE n.run_id = ?1
         ORDER BY CASE n.transition WHEN 'alert' THEN 0 ELSE 1 END, c.condition_id",
    )?;
    statement
        .query_map([run_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .map(|row| {
            let (kind, condition_id, summary) = row?;
            Ok(ConditionTransition {
                condition_id,
                kind: decode(&kind)?,
                summary,
            })
        })
        .collect()
}

fn load_notification_conditions(
    connection: &Connection,
    notification_id: &str,
) -> Result<Vec<String>, StoreError> {
    let mut statement = connection.prepare(
        "SELECT condition_id FROM notification_conditions
         WHERE notification_id = ?1 ORDER BY condition_id",
    )?;
    statement
        .query_map([notification_id], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(StoreError::from)
}

fn parse_timestamp(value: &str) -> Result<i64, StoreError> {
    value
        .parse::<Timestamp>()
        .map(Timestamp::as_second)
        .map_err(|error| StoreError::InvalidData(format!("invalid timestamp: {error}")))
}

#[cfg(test)]
fn schema_checksum() -> String {
    schema::checksum(1)
}

fn canonical_timestamp(value: &str) -> Result<String, StoreError> {
    let timestamp = value
        .parse::<Timestamp>()
        .map_err(|error| StoreError::InvalidData(format!("invalid timestamp: {error}")))?;
    // Fixed precision makes UTC text order chronological, including whole seconds.
    let canonical = format!("{timestamp:.9}");
    if canonical.starts_with('-') {
        return Err(StoreError::InvalidData(
            "timestamps before year zero are unsupported".to_owned(),
        ));
    }
    Ok(canonical)
}

fn acquire_ownership(path: &Path) -> Result<WriterLock, StoreError> {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let database = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if database.metadata()?.nlink() != 1 {
            return Err(StoreError::InvalidData(
                "hard-linked state databases are unsupported".to_owned(),
            ));
        }
    }
    let canonical = fs::canonicalize(path)?;
    let mut lock_path = canonical.into_os_string();
    lock_path.push(".lock");
    // SQLite's own locks conflict with flock on the database on macOS. The
    // canonical sidecar also gives every symlink spelling the same ownership.
    // It must remain in place: unlinking a held lock would permit a second inode.
    let file = options.open(PathBuf::from(lock_path))?;
    match file.try_lock() {
        Ok(()) => Ok(WriterLock(file)),
        Err(fs::TryLockError::WouldBlock) => Err(StoreError::AlreadyInUse(path.to_path_buf())),
        Err(fs::TryLockError::Error(error)) => Err(StoreError::Io(error)),
    }
}

fn set_private_permissions(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(StoreError::Permissions)?;
    }
    Ok(())
}

fn encode<T: Serialize>(value: T) -> Result<String, StoreError> {
    let value =
        serde_json::to_value(value).map_err(|error| StoreError::InvalidData(error.to_string()))?;
    value
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| StoreError::InvalidData("enum did not serialize as a string".to_owned()))
}

fn decode<T: DeserializeOwned>(value: &str) -> Result<T, StoreError> {
    serde_json::from_value(serde_json::Value::String(value.to_owned()))
        .map_err(|error| StoreError::InvalidData(error.to_string()))
}

fn bool_i64(value: bool) -> i64 {
    i64::from(value)
}

fn i64_from_usize(value: usize) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::InvalidData("value exceeds SQLite integer".to_owned()))
}

fn usize_from_i64(value: i64, label: &str) -> Result<usize, StoreError> {
    usize::try_from(value).map_err(|_| StoreError::InvalidData(format!("{label} is negative")))
}

fn u32_from_i64(value: i64, label: &str) -> Result<u32, StoreError> {
    u32::try_from(value).map_err(|_| StoreError::InvalidData(format!("{label} is out of range")))
}

fn parse_counter(value: &str, label: &str) -> Result<u64, StoreError> {
    let count = value
        .parse::<u64>()
        .map_err(|_| StoreError::InvalidData(format!("{label} is outside u64")))?;
    if count.to_string() != value {
        return Err(StoreError::InvalidData(format!(
            "{label} is not a canonical unsigned integer"
        )));
    }
    Ok(count)
}

fn transition_order(kind: TransitionKind) -> u8 {
    u8::from(kind != TransitionKind::Alert)
}

fn truncate_chars(value: &str, maximum: usize) -> String {
    value.chars().take(maximum).collect()
}

#[cfg(test)]
#[path = "ownership_tests.rs"]
mod ownership_tests;

#[cfg(test)]
#[path = "reliability_tests.rs"]
mod reliability_tests;

#[cfg(test)]
mod tests {
    use rusqlite::params;
    use sentinel_core::{NotificationStatus, OutboxMessage, TransitionKind};
    use tempfile::tempdir;

    use super::{
        NOTIFICATION_STATUSES, NotificationAttemptOutcome, OutboxTransition, StateStore,
        StoreError, prune_runs, transition_outbox,
    };

    /// ADR 0014 rule 5: every status change an outbox transition may make.
    #[test]
    fn outbox_transitions_follow_their_table() {
        use NotificationStatus as S;
        const ALLOWED: &[(&str, S, S)] = &[
            ("claim", S::Pending, S::InFlight),
            ("claim", S::Retryable, S::InFlight),
            ("settle", S::InFlight, S::Delivered),
            ("settle", S::InFlight, S::Retryable),
            ("settle", S::InFlight, S::Failed),
            ("settle", S::InFlight, S::Unknown),
            ("cancel", S::Pending, S::Cancelled),
            ("cancel", S::Retryable, S::Cancelled),
        ];
        let allowed = |name: &str, from: S, to: S| ALLOWED.contains(&(name, from, to));
        for from in NOTIFICATION_STATUSES {
            assert_eq!(
                OutboxTransition::CLAIM.next(from),
                allowed("claim", from, S::InFlight).then_some(S::InFlight),
                "claim from {from:?}",
            );
            assert_eq!(
                OutboxTransition::Cancel.next(from),
                allowed("cancel", from, S::Cancelled).then_some(S::Cancelled),
                "cancel from {from:?}",
            );
            for to in NOTIFICATION_STATUSES {
                let settle = OutboxTransition::Settle {
                    status: to,
                    completed_at: "2026-01-01T00:00:00Z",
                    remote_request_id: None,
                    error_class: None,
                };
                assert_eq!(
                    settle.next(from),
                    allowed("settle", from, to).then_some(to),
                    "settle {from:?} as {to:?}",
                );
            }
        }
    }

    #[test]
    fn an_outbox_transition_from_a_disallowed_status_writes_nothing() {
        let directory = tempdir().expect("tempdir");
        let mut store = StateStore::open(&directory.path().join("state.sqlite")).expect("store");
        store
            .connection
            .execute(
                "INSERT INTO runs(
                   id, started_at, completed_at, mode, config_sha256, status,
                   expected_targets, complete_targets, minimum_targets, exit_code
                 ) VALUES ('run', ?1, ?1, 'live', 'sha256:synthetic', 'complete', 1, 1, 1, 0)",
                ["2026-01-01T00:00:00Z"],
            )
            .expect("run");
        store
            .connection
            .execute(
                "INSERT INTO notification_outbox(
                   id, run_id, transition, title, message, priority, status, created_at
                 ) VALUES ('notification', 'run', 'alert', 'title', '- summary', 0, 'delivered', ?1)",
                ["2026-01-01T00:00:00Z"],
            )
            .expect("outbox");
        let transaction = store.connection.transaction().expect("transaction");
        let error = transition_outbox(&transaction, "notification", &OutboxTransition::Cancel)
            .expect_err("a delivered notification cannot be cancelled");
        assert!(matches!(error, StoreError::InvalidData(_)));
        let status: String = transaction
            .query_row(
                "SELECT status FROM notification_outbox WHERE id = 'notification'",
                [],
                |row| row.get(0),
            )
            .expect("status");
        assert_eq!(status, "delivered");
    }

    #[test]
    fn schema_checksum_is_stable() {
        // Independently computed: shasum -a 256 schemas/state-v1.sql. Every
        // existing database carries this value and is validated against it on
        // open, so it may only change when the schema itself does.
        assert_eq!(
            super::schema_checksum(),
            "sha256:c20114ff4e503f57ec4d0da4c9e667ed1158efae9a0b4eb7738f7fef9ca29c1d"
        );
    }

    #[test]
    fn creates_current_database_with_private_permissions() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("state.sqlite");
        let store = StateStore::open(&path).expect("store");
        assert_eq!(store.schema_version(), 3);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn refuses_a_future_state_schema() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("state.sqlite");
        let store = StateStore::open(&path).expect("store");
        store
            .connection
            .execute_batch("PRAGMA user_version = 4")
            .expect("set version");
        drop(store);
        let error = StateStore::open(&path).expect_err("future schema must fail");
        assert!(matches!(error, StoreError::UnsupportedVersion { .. }));
    }

    #[test]
    fn interrupted_run_transaction_never_appears_complete() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("state.sqlite");
        let mut store = StateStore::open(&path).expect("store");
        {
            let transaction = store.connection.transaction().expect("transaction");
            transaction
                .execute(
                    "INSERT INTO runs(
                       id, started_at, completed_at, mode, config_sha256, status,
                       expected_targets, complete_targets, minimum_targets, exit_code
                     ) VALUES (?1, ?2, ?2, 'dry_run', 'sha256:synthetic', 'complete', 1, 1, 1, 0)",
                    params!["interrupted", "2026-01-01T00:00:00Z"],
                )
                .expect("insert");
        }
        let count: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM runs", [], |row| row.get(0))
            .expect("count");
        assert_eq!(count, 0);
    }

    #[test]
    fn prevents_live_and_dry_runs_from_sharing_state() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("state.sqlite");
        let store = StateStore::open(&path).expect("store");
        store
            .connection
            .execute(
                "INSERT INTO runs(
                   id, started_at, completed_at, mode, config_sha256, status,
                   expected_targets, complete_targets, minimum_targets, exit_code
                 ) VALUES (?1, ?2, ?2, 'dry_run', 'sha256:synthetic', 'complete', 1, 1, 1, 0)",
                params!["dry-run", "2026-01-01T00:00:00Z"],
            )
            .expect("insert");
        store
            .connection
            .execute(
                "INSERT INTO state_identity(singleton, run_mode) VALUES (1, 'dry_run')",
                [],
            )
            .expect("mode binding");
        store
            .ensure_run_mode(sentinel_core::RunMode::DryRun)
            .expect("same mode");
        let error = store
            .ensure_run_mode(sentinel_core::RunMode::Live)
            .expect_err("mixed mode must fail");
        assert!(error.to_string().contains("cannot be used"));
    }

    #[test]
    fn retention_pruning_keeps_the_inclusive_cutoff() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("state.sqlite");
        let mut store = StateStore::open(&path).expect("store");
        for (id, completed_at) in [
            ("old", "2026-01-01T00:00:00Z"),
            ("cutoff", "2026-01-02T00:00:00Z"),
            ("new", "2026-01-03T00:00:00Z"),
        ] {
            store
                .connection
                .execute(
                    "INSERT INTO runs(
                       id, started_at, completed_at, mode, config_sha256, status,
                       expected_targets, complete_targets, minimum_targets, exit_code
                     ) VALUES (?1, ?2, ?2, 'dry_run', 'sha256:synthetic', 'complete', 1, 1, 1, 0)",
                    params![id, completed_at],
                )
                .expect("insert");
        }
        let transaction = store.connection.transaction().expect("transaction");
        prune_runs(&transaction, "2026-01-02T00:00:00Z").expect("prune");
        transaction.commit().expect("commit");
        let ids = store
            .connection
            .prepare("SELECT id FROM runs ORDER BY id")
            .expect("statement")
            .query_map([], |row| row.get::<_, String>(0))
            .expect("query")
            .collect::<Result<Vec<_>, _>>()
            .expect("ids");
        assert_eq!(ids, vec!["cutoff".to_owned(), "new".to_owned()]);
    }

    #[test]
    fn pending_batches_keep_age_order_and_send_alerts_first_at_equal_times() {
        let directory = tempdir().expect("tempdir");
        let store = StateStore::open(&directory.path().join("state.sqlite")).expect("store");
        store
            .connection
            .execute(
                "INSERT INTO runs(
                   id, started_at, completed_at, mode, config_sha256, status,
                   expected_targets, complete_targets, minimum_targets, exit_code
                 ) VALUES ('run', ?1, ?1, 'live', 'sha256:synthetic', 'complete', 1, 1, 1, 0)",
                ["2026-01-01T00:00:00Z"],
            )
            .expect("run");
        // IDs deliberately sort the newer resolution before the alert.
        for (id, kind, created_at) in [
            ("z-old-resolution", "resolution", "2026-01-01T00:00:00Z"),
            ("a-resolution", "resolution", "2026-01-01T00:05:00Z"),
            ("z-alert", "alert", "2026-01-01T00:05:00Z"),
        ] {
            store
                .connection
                .execute(
                    "INSERT INTO notification_outbox(
                       id, run_id, transition, title, message, priority, status, created_at
                     ) VALUES (?1, 'run', ?2, 'title', '- summary', 0, 'pending', ?3)",
                    params![id, kind, created_at],
                )
                .expect("outbox");
        }
        let pending = store
            .pending_outbox("2026-01-01T00:05:00Z")
            .expect("pending");
        assert_eq!(
            pending
                .iter()
                .map(|message| message.id.as_str())
                .collect::<Vec<_>>(),
            ["z-old-resolution", "z-alert", "a-resolution"]
        );
    }

    #[test]
    fn retryable_notification_obeys_backoff_then_can_deliver() {
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join("state.sqlite");
        let mut store = StateStore::open(&path).expect("store");
        store
            .connection
            .execute(
                "INSERT INTO runs(
                   id, started_at, completed_at, mode, config_sha256, status,
                   expected_targets, complete_targets, minimum_targets, exit_code
                 ) VALUES ('run', ?1, ?1, 'live', 'sha256:synthetic', 'complete', 1, 1, 1, 0)",
                ["2026-01-01T00:00:00Z"],
            )
            .expect("run");
        store
            .connection
            .execute(
                "INSERT INTO notification_outbox(
                   id, run_id, transition, title, message, priority, status, created_at
                 ) VALUES ('notification', 'run', 'alert', 'title', '- summary', 0, 'pending', ?1)",
                ["2026-01-01T00:00:00Z"],
            )
            .expect("outbox");
        store
            .connection
            .execute(
                "INSERT INTO notification_conditions(notification_id, condition_id, episode_id, summary)
                 VALUES ('notification', 'target:a:test', 'episode', 'summary')",
                [],
            )
            .expect("condition");
        let message = OutboxMessage {
            id: "notification".to_owned(),
            run_id: "run".to_owned(),
            transition: TransitionKind::Alert,
            title: "title".to_owned(),
            message: "- summary".to_owned(),
            priority: 0,
            status: NotificationStatus::Pending,
            condition_ids: vec!["target:a:test".to_owned()],
        };
        let attempt = store
            .begin_notification_attempt(&message, "2026-01-01T00:00:00Z", &message.run_id)
            .expect("begin");
        store
            .record_notification_attempt(
                &attempt,
                "2026-01-01T00:00:01Z",
                &NotificationAttemptOutcome::Retryable {
                    http_status: Some(503),
                    error_class: "synthetic".to_owned(),
                },
            )
            .expect("retryable");
        assert!(
            store
                .pending_outbox("2026-01-01T00:00:05Z")
                .expect("pending")
                .is_empty()
        );
        assert_eq!(
            store
                .pending_outbox("2026-01-01T00:00:06Z")
                .expect("pending")
                .len(),
            1
        );
        let attempt = store
            .begin_notification_attempt(&message, "2026-01-01T00:00:06Z", &message.run_id)
            .expect("begin retry");
        store
            .record_notification_attempt(
                &attempt,
                "2026-01-01T00:00:07Z",
                &NotificationAttemptOutcome::Delivered {
                    http_status: 200,
                    remote_request_id: "synthetic-request".to_owned(),
                },
            )
            .expect("delivered");
        assert!(
            store
                .pending_outbox("2026-01-01T00:10:00Z")
                .expect("pending")
                .is_empty()
        );
    }
}
