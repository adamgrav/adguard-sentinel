use std::collections::BTreeMap;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const REPORT_SCHEMA_VERSION: u32 = 1;
pub const STATE_SCHEMA_VERSION: u32 = 3;

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Warning,
    Error,
    Critical,
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "warning" => Ok(Self::Warning),
            "error" => Ok(Self::Error),
            "critical" => Ok(Self::Critical),
            _ => Err(format!("unsupported severity {value:?}")),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    Live,
    DryRun,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Complete,
    Partial,
    Unhealthy,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetStatus {
    Complete,
    AuthenticationRejected,
    AuthenticationCooldown,
    Unavailable,
    InvalidResponse,
    UnsupportedVersion,
    ResponseTooLarge,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperationalObservation {
    pub protection_enabled: bool,
    pub queries: u64,
    pub blocked: u64,
    pub blocked_ratio: f64,
    pub average_processing_seconds: f64,
    pub maximum_upstream_seconds: f64,
    pub top_client_share: f64,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsObservation {
    pub upstream_mode: String,
    pub upstream_dns: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamObservation {
    pub identity: String,
    /// `AdGuard Home`'s average over the successful, uncached responses this
    /// upstream gave within the reported statistics window.
    pub average_seconds: f64,
    /// The number of responses behind `average_seconds`. Absent only for
    /// observations recorded before state v3, which did not retain it.
    pub responses: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FilterObservation {
    pub url: String,
    pub server_id: i64,
    pub enabled: bool,
    pub rules_count: u64,
    pub last_updated: Option<String>,
    pub last_updated_unix_seconds: Option<i64>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RewriteObservation {
    pub domain: String,
    pub answer: String,
    pub enabled: bool,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetReport {
    pub id: String,
    pub name: String,
    pub status: TargetStatus,
    pub complete: bool,
    pub server_version: Option<String>,
    pub operational: Option<OperationalObservation>,
    pub dns: Option<DnsObservation>,
    pub filtering_enabled: Option<bool>,
    pub rewrites_enabled: Option<bool>,
    pub upstreams: Vec<UpstreamObservation>,
    pub filters: Vec<FilterObservation>,
    pub rewrites: Vec<RewriteObservation>,
    pub error_kind: Option<String>,
    pub error_detail: Option<String>,
}

impl TargetReport {
    pub fn incomplete(
        id: impl Into<String>,
        name: impl Into<String>,
        status: TargetStatus,
        error_kind: impl Into<String>,
        error_detail: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            status,
            complete: false,
            server_version: None,
            operational: None,
            dns: None,
            filtering_enabled: None,
            rewrites_enabled: None,
            upstreams: Vec::new(),
            filters: Vec::new(),
            rewrites: Vec::new(),
            error_kind: Some(error_kind.into()),
            error_detail: Some(error_detail.into()),
        }
    }
}

/// One persisted per-target statistics reading.
///
/// Holds the raw cumulative counters that `AdGuard Home` reported, not rates.
/// Rates are derived on read by differencing consecutive readings; see ADR 0012.
/// Counts are kept as integers so that differencing is exact.
#[derive(Clone, Debug, PartialEq)]
pub struct TargetSample {
    /// Identifies the run this reading came from. Group membership is keyed on
    /// it rather than on the timestamp, which is stored to second resolution and
    /// so cannot distinguish two runs that land in the same second.
    pub run_id: String,
    pub target_id: String,
    pub timestamp: i64,
    pub queries: u64,
    pub blocked: u64,
}

/// One persisted per-target reading of cumulative upstream response counts.
///
/// Like [`TargetSample`], it holds what `AdGuard Home` reported, and latency
/// windows are derived on read by differencing consecutive readings.
#[derive(Clone, Debug, PartialEq)]
pub struct UpstreamSample {
    pub target_id: String,
    /// When the run started, before any request; the statistics were read
    /// between this and `timestamp`.
    pub observation_started: i64,
    /// When the run completed.
    pub timestamp: i64,
    pub upstreams: Vec<UpstreamCounter>,
}

/// One upstream's cumulative responses and their summed duration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamCounter {
    pub identity: String,
    pub responses: u64,
    pub total_microseconds: u64,
}

impl UpstreamCounter {
    /// Recovers the summed duration behind an `AdGuard Home` average.
    ///
    /// `AdGuard Home` sums whole microseconds and divides by the response count
    /// to report an average in seconds. Multiplying back and rounding restores
    /// that integer sum, whose error stays far below half a microsecond for any
    /// realistic total; differencing integers then cannot invent latency.
    /// Returns `None` for a value that cannot be such a sum.
    #[must_use]
    pub fn from_average(identity: &str, average_seconds: f64, responses: u64) -> Option<Self> {
        if !average_seconds.is_finite() || average_seconds < 0.0 {
            return None;
        }
        let total = (average_seconds * 1_000_000.0 * responses as f64).round();
        // 2^53: beyond this an f64 cannot represent every integer sum.
        if total > 9_007_199_254_740_992.0 {
            return None;
        }
        // Checked above: `total` is a nonnegative integer no larger than 2^53.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let total_microseconds = total as u64;
        Some(Self {
            identity: identity.to_owned(),
            responses,
            total_microseconds,
        })
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AggregateObservation {
    pub local_hour: u8,
    pub utc_offset_minutes: i32,
    pub combined_queries: u64,
    pub combined_blocked_ratio: f64,
    pub baseline_age_seconds: i64,
    pub same_hour_samples: usize,
    pub baseline_ready: bool,
    pub resolver_query_share: BTreeMap<String, f64>,
    pub top_client_share: BTreeMap<String, f64>,
}

/// Reports persisted by 0.1.0 carry no `reason`, so one is supplied rather than
/// failing the read. Never produced by an evaluation.
fn unrecorded_reason() -> String {
    "unrecorded".to_owned()
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvaluationOutcome {
    Active,
    Clear,
    NotEvaluated,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionEvaluation {
    pub id: String,
    pub target_id: Option<String>,
    /// What was checked. Stable for a given `id` across runs and outcomes, so a
    /// consumer can group by it.
    pub kind: String,
    /// What the check found this time. Varies with `outcome`, and is where the
    /// specific divergence lives. Absent from reports persisted by 0.1.0, which
    /// read back as `unrecorded`.
    #[serde(default = "unrecorded_reason")]
    pub reason: String,
    pub severity: Severity,
    pub outcome: EvaluationOutcome,
    /// Human sentence chosen from `outcome`: a clear row reads as the pass, an
    /// active row reads as the failure.
    pub summary: String,
    pub expected: Value,
    pub observed: Value,
    pub evidence_source: String,
    pub observation_complete: bool,
    pub sustain_runs: u32,
    pub recovery_runs: u32,
    /// Consecutive active runs, counted toward `sustain_runs`. Persisted in the
    /// `active_count` column, whose name the versioned state schema pins.
    #[serde(alias = "active_count")]
    pub consecutive_active: u32,
    /// Consecutive clear runs, counted toward `recovery_runs`. Persisted in the
    /// `clear_count` column, whose name the versioned state schema pins.
    #[serde(alias = "clear_count")]
    pub consecutive_clear: u32,
    pub lifecycle: ConditionLifecycle,
    pub notification_state: AlertDeliveryState,
    pub first_observed_at: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionLifecycle {
    Clear,
    Pending,
    Firing,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertDeliveryState {
    Never,
    Pending,
    Delivered,
    Suppressed,
    Failed,
    Unknown,
    Resolved,
}

impl AlertDeliveryState {
    /// The delivery state a settled notification result means for its
    /// episode, or `None` for a result that leaves it unchanged.
    pub fn for_result(transition: TransitionKind, status: NotificationStatus) -> Option<Self> {
        match (status, transition) {
            (NotificationStatus::Delivered, TransitionKind::Alert) => Some(Self::Delivered),
            (NotificationStatus::Delivered, TransitionKind::Resolution) => Some(Self::Resolved),
            (NotificationStatus::Failed, _) => Some(Self::Failed),
            (NotificationStatus::Unknown, _) => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// The stored fields of a [`ConditionState`].
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionRecord {
    pub id: String,
    pub target_id: Option<String>,
    pub kind: String,
    pub severity: Severity,
    pub lifecycle: ConditionLifecycle,
    pub first_observed_at: Option<String>,
    pub last_observed_at: Option<String>,
    pub consecutive_active: u32,
    pub consecutive_clear: u32,
    pub alert_delivery_state: AlertDeliveryState,
    pub last_transition_run: Option<String>,
    #[serde(default)]
    pub episode_id: Option<String>,
}

/// A condition's persisted latch. Only [`ConditionState::advance`] and
/// [`ConditionState::record_delivery`] change it (ADR 0014). Storage reads it
/// through [`ConditionState::record`] and restores it with
/// [`ConditionState::restore`].
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(transparent)]
pub struct ConditionState {
    record: ConditionRecord,
}

/// Unsent notifications a latch step makes obsolete.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutboxCancellation {
    /// A new episode began, so every unsent notification of the previous one
    /// is obsolete.
    AllUnsent,
    /// The episode recovered before its alert was delivered.
    UnsentAlerts,
}

/// The effects of one latch step, for the store to carry out.
#[derive(Clone, Debug, Default)]
pub struct LatchStep {
    pub transition: Option<ConditionTransition>,
    pub cancel: Option<OutboxCancellation>,
}

impl ConditionState {
    pub fn from_evaluation(evaluation: &ConditionEvaluation) -> Self {
        Self::restore(ConditionRecord {
            id: evaluation.id.clone(),
            target_id: evaluation.target_id.clone(),
            kind: evaluation.kind.clone(),
            severity: evaluation.severity,
            lifecycle: ConditionLifecycle::Clear,
            first_observed_at: None,
            last_observed_at: None,
            consecutive_active: 0,
            consecutive_clear: 0,
            alert_delivery_state: AlertDeliveryState::Never,
            last_transition_run: None,
            episode_id: None,
        })
    }

    /// Restores a latch exactly as storage recorded it.
    pub fn restore(record: ConditionRecord) -> Self {
        Self { record }
    }

    pub fn record(&self) -> &ConditionRecord {
        &self.record
    }

    /// Advances the latch by one evaluation and copies the result into it.
    pub fn advance(
        &mut self,
        evaluation: &mut ConditionEvaluation,
        observed_at: &str,
        run_id: &str,
        suppress_notifications: bool,
    ) -> LatchStep {
        let state = &mut self.record;
        let previous_lifecycle = state.lifecycle;
        let previous_delivery = state.alert_delivery_state;
        state.kind.clone_from(&evaluation.kind);
        state.severity = evaluation.severity;
        if evaluation.outcome == EvaluationOutcome::NotEvaluated {
            self.copy_to(evaluation);
            return LatchStep::default();
        }
        state.last_observed_at = Some(observed_at.to_owned());
        let mut step = LatchStep::default();
        match evaluation.outcome {
            EvaluationOutcome::Active => {
                if state.lifecycle == ConditionLifecycle::Clear {
                    state.episode_id = Some(run_id.to_owned());
                    state.alert_delivery_state = AlertDeliveryState::Never;
                    step.cancel = Some(OutboxCancellation::AllUnsent);
                }
                state.consecutive_clear = 0;
                state.consecutive_active = state.consecutive_active.saturating_add(1);
                if state.first_observed_at.is_none() {
                    state.first_observed_at = Some(observed_at.to_owned());
                }
                if state.lifecycle != ConditionLifecycle::Firing
                    && state.consecutive_active >= evaluation.sustain_runs
                {
                    state.lifecycle = ConditionLifecycle::Firing;
                    state.last_transition_run = Some(run_id.to_owned());
                    state.alert_delivery_state = if suppress_notifications {
                        AlertDeliveryState::Suppressed
                    } else {
                        AlertDeliveryState::Pending
                    };
                    step.transition = Some(ConditionTransition {
                        condition_id: evaluation.id.clone(),
                        kind: TransitionKind::Alert,
                        summary: evaluation.summary.clone(),
                    });
                } else if state.lifecycle == ConditionLifecycle::Clear {
                    state.lifecycle = ConditionLifecycle::Pending;
                }
            }
            EvaluationOutcome::Clear => {
                state.consecutive_active = 0;
                state.consecutive_clear = state.consecutive_clear.saturating_add(1);
                if state.consecutive_clear >= evaluation.recovery_runs {
                    state.lifecycle = ConditionLifecycle::Clear;
                    state.first_observed_at = None;
                    if previous_lifecycle == ConditionLifecycle::Firing
                        && (previous_delivery == AlertDeliveryState::Delivered
                            || (suppress_notifications
                                && previous_delivery == AlertDeliveryState::Suppressed))
                    {
                        state.last_transition_run = Some(run_id.to_owned());
                        state.alert_delivery_state = if suppress_notifications {
                            AlertDeliveryState::Suppressed
                        } else {
                            AlertDeliveryState::Pending
                        };
                        step.transition = Some(ConditionTransition {
                            condition_id: evaluation.id.clone(),
                            kind: TransitionKind::Resolution,
                            summary: evaluation.summary.clone(),
                        });
                    } else if previous_lifecycle != ConditionLifecycle::Clear
                        && previous_delivery == AlertDeliveryState::Pending
                    {
                        state.alert_delivery_state = AlertDeliveryState::Never;
                        step.cancel = Some(OutboxCancellation::UnsentAlerts);
                    }
                }
            }
            EvaluationOutcome::NotEvaluated => {}
        }
        self.copy_to(evaluation);
        step
    }

    /// Records a notification result for `episode`. A result for an earlier
    /// episode is late and changes nothing. Returns whether the state changed.
    pub fn record_delivery(
        &mut self,
        episode: &str,
        transition: TransitionKind,
        status: NotificationStatus,
    ) -> bool {
        let Some(delivery) = AlertDeliveryState::for_result(transition, status) else {
            return false;
        };
        if self.record.episode_id.as_deref() != Some(episode) {
            return false;
        }
        self.record.alert_delivery_state = delivery;
        true
    }

    fn copy_to(&self, evaluation: &mut ConditionEvaluation) {
        let state = &self.record;
        evaluation.consecutive_active = state.consecutive_active;
        evaluation.consecutive_clear = state.consecutive_clear;
        evaluation.lifecycle = state.lifecycle;
        evaluation.notification_state = state.alert_delivery_state;
        evaluation
            .first_observed_at
            .clone_from(&state.first_observed_at);
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub id: String,
    pub target_id: Option<String>,
    /// What was checked. Stable for a given `id`; see `ConditionEvaluation`.
    pub kind: String,
    /// Why this finding is active. See `ConditionEvaluation::reason`.
    #[serde(default = "unrecorded_reason")]
    pub reason: String,
    pub severity: Severity,
    pub lifecycle: ConditionLifecycle,
    pub first_observed_at: Option<String>,
    pub consecutive_active: u32,
    pub consecutive_clear: u32,
    pub notification_state: AlertDeliveryState,
    pub summary: String,
    pub expected: Value,
    pub observed: Value,
    pub evidence_source: String,
    pub observation_complete: bool,
}

impl From<&ConditionEvaluation> for Finding {
    fn from(evaluation: &ConditionEvaluation) -> Self {
        Self {
            id: evaluation.id.clone(),
            target_id: evaluation.target_id.clone(),
            kind: evaluation.kind.clone(),
            reason: evaluation.reason.clone(),
            severity: evaluation.severity,
            lifecycle: evaluation.lifecycle,
            first_observed_at: evaluation.first_observed_at.clone(),
            consecutive_active: evaluation.consecutive_active,
            consecutive_clear: evaluation.consecutive_clear,
            notification_state: evaluation.notification_state,
            summary: evaluation.summary.clone(),
            expected: evaluation.expected.clone(),
            observed: evaluation.observed.clone(),
            evidence_source: evaluation.evidence_source.clone(),
            observation_complete: evaluation.observation_complete,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionKind {
    Alert,
    Resolution,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConditionTransition {
    pub condition_id: String,
    pub kind: TransitionKind,
    pub summary: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationStatus {
    Pending,
    InFlight,
    Suppressed,
    Delivered,
    Retryable,
    Failed,
    Unknown,
    Cancelled,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationReport {
    pub id: String,
    pub transition: TransitionKind,
    pub condition_ids: Vec<String>,
    pub status: NotificationStatus,
    pub remote_request_id: Option<String>,
    pub error_class: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryAction {
    Attempt,
    Recovered,
}

/// Delivery work handled by this run, including messages from older runs.
/// The outcome is a snapshot; a later retry does not rewrite this activity.
#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryActivity {
    pub attempt_id: String,
    pub origin_run_id: String,
    pub action: DeliveryAction,
    pub notification: NotificationReport,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunHealth {
    pub minimum_complete_targets: usize,
    pub complete_targets: usize,
    pub met: bool,
    pub issues: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExitReport {
    pub code: u8,
    pub reason: String,
}

impl ExitReport {
    /// The report for an exit code: the one mapping from code to reason.
    pub fn for_code(code: u8) -> Self {
        let reason = match code {
            0 => "observation completed",
            1 => "finding met fail-on threshold",
            2 => "invocation or configuration error",
            3 => "minimum complete target count was not met",
            4 => "notification delivery was not confirmed",
            5 => "state persistence failed",
            _ => "reserved exit code",
        };
        Self {
            code,
            reason: reason.to_owned(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunReport {
    pub schema_version: u32,
    pub run_id: String,
    pub mode: RunMode,
    pub started_at: String,
    pub completed_at: String,
    pub config_sha256: String,
    pub state_schema_version: u32,
    pub run_status: RunStatus,
    pub expected_targets: usize,
    pub complete_targets: usize,
    pub minimum_complete_targets: usize,
    pub targets: Vec<TargetReport>,
    pub aggregate: Option<AggregateObservation>,
    pub evaluations: Vec<ConditionEvaluation>,
    pub findings: Vec<Finding>,
    pub transitions: Vec<ConditionTransition>,
    pub notifications: Vec<NotificationReport>,
    #[serde(default)]
    pub delivery_activity: Vec<DeliveryActivity>,
    pub health: RunHealth,
    pub exit: ExitReport,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TargetRuntimeState {
    pub target_id: String,
    pub auth_failed_at: Option<i64>,
    pub auth_retry_after: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct OutboxMessage {
    pub id: String,
    pub run_id: String,
    pub transition: TransitionKind,
    pub title: String,
    pub message: String,
    pub priority: i8,
    pub status: NotificationStatus,
    pub condition_ids: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::{ConditionEvaluation, EvaluationOutcome, ExitReport};

    /// A 0.1.0 state database stores each evaluation as serialised JSON and
    /// `report` reads it back, so a 0.1.1 binary meeting 0.1.0 rows must not
    /// fail the read. The counters arrive under their old names and `reason` is
    /// absent entirely.
    #[test]
    fn an_evaluation_persisted_by_0_1_0_still_reads() {
        let persisted = r#"{
            "id": "target:resolver-a:filter:8d676d2e2236732b",
            "target_id": "resolver-a",
            "kind": "required_filter_stale",
            "severity": "warning",
            "outcome": "clear",
            "summary": "Resolver A has a stale required filter",
            "expected": { "enabled": true, "maximum_age_hours": 72 },
            "observed": { "enabled": true },
            "evidence_source": "GET /control/filtering/status filters",
            "observation_complete": true,
            "sustain_runs": 4,
            "recovery_runs": 1,
            "active_count": 0,
            "clear_count": 3,
            "lifecycle": "clear",
            "notification_state": "never",
            "first_observed_at": null
        }"#;

        let evaluation: ConditionEvaluation =
            serde_json::from_str(persisted).expect("a 0.1.0 evaluation must still deserialize");

        assert_eq!(evaluation.consecutive_active, 0);
        assert_eq!(evaluation.consecutive_clear, 3);
        assert_eq!(evaluation.reason, "unrecorded");
        assert_eq!(evaluation.outcome, EvaluationOutcome::Clear);
        // History is reported as it was recorded, not retrospectively corrected.
        assert_eq!(evaluation.kind, "required_filter_stale");
        assert_eq!(evaluation.summary, "Resolver A has a stale required filter");
    }

    #[test]
    fn every_documented_exit_code_has_a_distinct_reason() {
        let reasons: Vec<String> = (0..=5)
            .map(|code| ExitReport::for_code(code).reason)
            .collect();
        assert_eq!(
            reasons,
            [
                "observation completed",
                "finding met fail-on threshold",
                "invocation or configuration error",
                "minimum complete target count was not met",
                "notification delivery was not confirmed",
                "state persistence failed",
            ]
        );
        assert_eq!(ExitReport::for_code(6).reason, "reserved exit code");
    }

    /// The new names are what a 0.1.1 report writes, so they must round-trip too.
    #[test]
    fn an_evaluation_round_trips_through_its_current_names() {
        let persisted = r#"{
            "id": "target:resolver-a:filter:8d676d2e2236732b",
            "target_id": "resolver-a",
            "kind": "required_filter",
            "reason": "matches_policy",
            "severity": "warning",
            "outcome": "clear",
            "summary": "Resolver A required filter matches declared policy",
            "expected": {},
            "observed": {},
            "evidence_source": "GET /control/filtering/status filters",
            "observation_complete": true,
            "sustain_runs": 4,
            "recovery_runs": 1,
            "consecutive_active": 0,
            "consecutive_clear": 3,
            "lifecycle": "clear",
            "notification_state": "never",
            "first_observed_at": null
        }"#;

        let evaluation: ConditionEvaluation =
            serde_json::from_str(persisted).expect("current shape");
        let encoded = serde_json::to_string(&evaluation).expect("encode");
        let again: ConditionEvaluation = serde_json::from_str(&encoded).expect("round trip");

        assert_eq!(again.reason, "matches_policy");
        assert_eq!(again.consecutive_clear, 3);
    }
}

/// ADR 0014 rule 5: the latch's transition table, checked for every lifecycle,
/// delivery state, outcome, threshold position, and suppression setting.
#[cfg(test)]
mod latch_table {
    use serde_json::json;

    use super::{
        AlertDeliveryState as D, ConditionEvaluation, ConditionLifecycle as L, ConditionRecord,
        ConditionState, EvaluationOutcome as O, OutboxCancellation as C, Severity,
        TransitionKind as T,
    };

    const SUSTAIN: u32 = 2;
    const RECOVERY: u32 = 2;

    /// The documented next lifecycle, delivery state, transition, and
    /// cancellation for one step.
    fn expected(
        lifecycle: L,
        delivery: D,
        outcome: O,
        reaches_threshold: bool,
        suppress: bool,
    ) -> (L, D, Option<T>, Option<C>) {
        let announced = if suppress { D::Suppressed } else { D::Pending };
        match (outcome, lifecycle) {
            // A new episode voids the previous one's unsent notifications.
            (O::Active, L::Clear) if reaches_threshold => {
                (L::Firing, announced, Some(T::Alert), Some(C::AllUnsent))
            }
            (O::Active, L::Clear) => (L::Pending, D::Never, None, Some(C::AllUnsent)),
            (O::Active, L::Pending) if reaches_threshold => {
                (L::Firing, announced, Some(T::Alert), None)
            }
            (O::Active | O::NotEvaluated, _) => (lifecycle, delivery, None, None),
            (O::Clear, _) if !reaches_threshold => (lifecycle, delivery, None, None),
            // Only a confirmed (or, when suppressed, simulated) alert resolves.
            (O::Clear, L::Firing)
                if delivery == D::Delivered || (suppress && delivery == D::Suppressed) =>
            {
                (L::Clear, announced, Some(T::Resolution), None)
            }
            // Recovering before the alert went out cancels it unsent.
            (O::Clear, L::Pending | L::Firing) if delivery == D::Pending => {
                (L::Clear, D::Never, None, Some(C::UnsentAlerts))
            }
            (O::Clear, _) => (L::Clear, delivery, None, None),
        }
    }

    #[test]
    fn every_step_follows_the_transition_table() {
        for lifecycle in [L::Clear, L::Pending, L::Firing] {
            for delivery in [
                D::Never,
                D::Pending,
                D::Delivered,
                D::Suppressed,
                D::Failed,
                D::Unknown,
                D::Resolved,
            ] {
                for outcome in [O::Active, O::Clear, O::NotEvaluated] {
                    for reaches_threshold in [false, true] {
                        for suppress in [false, true] {
                            let prior = u32::from(reaches_threshold);
                            let mut state = ConditionState::restore(ConditionRecord {
                                id: "c".to_owned(),
                                target_id: None,
                                kind: "c".to_owned(),
                                severity: Severity::Warning,
                                lifecycle,
                                first_observed_at: None,
                                last_observed_at: None,
                                consecutive_active: prior,
                                consecutive_clear: prior,
                                alert_delivery_state: delivery,
                                last_transition_run: None,
                                episode_id: Some("previous".to_owned()),
                            });
                            let mut evaluation = evaluation(outcome);
                            let step = state.advance(&mut evaluation, "t", "run", suppress);
                            let record = state.record();
                            let case = format!(
                                "{lifecycle:?} {delivery:?} {outcome:?} \
                                 threshold={reaches_threshold} suppress={suppress}"
                            );
                            assert_eq!(
                                (
                                    record.lifecycle,
                                    record.alert_delivery_state,
                                    step.transition.map(|transition| transition.kind),
                                    step.cancel,
                                ),
                                expected(lifecycle, delivery, outcome, reaches_threshold, suppress),
                                "{case}",
                            );
                            assert_eq!(evaluation.lifecycle, record.lifecycle, "{case}");
                            assert_eq!(
                                evaluation.notification_state, record.alert_delivery_state,
                                "{case}",
                            );
                            let new_episode = outcome == O::Active && lifecycle == L::Clear;
                            assert_eq!(
                                record.episode_id.as_deref(),
                                Some(if new_episode { "run" } else { "previous" }),
                                "{case}",
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn delivery_results_follow_their_table() {
        use super::NotificationStatus as N;
        const SETS: &[(T, N, D)] = &[
            (T::Alert, N::Delivered, D::Delivered),
            (T::Resolution, N::Delivered, D::Resolved),
            (T::Alert, N::Failed, D::Failed),
            (T::Resolution, N::Failed, D::Failed),
            (T::Alert, N::Unknown, D::Unknown),
            (T::Resolution, N::Unknown, D::Unknown),
        ];
        let statuses = [
            N::Pending,
            N::InFlight,
            N::Suppressed,
            N::Delivered,
            N::Retryable,
            N::Failed,
            N::Unknown,
            N::Cancelled,
        ];
        for transition in [T::Alert, T::Resolution] {
            for status in statuses {
                let sets = SETS
                    .iter()
                    .find(|(kind, result, _)| *kind == transition && *result == status)
                    .map(|(_, _, delivery)| *delivery);
                for same_episode in [false, true] {
                    let mut state = ConditionState::restore(ConditionRecord {
                        id: "c".to_owned(),
                        target_id: None,
                        kind: "c".to_owned(),
                        severity: Severity::Warning,
                        lifecycle: L::Firing,
                        first_observed_at: None,
                        last_observed_at: None,
                        consecutive_active: 0,
                        consecutive_clear: 0,
                        alert_delivery_state: D::Pending,
                        last_transition_run: None,
                        episode_id: Some("current".to_owned()),
                    });
                    let episode = if same_episode { "current" } else { "earlier" };
                    let changed = state.record_delivery(episode, transition, status);
                    let applied = sets.filter(|_| same_episode);
                    let case = format!("{transition:?} {status:?} same_episode={same_episode}");
                    assert_eq!(changed, applied.is_some(), "{case}");
                    assert_eq!(
                        state.record().alert_delivery_state,
                        applied.unwrap_or(D::Pending),
                        "{case}",
                    );
                }
            }
        }
    }

    fn evaluation(outcome: O) -> ConditionEvaluation {
        ConditionEvaluation {
            id: "c".to_owned(),
            target_id: None,
            kind: "c".to_owned(),
            reason: "fixture".to_owned(),
            severity: Severity::Warning,
            outcome,
            summary: "c".to_owned(),
            expected: json!(null),
            observed: json!(null),
            evidence_source: "fixture".to_owned(),
            observation_complete: true,
            sustain_runs: SUSTAIN,
            recovery_runs: RECOVERY,
            consecutive_active: 0,
            consecutive_clear: 0,
            lifecycle: L::Clear,
            notification_state: D::Never,
            first_observed_at: None,
        }
    }
}
