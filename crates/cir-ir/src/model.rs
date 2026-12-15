//! Core semantic model types for Consequence-IR.

use std::collections::BTreeMap;
use std::fmt;

use crate::hash::sha256_hex;
use crate::json::JsonWriter;

/// Specification version implemented by this kernel.
pub const SPEC_VERSION: &str = "0.1.0-draft";
/// Structural schema version accepted by this kernel.
pub const SCHEMA_VERSION: &str = "0.1";
/// Implementation version of this workspace.
pub const IMPLEMENTATION_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Four-level provenance hierarchy for every semantic assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Provenance {
    /// Asserted by tool author, manifest, or MCP annotation.
    Declared,
    /// Derived deterministically by static analyzer or adapter.
    Inferred,
    /// Reported by runtime execution or telemetry.
    Observed,
    /// Cross-checked against independent before/after state and invariants.
    Verified,
}

impl Provenance {
    /// Parse canonical provenance name.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_uppercase().as_str() {
            "DECLARED" => Ok(Self::Declared),
            "INFERRED" => Ok(Self::Inferred),
            "OBSERVED" => Ok(Self::Observed),
            "VERIFIED" => Ok(Self::Verified),
            other => Err(format!("unknown provenance '{}'", other)),
        }
    }

    /// Canonical string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Declared => "DECLARED",
            Self::Inferred => "INFERRED",
            Self::Observed => "OBSERVED",
            Self::Verified => "VERIFIED",
        }
    }
}

impl fmt::Display for Provenance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Seven-level reversibility taxonomy (`R0`–`R6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reversibility {
    /// R0: Observational, no state mutation.
    R0Observational = 0,
    /// R1: Trivially reversible (e.g., feature flag toggle).
    R1TriviallyReversible = 1,
    /// R2: Reversible via rollback/snapshot restoration.
    R2Reversible = 2,
    /// R3: Compensatable via corrective follow-up action.
    R3Compensatable = 3,
    /// R4: Difficult or costly to reverse.
    R4CostlyToReverse = 4,
    /// R5: Practically irreversible.
    R5PracticallyIrreversible = 5,
    /// R6: Externally irreversible (crossed external trust boundary).
    R6ExternallyIrreversible = 6,
}

impl Reversibility {
    /// Parse `R0`..`R6` (or full prefix like `R2`).
    pub fn parse(s: &str) -> Result<Self, String> {
        let norm = s.trim().to_ascii_uppercase();
        let code = norm.split('_').next().unwrap_or(&norm);
        match code {
            "R0" => Ok(Self::R0Observational),
            "R1" => Ok(Self::R1TriviallyReversible),
            "R2" => Ok(Self::R2Reversible),
            "R3" => Ok(Self::R3Compensatable),
            "R4" => Ok(Self::R4CostlyToReverse),
            "R5" => Ok(Self::R5PracticallyIrreversible),
            "R6" => Ok(Self::R6ExternallyIrreversible),
            other => Err(format!("invalid reversibility tier '{}'", other)),
        }
    }

    /// Short canonical code (`R0`..`R6`).
    pub fn code(&self) -> &'static str {
        match self {
            Self::R0Observational => "R0",
            Self::R1TriviallyReversible => "R1",
            Self::R2Reversible => "R2",
            Self::R3Compensatable => "R3",
            Self::R4CostlyToReverse => "R4",
            Self::R5PracticallyIrreversible => "R5",
            Self::R6ExternallyIrreversible => "R6",
        }
    }

    /// Human-readable description of the tier.
    pub fn label(&self) -> &'static str {
        match self {
            Self::R0Observational => "observational",
            Self::R1TriviallyReversible => "trivially_reversible",
            Self::R2Reversible => "reversible",
            Self::R3Compensatable => "compensatable",
            Self::R4CostlyToReverse => "costly_to_reverse",
            Self::R5PracticallyIrreversible => "practically_irreversible",
            Self::R6ExternallyIrreversible => "externally_irreversible",
        }
    }
}

impl fmt::Display for Reversibility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.code(), self.label())
    }
}

/// Canonical direct effect taxonomy (extensible via `ext:<ns>:<name>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EffectKind {
    /// Read state without mutation.
    Read,
    /// Create new record or artifact.
    Create,
    /// Update existing record or state.
    Update,
    /// Delete or tombstone state.
    Delete,
    /// Create, disable, or mutate identity.
    IdentityChange,
    /// Grant, revoke, or delegate authority/policy.
    AuthorityChange,
    /// Exercise an active credential or token.
    CredentialUse,
    /// Access secret material.
    SecretAccess,
    /// Transfer funds or settle payment.
    MoneyTransfer,
    /// Create financial commitment (PO, invoice, obligation).
    FinancialCommitment,
    /// Increase credit or financial exposure.
    FinancialExposure,
    /// Communicate with an external party.
    ExternalCommunication,
    /// Publish to public or broad external surface.
    Publication,
    /// Egress data across network or tenant boundary.
    DataEgress,
    /// Cross a security, tenant, or organizational trust boundary.
    TrustBoundaryCrossing,
    /// Mutate compute, network, DNS, firewall, or topology.
    InfrastructureMutation,
    /// Allocate or resize capacity/quota.
    ResourceAllocation,
    /// Mutate code, config, or feature flags.
    CodeMutation,
    /// Deploy or promote running software.
    Deployment,
    /// Establish operational, SLA, or fulfillment obligation.
    ObligationCreated,
    /// Satisfy or remove an existing obligation.
    ObligationRemoved,
    /// Mutate physical/OT system state.
    PhysicalMutation,
    /// Consume non-replenishable resource/quota.
    ResourceConsumption,
    /// Namespaced custom extension `ext:<namespace>:<name>`.
    Custom(String),
}

impl EffectKind {
    /// Parse an effect kind string, accepting canonical aliases.
    pub fn parse(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        let upper = trimmed.to_ascii_uppercase();
        match upper.as_str() {
            "READ" | "DATA_READ" => Ok(Self::Read),
            "CREATE" | "DATA_CREATE" => Ok(Self::Create),
            "UPDATE" | "DATA_UPDATE" => Ok(Self::Update),
            "DELETE" | "DATA_DELETE" => Ok(Self::Delete),
            "IDENTITY_CHANGE" => Ok(Self::IdentityChange),
            "AUTHORITY_CHANGE" => Ok(Self::AuthorityChange),
            "CREDENTIAL_USE" => Ok(Self::CredentialUse),
            "SECRET_ACCESS" => Ok(Self::SecretAccess),
            "MONEY_TRANSFER" | "FINANCIAL_TRANSFER" => Ok(Self::MoneyTransfer),
            "FINANCIAL_COMMITMENT" => Ok(Self::FinancialCommitment),
            "FINANCIAL_EXPOSURE" => Ok(Self::FinancialExposure),
            "EXTERNAL_COMMUNICATION" => Ok(Self::ExternalCommunication),
            "PUBLICATION" => Ok(Self::Publication),
            "DATA_EGRESS" => Ok(Self::DataEgress),
            "TRUST_BOUNDARY_CROSSING" => Ok(Self::TrustBoundaryCrossing),
            "INFRASTRUCTURE_MUTATION" => Ok(Self::InfrastructureMutation),
            "RESOURCE_ALLOCATION" => Ok(Self::ResourceAllocation),
            "CODE_MUTATION" => Ok(Self::CodeMutation),
            "DEPLOYMENT" => Ok(Self::Deployment),
            "OBLIGATION_CREATED" => Ok(Self::ObligationCreated),
            "OBLIGATION_REMOVED" => Ok(Self::ObligationRemoved),
            "PHYSICAL_MUTATION" => Ok(Self::PhysicalMutation),
            "RESOURCE_CONSUMPTION" => Ok(Self::ResourceConsumption),
            _ if trimmed.starts_with("ext:") => {
                let parts: Vec<&str> = trimmed.split(':').collect();
                if parts.len() == 3 && !parts[1].is_empty() && !parts[2].is_empty() {
                    Ok(Self::Custom(trimmed.to_string()))
                } else {
                    Err(format!(
                        "custom effect '{}' must have format ext:<namespace>:<name>",
                        trimmed
                    ))
                }
            }
            _ => Err(format!("unknown effect kind '{}'", trimmed)),
        }
    }

    /// Canonical string identifier.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Read => "READ",
            Self::Create => "CREATE",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
            Self::IdentityChange => "IDENTITY_CHANGE",
            Self::AuthorityChange => "AUTHORITY_CHANGE",
            Self::CredentialUse => "CREDENTIAL_USE",
            Self::SecretAccess => "SECRET_ACCESS",
            Self::MoneyTransfer => "MONEY_TRANSFER",
            Self::FinancialCommitment => "FINANCIAL_COMMITMENT",
            Self::FinancialExposure => "FINANCIAL_EXPOSURE",
            Self::ExternalCommunication => "EXTERNAL_COMMUNICATION",
            Self::Publication => "PUBLICATION",
            Self::DataEgress => "DATA_EGRESS",
            Self::TrustBoundaryCrossing => "TRUST_BOUNDARY_CROSSING",
            Self::InfrastructureMutation => "INFRASTRUCTURE_MUTATION",
            Self::ResourceAllocation => "RESOURCE_ALLOCATION",
            Self::CodeMutation => "CODE_MUTATION",
            Self::Deployment => "DEPLOYMENT",
            Self::ObligationCreated => "OBLIGATION_CREATED",
            Self::ObligationRemoved => "OBLIGATION_REMOVED",
            Self::PhysicalMutation => "PHYSICAL_MUTATION",
            Self::ResourceConsumption => "RESOURCE_CONSUMPTION",
            Self::Custom(s) => s.as_str(),
        }
    }

    /// Default minimum reversibility implied by this effect kind.
    pub fn default_min_reversibility(&self) -> Reversibility {
        match self {
            Self::Read | Self::CredentialUse => Reversibility::R0Observational,
            Self::CodeMutation => Reversibility::R1TriviallyReversible,
            Self::Create
            | Self::Update
            | Self::AuthorityChange
            | Self::FinancialExposure
            | Self::ResourceAllocation
            | Self::Deployment => Reversibility::R2Reversible,
            Self::IdentityChange
            | Self::MoneyTransfer
            | Self::FinancialCommitment
            | Self::InfrastructureMutation
            | Self::ObligationCreated
            | Self::ObligationRemoved => Reversibility::R3Compensatable,
            Self::Delete => Reversibility::R4CostlyToReverse,
            Self::PhysicalMutation | Self::ResourceConsumption => {
                Reversibility::R5PracticallyIrreversible
            }
            Self::SecretAccess
            | Self::ExternalCommunication
            | Self::Publication
            | Self::DataEgress
            | Self::TrustBoundaryCrossing => Reversibility::R6ExternallyIrreversible,
            Self::Custom(_) => Reversibility::R3Compensatable,
        }
    }

    /// True if the effect mutates state or crosses an external boundary.
    pub fn is_mutating_or_external(&self) -> bool {
        !matches!(self, Self::Read | Self::CredentialUse)
    }

    /// True if the effect represents an external boundary crossing or disclosure.
    pub fn is_external_boundary(&self) -> bool {
        matches!(
            self,
            Self::ExternalCommunication
                | Self::Publication
                | Self::DataEgress
                | Self::TrustBoundaryCrossing
        )
    }
}

impl fmt::Display for EffectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Data sensitivity classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sensitivity {
    /// Publicly releasable information.
    Public,
    /// Internal operational information.
    Internal,
    /// Confidential business or customer data (PII, billing).
    Confidential,
    /// Restricted secrets, credentials, or regulated records.
    Restricted,
}

impl Sensitivity {
    /// Parse sensitivity level.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "public" => Ok(Self::Public),
            "internal" => Ok(Self::Internal),
            "confidential" => Ok(Self::Confidential),
            "restricted" => Ok(Self::Restricted),
            other => Err(format!("unknown sensitivity '{}'", other)),
        }
    }

    /// Canonical lowercase string.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Confidential => "confidential",
            Self::Restricted => "restricted",
        }
    }
}

/// Temporal profile for an effect or consequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TemporalKind {
    /// Manifests immediately during execution.
    Immediate,
    /// Manifests after a delay (e.g., invoice due date, DNS TTL).
    Delayed,
    /// Recurs on a schedule.
    Periodic,
    /// Triggered conditionally on downstream state.
    Conditional,
    /// Remains in effect until explicitly reversed.
    Persistent,
    /// Automatically terminates at an expiry boundary.
    Expiring,
}

impl TemporalKind {
    /// Parse temporal qualifier.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "immediate" => Ok(Self::Immediate),
            "delayed" => Ok(Self::Delayed),
            "periodic" => Ok(Self::Periodic),
            "conditional" => Ok(Self::Conditional),
            "persistent" => Ok(Self::Persistent),
            "expiring" => Ok(Self::Expiring),
            other => Err(format!("unknown temporal mode '{}'", other)),
        }
    }

    /// Canonical string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Immediate => "immediate",
            Self::Delayed => "delayed",
            Self::Periodic => "periodic",
            Self::Conditional => "conditional",
            Self::Persistent => "persistent",
            Self::Expiring => "expiring",
        }
    }
}

/// Quantitative magnitude attached to an effect.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct EffectMagnitude {
    /// Monetary amount if applicable.
    pub amount: f64,
    /// ISO currency code if monetary.
    pub currency: Option<String>,
    /// Number of records created/read/modified/deleted.
    pub records: u64,
    /// Estimated data egress volume in megabytes.
    pub egress_mb: f64,
    /// Number of outbound messages/notifications.
    pub messages: u64,
}

/// A typed direct effect of an action.
#[derive(Debug, Clone, PartialEq)]
pub struct Effect {
    /// Canonical effect kind.
    pub kind: EffectKind,
    /// Target resource URI or identifier.
    pub target: String,
    /// Sensitivity of data/resource touched.
    pub sensitivity: Sensitivity,
    /// Optional data class (e.g., `pii`, `credentials`, `financial`).
    pub data_class: Option<String>,
    /// Quantitative impact dimensions.
    pub magnitude: EffectMagnitude,
    /// Temporal behavior.
    pub temporal: TemporalKind,
    /// Provenance level of this effect assertion.
    pub provenance: Provenance,
}

/// Idempotency retry semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdempotencyMode {
    /// Safe to retry automatically using idempotency key / natural idempotency.
    SafeRetry,
    /// Unsafe to retry automatically without risking duplicate side effects.
    UnsafeRetry,
    /// Retry safe only when explicit reconciliation confirms non-application.
    ConditionalRetry,
    /// Retry semantics unknown; treat as requiring reconciliation on timeout.
    UnknownRetry,
}

impl IdempotencyMode {
    /// Parse idempotency mode.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "safe_retry" => Ok(Self::SafeRetry),
            "unsafe_retry" => Ok(Self::UnsafeRetry),
            "conditional_retry" => Ok(Self::ConditionalRetry),
            "unknown_retry" => Ok(Self::UnknownRetry),
            other => Err(format!("unknown idempotency mode '{}'", other)),
        }
    }

    /// Canonical string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SafeRetry => "safe_retry",
            Self::UnsafeRetry => "unsafe_retry",
            Self::ConditionalRetry => "conditional_retry",
            Self::UnknownRetry => "unknown_retry",
        }
    }
}

/// Idempotency contract attached to an action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencySpec {
    /// Retry safety classification.
    pub mode: IdempotencyMode,
    /// Field or expression specifying the idempotency key.
    pub key_spec: Option<String>,
    /// Deduplication window (e.g., `24h`).
    pub deduplication_window: Option<String>,
    /// Replay behavior (`return_cached`, `reject_duplicate`, `reconcile_first`, `forbidden`).
    pub replay_policy: Option<String>,
}

impl Default for IdempotencySpec {
    fn default() -> Self {
        Self {
            mode: IdempotencyMode::UnknownRetry,
            key_spec: None,
            deduplication_window: None,
            replay_policy: None,
        }
    }
}

/// Explicit outcome classification separating indeterminacy from failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OutcomeState {
    /// Action has not yet been attempted.
    NotAttempted,
    /// Queued or awaiting approval/execution.
    Pending,
    /// Currently in flight.
    Executing,
    /// Provider reported success (still distinct from Verified).
    Succeeded,
    /// Definitively failed prior to committing side effects.
    Failed,
    /// Some sub-effects committed while others failed.
    Partial,
    /// Timeout/dropped response; downstream state unknown.
    Indeterminate,
    /// Reconciliation confirmed effect committed.
    EffectConfirmed,
    /// Reconciliation confirmed effect did not commit.
    EffectRejected,
}

impl OutcomeState {
    /// Parse canonical outcome state string.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_uppercase().as_str() {
            "NOT_ATTEMPTED" => Ok(Self::NotAttempted),
            "PENDING" => Ok(Self::Pending),
            "EXECUTING" => Ok(Self::Executing),
            "SUCCEEDED" => Ok(Self::Succeeded),
            "FAILED" => Ok(Self::Failed),
            "PARTIAL" => Ok(Self::Partial),
            "INDETERMINATE" => Ok(Self::Indeterminate),
            "EFFECT_CONFIRMED" => Ok(Self::EffectConfirmed),
            "EFFECT_REJECTED" => Ok(Self::EffectRejected),
            other => Err(format!("unknown outcome state '{}'", other)),
        }
    }

    /// Canonical string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotAttempted => "NOT_ATTEMPTED",
            Self::Pending => "PENDING",
            Self::Executing => "EXECUTING",
            Self::Succeeded => "SUCCEEDED",
            Self::Failed => "FAILED",
            Self::Partial => "PARTIAL",
            Self::Indeterminate => "INDETERMINATE",
            Self::EffectConfirmed => "EFFECT_CONFIRMED",
            Self::EffectRejected => "EFFECT_REJECTED",
        }
    }

    /// True if outcome represents execution having occurred or potentially occurred.
    pub fn is_executed_or_uncertain(&self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Partial | Self::Indeterminate | Self::EffectConfirmed
        )
    }
}

/// Enterprise change semantic lifecycle states (Section 21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChangeLifecycleState {
    /// Change proposed by actor or agent.
    Proposed,
    /// Schema and static semantics validated.
    Validated,
    /// Composition and blast radius planned.
    Planned,
    /// Required approval granted.
    Approved,
    /// Currently executing actions.
    Executing,
    /// Some actions succeeded while others did not.
    PartiallyExecuted,
    /// All actions finished execution (not yet verified).
    Completed,
    /// Postconditions and evidence independently verified.
    Verified,
    /// Rolled back to prior state.
    RolledBack,
    /// Compensating actions executed.
    Compensated,
    /// Indeterminate outcomes reconciled against external systems.
    Reconciled,
    /// Rejected by policy or validation.
    Rejected,
}

impl ChangeLifecycleState {
    /// Parse lifecycle state string.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "proposed" => Ok(Self::Proposed),
            "validated" => Ok(Self::Validated),
            "planned" => Ok(Self::Planned),
            "approved" => Ok(Self::Approved),
            "executing" => Ok(Self::Executing),
            "partially_executed" => Ok(Self::PartiallyExecuted),
            "completed" => Ok(Self::Completed),
            "verified" => Ok(Self::Verified),
            "rolled_back" => Ok(Self::RolledBack),
            "compensated" => Ok(Self::Compensated),
            "reconciled" => Ok(Self::Reconciled),
            "rejected" => Ok(Self::Rejected),
            other => Err(format!("unknown lifecycle state '{}'", other)),
        }
    }

    /// Canonical lowercase representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Validated => "validated",
            Self::Planned => "planned",
            Self::Approved => "approved",
            Self::Executing => "executing",
            Self::PartiallyExecuted => "partially_executed",
            Self::Completed => "completed",
            Self::Verified => "verified",
            Self::RolledBack => "rolled_back",
            Self::Compensated => "compensated",
            Self::Reconciled => "reconciled",
            Self::Rejected => "rejected",
        }
    }
}

/// Operational runbook / playbook semantic contract (Section 22).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RunbookSpec {
    /// Operational goal of the procedure.
    pub goal: String,
    /// Required authority scopes/roles.
    pub required_authority: Vec<String>,
    /// Required tools/adapters.
    pub required_tools: Vec<String>,
    /// Entry preconditions.
    pub preconditions: Vec<String>,
    /// Ordered procedural steps.
    pub steps: Vec<String>,
    /// Expected post-execution results.
    pub expected_results: Vec<String>,
    /// Failure handling paths.
    pub failure_paths: Vec<String>,
    /// Rollback or compensation instructions.
    pub rollback: Option<String>,
    /// Verification procedure.
    pub verification: Option<String>,
    /// Escalation path when recovery fails.
    pub escalation: Option<String>,
}

/// Observed effect reported by runtime or provider response (Section 8, 9, 31).
#[derive(Debug, Clone, PartialEq)]
pub struct ObservedEffect {
    /// Effect kind observed.
    pub kind: EffectKind,
    /// Resource affected.
    pub target: String,
    /// Observed monetary amount (if any).
    pub amount: f64,
    /// Currency if monetary.
    pub currency: Option<String>,
    /// Observed record count.
    pub records: u64,
    /// Observed egress volume (MB).
    pub egress_mb: f64,
    /// Observed outbound messages.
    pub messages: u64,
}

/// Runtime observation for a single executed or attempted action.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionObservation {
    /// Action ID in the plan.
    pub action_id: String,
    /// Execution outcome classification.
    pub outcome: OutcomeState,
    /// External provider transaction/request reference.
    pub provider_reference: Option<String>,
    /// Resource version observed before execution.
    pub before_resource_version: Option<u64>,
    /// Resource version observed after execution.
    pub after_resource_version: Option<u64>,
    /// Observed effects (`OBSERVED` provenance).
    pub observed_effects: Vec<ObservedEffect>,
    /// Independent verification evidence artifacts (`VERIFIED` provenance).
    pub evidence: Vec<String>,
    /// Postconditions confirmed satisfied.
    pub satisfied_postconditions: Vec<String>,
    /// Observed error or timeout description.
    pub error: Option<String>,
    /// Optional OpenTelemetry trace ID.
    pub otel_trace_id: Option<String>,
    /// Optional OpenTelemetry span ID.
    pub otel_span_id: Option<String>,
    /// Timestamp (ISO-8601).
    pub timestamp: String,
}

/// Quantitative difference between predicted and observed effect magnitude (Section 31).
#[derive(Debug, Clone, PartialEq)]
pub struct PredictionDelta {
    /// Metric name (`money`, `records`, `egress_mb`, `messages`).
    pub metric: String,
    /// Predicted value from IR.
    pub predicted: f64,
    /// Observed runtime value.
    pub observed: f64,
    /// Signed difference (`observed - predicted`).
    pub delta: f64,
    /// Relative percentage change if `predicted > 0`.
    pub delta_percent: Option<f64>,
}

/// Verification pipeline level (Section 29).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerificationLevel {
    /// YAML/JSON structural syntax valid.
    Syntax,
    /// Semantic IR invariants valid.
    Semantic,
    /// Deterministic policy satisfied.
    Policy,
    /// Entry preconditions and freshness verified.
    Precondition,
    /// Action execution completed without hard failure.
    Execution,
    /// Expected postconditions confirmed.
    Postcondition,
    /// Independent external/ledger evidence corroborates state transition.
    Evidence,
}

impl VerificationLevel {
    /// Canonical string name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Syntax => "syntax",
            Self::Semantic => "semantic",
            Self::Policy => "policy",
            Self::Precondition => "precondition",
            Self::Execution => "execution",
            Self::Postcondition => "postcondition",
            Self::Evidence => "evidence",
        }
    }
}

/// Scoped authority binding for an action or plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    /// Accountable principal (human, team, or service root).
    pub principal: String,
    /// Optional delegated agent executing on principal's behalf.
    pub delegate: Option<String>,
    /// Explicit delegator if delegated.
    pub delegator: Option<String>,
    /// Granted capability scopes.
    pub scopes: Vec<String>,
    /// Resource scope pattern.
    pub resource_scope: Option<String>,
    /// Approval reference or ticket ID if approved.
    pub approval: Option<String>,
    /// Optional expiry timestamp (ISO-8601).
    pub expiry: Option<String>,
    /// Whether this authority has been marked revoked.
    pub revoked: bool,
}

/// State & policy version freshness binding for TOCTOU detection.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StateFreshness {
    /// Resource version at authorization/plan time.
    pub authorized_resource_version: Option<u64>,
    /// Current observed resource version at evaluation time.
    pub current_resource_version: Option<u64>,
    /// Policy version at authorization/plan time.
    pub authorized_policy_version: Option<u64>,
    /// Current policy version at evaluation time.
    pub current_policy_version: Option<u64>,
    /// Optional ETag or revision string.
    pub etag: Option<String>,
}

/// Optional hints imported from an external protocol (e.g., MCP).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExternalHints {
    /// Source protocol (`mcp`, `openapi`, etc.).
    pub source: Option<String>,
    /// MCP `readOnlyHint`.
    pub read_only_hint: Option<bool>,
    /// MCP `destructiveHint`.
    pub destructive_hint: Option<bool>,
    /// MCP `idempotentHint`.
    pub idempotent_hint: Option<bool>,
    /// MCP `openWorldHint`.
    pub open_world_hint: Option<bool>,
}

/// Resource declaration within a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceSpec {
    /// Canonical resource URI (e.g., `db://customers`, `ext://smtp`).
    pub id: String,
    /// Resource kind (e.g., `database`, `ledger`, `external_endpoint`, `compute`).
    pub kind: String,
    /// Sensitivity classification.
    pub sensitivity: Sensitivity,
    /// Trust boundary (`internal`, `partner`, `external`).
    pub boundary: String,
    /// Optional data classes stored/handled (`pii`, `financial`, `credentials`).
    pub data_classes: Vec<String>,
}

/// Quantitative consequence budget ceilings.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Budget {
    /// Maximum monetary transfer/exposure allowed.
    pub money_max: Option<f64>,
    /// Currency for `money_max`.
    pub money_currency: Option<String>,
    /// Maximum outbound external messages.
    pub messages_max: Option<u64>,
    /// Maximum records modified or exported.
    pub records_modified_max: Option<u64>,
    /// Maximum destructive actions (`DELETE` or `R4`+).
    pub destructive_actions_max: Option<u64>,
    /// Maximum data egress in megabytes.
    pub data_egress_mb_max: Option<f64>,
    /// Maximum high-risk operations (`R4`–`R6` or trust-boundary crossings).
    pub high_risk_operations_max: Option<u64>,
}

/// Availability impact severity dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AvailabilityImpact {
    /// No availability degradation.
    None,
    /// Latency or capacity degradation possible.
    Degraded,
    /// Partial service or single-AZ outage risk.
    PartialOutage,
    /// Full service or multi-region outage risk.
    FullOutage,
}

impl AvailabilityImpact {
    /// Parse availability impact level.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" => Ok(Self::None),
            "degraded" => Ok(Self::Degraded),
            "partial_outage" => Ok(Self::PartialOutage),
            "full_outage" => Ok(Self::FullOutage),
            other => Err(format!("unknown availability impact '{}'", other)),
        }
    }

    /// Canonical string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Degraded => "degraded",
            Self::PartialOutage => "partial_outage",
            Self::FullOutage => "full_outage",
        }
    }
}

/// Multi-dimensional blast radius vector (never collapsed to a single integer).
#[derive(Debug, Clone, PartialEq)]
pub struct BlastRadius {
    /// Distinct target resources affected.
    pub resources: Vec<String>,
    /// Estimated affected users/identities.
    pub users: u64,
    /// Deployment regions affected.
    pub regions: Vec<String>,
    /// Logical services affected.
    pub services: Vec<String>,
    /// Records read or mutated.
    pub data_volume_records: u64,
    /// Data volume egressed across boundaries (MB).
    pub data_egress_mb: f64,
    /// Aggregate financial exposure by currency.
    pub financial_exposure: BTreeMap<String, f64>,
    /// Highest availability impact.
    pub availability_impact: AvailabilityImpact,
    /// Security exposures triggered.
    pub security_exposure: Vec<String>,
    /// External parties or endpoints touched.
    pub external_parties: Vec<String>,
    /// Worst-case reversibility tier across the plan.
    pub irreversibility: Reversibility,
}

/// A single consequential action within a plan.
#[derive(Debug, Clone, PartialEq)]
pub struct Action {
    /// Unique identifier within the plan.
    pub id: String,
    /// Human-readable operation name or tool name.
    pub name: String,
    /// Target resource identifiers.
    pub targets: Vec<String>,
    /// Optional explicit action dependencies (IDs of preceding actions).
    pub depends_on: Vec<String>,
    /// Optional explicit data-flow inputs (IDs of preceding actions whose output feeds this action).
    pub consumes_from: Vec<String>,
    /// Declared direct effects.
    pub effects: Vec<Effect>,
    /// Declared reversibility tier.
    pub reversibility: Reversibility,
    /// Provenance of the action's reversibility claim.
    pub reversibility_provenance: Provenance,
    /// Idempotency contract.
    pub idempotency: IdempotencySpec,
    /// Preconditions required prior to execution.
    pub preconditions: Vec<String>,
    /// Expected postconditions for verification.
    pub postconditions: Vec<String>,
    /// Availability impact declared for this action.
    pub availability_impact: AvailabilityImpact,
    /// Estimated affected users.
    pub estimated_users: u64,
    /// Affected regions.
    pub regions: Vec<String>,
    /// Affected services.
    pub services: Vec<String>,
    /// Whether this action crosses a trust boundary or targets an external party.
    pub external_boundary: bool,
    /// Optional action-specific authority override.
    pub authority: Option<Authority>,
    /// Optional action-specific freshness binding.
    pub freshness: Option<StateFreshness>,
    /// Optional external protocol hints (e.g., MCP).
    pub hints: Option<ExternalHints>,
}

/// Top-level Consequence-IR Plan document.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    /// Schema version (must match `0.1`).
    pub schema_version: String,
    /// Plan identifier.
    pub id: String,
    /// Human-readable intent statement (kept separate from action semantics).
    pub intent: String,
    /// Plan-level authority.
    pub authority: Authority,
    /// Plan-level state & policy freshness binding.
    pub freshness: Option<StateFreshness>,
    /// Quantitative consequence budget.
    pub budget: Budget,
    /// Declared resources referenced in the plan.
    pub resources: BTreeMap<String, ResourceSpec>,
    /// Ordered list of actions in the plan.
    pub actions: Vec<Action>,
    /// Optional change lifecycle state.
    pub lifecycle_state: Option<ChangeLifecycleState>,
    /// Optional operational runbook specification.
    pub runbook: Option<RunbookSpec>,
}

impl Plan {
    /// Compute deterministic canonical JSON representation of the plan IR.
    pub fn canonical_json(&self) -> String {
        let mut w = JsonWriter::compact();
        self.write_json(&mut w);
        w.finish()
    }

    /// Compute SHA-256 hash over canonical IR JSON.
    pub fn canonical_hash(&self) -> String {
        sha256_hex(self.canonical_json().as_bytes())
    }

    /// Serialize canonical Plan IR into a `JsonWriter`.
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.object(|o| {
            o.str("schema_version", &self.schema_version);
            o.str("spec_version", SPEC_VERSION);
            o.str("id", &self.id);
            o.str("intent", &self.intent);
            o.field("authority", |w| write_authority(w, &self.authority));
            o.field("budget", |w| write_budget(w, &self.budget));
            o.field("resources", |w| {
                w.object(|ro| {
                    for (id, res) in &self.resources {
                        ro.field(id, |w| {
                            w.object(|r| {
                                r.str("id", &res.id);
                                r.str("kind", &res.kind);
                                r.str("sensitivity", res.sensitivity.as_str());
                                r.str("boundary", &res.boundary);
                                r.field("data_classes", |w| {
                                    w.array(|a| {
                                        let mut classes = res.data_classes.clone();
                                        classes.sort();
                                        for c in &classes {
                                            a.str(c);
                                        }
                                    });
                                });
                            });
                        });
                    }
                });
            });
            o.field("actions", |w| {
                w.array(|a| {
                    for act in &self.actions {
                        a.item(|w| write_action(w, act));
                    }
                });
            });
        });
    }
}

impl Action {
    /// Compute deterministic SHA-256 hash for an individual action.
    pub fn canonical_hash(&self) -> String {
        let mut w = JsonWriter::compact();
        write_action(&mut w, self);
        sha256_hex(w.finish().as_bytes())
    }
}

fn write_authority(w: &mut JsonWriter, auth: &Authority) {
    w.object(|o| {
        o.str("principal", &auth.principal);
        o.opt_str("delegate", auth.delegate.as_deref());
        o.opt_str("delegator", auth.delegator.as_deref());
        o.field("scopes", |w| {
            w.array(|a| {
                let mut scopes = auth.scopes.clone();
                scopes.sort();
                for s in &scopes {
                    a.str(s);
                }
            });
        });
        o.opt_str("resource_scope", auth.resource_scope.as_deref());
        o.opt_str("approval", auth.approval.as_deref());
        o.opt_str("expiry", auth.expiry.as_deref());
        o.bool("revoked", auth.revoked);
    });
}

fn write_budget(w: &mut JsonWriter, b: &Budget) {
    w.object(|o| {
        o.field("money_max", |w| match b.money_max {
            Some(v) => w.f64(v),
            None => w.raw("null"),
        });
        o.opt_str("money_currency", b.money_currency.as_deref());
        o.field("messages_max", |w| match b.messages_max {
            Some(v) => w.u64(v),
            None => w.raw("null"),
        });
        o.field("records_modified_max", |w| match b.records_modified_max {
            Some(v) => w.u64(v),
            None => w.raw("null"),
        });
        o.field("destructive_actions_max", |w| {
            match b.destructive_actions_max {
                Some(v) => w.u64(v),
                None => w.raw("null"),
            }
        });
        o.field("data_egress_mb_max", |w| match b.data_egress_mb_max {
            Some(v) => w.f64(v),
            None => w.raw("null"),
        });
        o.field("high_risk_operations_max", |w| {
            match b.high_risk_operations_max {
                Some(v) => w.u64(v),
                None => w.raw("null"),
            }
        });
    });
}

fn write_action(w: &mut JsonWriter, act: &Action) {
    w.object(|o| {
        o.str("id", &act.id);
        o.str("name", &act.name);
        o.field("targets", |w| {
            w.array(|a| {
                let mut ts = act.targets.clone();
                ts.sort();
                for t in &ts {
                    a.str(t);
                }
            });
        });
        o.field("depends_on", |w| {
            w.array(|a| {
                let mut ds = act.depends_on.clone();
                ds.sort();
                for d in &ds {
                    a.str(d);
                }
            });
        });
        o.field("consumes_from", |w| {
            w.array(|a| {
                let mut cs = act.consumes_from.clone();
                cs.sort();
                for c in &cs {
                    a.str(c);
                }
            });
        });
        o.str("reversibility", act.reversibility.code());
        o.str(
            "reversibility_provenance",
            act.reversibility_provenance.as_str(),
        );
        o.str("idempotency_mode", act.idempotency.mode.as_str());
        o.bool("external_boundary", act.external_boundary);
        o.field("effects", |w| {
            w.array(|a| {
                for eff in &act.effects {
                    a.item(|w| {
                        w.object(|eo| {
                            eo.str("kind", eff.kind.as_str());
                            eo.str("target", &eff.target);
                            eo.str("sensitivity", eff.sensitivity.as_str());
                            eo.opt_str("data_class", eff.data_class.as_deref());
                            eo.str("temporal", eff.temporal.as_str());
                            eo.str("provenance", eff.provenance.as_str());
                            eo.f64("amount", eff.magnitude.amount);
                            eo.opt_str("currency", eff.magnitude.currency.as_deref());
                            eo.u64("records", eff.magnitude.records);
                            eo.f64("egress_mb", eff.magnitude.egress_mb);
                            eo.u64("messages", eff.magnitude.messages);
                        });
                    });
                }
            });
        });
    });
}
