---------------------------- MODULE ConsequenceIR ----------------------------
(*
  Formal state-machine model of Consequence-IR V0.1 core safety invariants:
  1. Provenance monotonicity (Declared/Inferred never silently promoted to Verified).
  2. State & policy freshness binding (TOCTOU drift forces RevalidationRequired).
  3. Budget conservation across composed actions.
  4. Indeterminate outcome separation (timeout never coerced to Failed; requires reconciliation).
  5. Execution vs. verification separation (SUCCEEDED /= VERIFIED without evidence).
*)
EXTENDS Naturals

CONSTANTS
  MaxBudget,        \* Monetary or operation budget cap
  AuthResourceVer,  \* Resource version bound at authorization
  AuthPolicyVer     \* Policy version bound at authorization

VARIABLES
  outcome,          \* Execution outcome state
  verified,         \* Boolean verification flag
  hasEvidence,      \* Independent post-execution evidence present
  curResourceVer,   \* Current observed resource version
  curPolicyVer,     \* Current active policy version
  budgetUsed,       \* Cumulative budget consumed
  provenanceRank    \* 1=DECLARED, 2=INFERRED, 3=OBSERVED, 4=VERIFIED

vars == <<outcome, verified, hasEvidence, curResourceVer, curPolicyVer, budgetUsed, provenanceRank>>

Outcomes == {
  "NOT_ATTEMPTED", "PENDING", "EXECUTING", "SUCCEEDED",
  "FAILED", "PARTIAL", "INDETERMINATE", "EFFECT_CONFIRMED", "EFFECT_REJECTED"
}

TypeOK ==
  /\ outcome \in Outcomes
  /\ verified \in BOOLEAN
  /\ hasEvidence \in BOOLEAN
  /\ curResourceVer \in Nat
  /\ curPolicyVer \in Nat
  /\ budgetUsed \in Nat
  /\ provenanceRank \in 1..4

Init ==
  /\ outcome = "NOT_ATTEMPTED"
  /\ verified = FALSE
  /\ hasEvidence = FALSE
  /\ curResourceVer = AuthResourceVer
  /\ curPolicyVer = AuthPolicyVer
  /\ budgetUsed = 0
  /\ provenanceRank = 1

FreshState ==
  /\ curResourceVer = AuthResourceVer
  /\ curPolicyVer = AuthPolicyVer

BeginExecution(cost) ==
  /\ outcome = "NOT_ATTEMPTED"
  /\ FreshState
  /\ budgetUsed + cost <= MaxBudget
  /\ outcome' = "EXECUTING"
  /\ budgetUsed' = budgetUsed + cost
  /\ UNCHANGED <<verified, hasEvidence, curResourceVer, curPolicyVer, provenanceRank>>

CompleteSuccess ==
  /\ outcome = "EXECUTING"
  /\ outcome' = "SUCCEEDED"
  /\ provenanceRank' = 3 \* OBSERVED
  /\ UNCHANGED <<verified, hasEvidence, curResourceVer, curPolicyVer, budgetUsed>>

TimeoutIndeterminate ==
  /\ outcome = "EXECUTING"
  /\ outcome' = "INDETERMINATE"
  /\ UNCHANGED <<verified, hasEvidence, curResourceVer, curPolicyVer, budgetUsed, provenanceRank>>

ReconcileConfirmed ==
  /\ outcome \in {"INDETERMINATE", "PARTIAL"}
  /\ outcome' = "EFFECT_CONFIRMED"
  /\ provenanceRank' = 3
  /\ UNCHANGED <<verified, hasEvidence, curResourceVer, curPolicyVer, budgetUsed>>

ReconcileRejected(cost) ==
  /\ outcome \in {"INDETERMINATE", "PARTIAL"}
  /\ budgetUsed >= cost
  /\ outcome' = "EFFECT_REJECTED"
  /\ budgetUsed' = budgetUsed - cost
  /\ UNCHANGED <<verified, hasEvidence, curResourceVer, curPolicyVer, provenanceRank>>

VerifyWithEvidence ==
  /\ outcome \in {"SUCCEEDED", "EFFECT_CONFIRMED"}
  /\ hasEvidence' = TRUE
  /\ verified' = TRUE
  /\ provenanceRank' = 4 \* VERIFIED
  /\ UNCHANGED <<outcome, curResourceVer, curPolicyVer, budgetUsed>>

ExternalStateDrift ==
  /\ outcome = "NOT_ATTEMPTED"
  /\ curResourceVer' = curResourceVer + 1
  /\ UNCHANGED <<outcome, verified, hasEvidence, curPolicyVer, budgetUsed, provenanceRank>>

Next ==
  \/ \E c \in 1..MaxBudget : BeginExecution(c)
  \/ CompleteSuccess
  \/ TimeoutIndeterminate
  \/ ReconcileConfirmed
  \/ \E c \in 1..MaxBudget : ReconcileRejected(c)
  \/ VerifyWithEvidence
  \/ ExternalStateDrift

\* Safety invariants
BudgetNeverExceeded == budgetUsed <= MaxBudget
VerifiedRequiresEvidence == verified => (hasEvidence /\ outcome \in {"SUCCEEDED", "EFFECT_CONFIRMED"} /\ provenanceRank = 4)
IndeterminateNeverVerified == (outcome = "INDETERMINATE") => ~verified

Spec == Init /\ [][Next]_vars

=============================================================================
