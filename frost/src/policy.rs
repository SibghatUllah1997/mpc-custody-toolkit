//! Rules a signer checks before it releases its signature share.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::request::SpendRequest;

/// A signer's local spending rules. Empty fields mean "no rule".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub max_amount_sats: Option<u64>,
    #[serde(default)]
    pub allowed_destinations: Vec<String>,
    #[serde(default)]
    pub required_approvers: usize,
    /// When set, only these names count as approvers.
    #[serde(default)]
    pub known_approvers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "kebab-case")]
pub enum Violation {
    AmountOverLimit { amount: u64, limit: u64 },
    DestinationNotAllowed { destination: String },
    UnknownApprover { approver: String },
    DuplicateApprover { approver: String },
    NotEnoughApprovers { have: usize, need: usize },
}

impl Violation {
    pub fn code(&self) -> &'static str {
        match self {
            Violation::AmountOverLimit { .. } => "amount-over-limit",
            Violation::DestinationNotAllowed { .. } => "destination-not-allowed",
            Violation::UnknownApprover { .. } => "unknown-approver",
            Violation::DuplicateApprover { .. } => "duplicate-approver",
            Violation::NotEnoughApprovers { .. } => "not-enough-approvers",
        }
    }
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Violation::AmountOverLimit { amount, limit } => {
                write!(f, "{} ({amount} > {limit} sats)", self.code())
            }
            Violation::DestinationNotAllowed { destination } => {
                write!(f, "{} ({destination})", self.code())
            }
            Violation::UnknownApprover { approver } | Violation::DuplicateApprover { approver } => {
                write!(f, "{} ({approver})", self.code())
            }
            Violation::NotEnoughApprovers { have, need } => {
                write!(f, "{} ({have} of {need})", self.code())
            }
        }
    }
}

impl Policy {
    /// Every rule the request breaks. An empty list means the signer may sign.
    pub fn evaluate(&self, request: &SpendRequest) -> Vec<Violation> {
        let mut out = Vec::new();
        if let Some(limit) = self.max_amount_sats {
            if request.amount_sats > limit {
                out.push(Violation::AmountOverLimit {
                    amount: request.amount_sats,
                    limit,
                });
            }
        }
        if !self.allowed_destinations.is_empty()
            && !self
                .allowed_destinations
                .iter()
                .any(|d| d == &request.destination)
        {
            out.push(Violation::DestinationNotAllowed {
                destination: request.destination.clone(),
            });
        }
        let mut seen = BTreeSet::new();
        for approver in &request.approvers {
            if !seen.insert(approver.as_str()) {
                out.push(Violation::DuplicateApprover {
                    approver: approver.clone(),
                });
            } else if !self.known_approvers.is_empty()
                && !self.known_approvers.iter().any(|k| k == approver)
            {
                out.push(Violation::UnknownApprover {
                    approver: approver.clone(),
                });
            }
        }
        let valid = seen
            .iter()
            .filter(|a| {
                self.known_approvers.is_empty() || self.known_approvers.iter().any(|k| k == *a)
            })
            .count();
        if valid < self.required_approvers {
            out.push(Violation::NotEnoughApprovers {
                have: valid,
                need: self.required_approvers,
            });
        }
        out
    }
}
