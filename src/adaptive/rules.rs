//! Deterministic office policy; callers supply independently checked observations.
#[derive(Default, Debug)]
pub struct Inputs {
    pub revoked: bool,
    pub unknown_effect: bool,
    pub hard_limit: bool,
    pub invalid_dependency: bool,
    pub resolvable_gap: bool,
    pub permitted_source: bool,
    pub sufficient: bool,
    pub plan_feasible: bool,
    pub external_wait: bool,
    pub diagnostic_gap: bool,
}
pub fn choose(i: &Inputs) -> &'static str {
    if i.revoked {
        "STOP"
    } else if i.unknown_effect {
        "RECOVER_ORIGINAL"
    } else if i.hard_limit {
        "STOP"
    } else if i.diagnostic_gap {
        "WAIT"
    } else if i.invalid_dependency {
        if i.resolvable_gap && i.permitted_source {
            "EXPLORE"
        } else {
            "ESCALATE"
        }
    } else if i.sufficient {
        "REVIEW"
    } else if i.plan_feasible {
        "EXPLOIT"
    } else if i.resolvable_gap && i.permitted_source {
        "EXPLORE"
    } else if i.external_wait {
        "WAIT"
    } else {
        "ESCALATE"
    }
}
pub(crate) fn seconds(value: &str) -> Result<u64, String> {
    crate::protocol::utc_seconds(value)
}
