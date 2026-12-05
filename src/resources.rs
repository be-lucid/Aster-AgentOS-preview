//! Pure resource and effect transitions. No database, clock, authorization or I/O.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Budget {
    pub approved: i64,
    pub charged: i64,
    pub outstanding: i64,
    pub child_net: i64,
    pub overrun: bool,
}

impl Budget {
    pub fn new(approved: i64) -> Self {
        assert!(approved >= 0);
        Self {
            approved,
            charged: 0,
            outstanding: 0,
            child_net: 0,
            overrun: false,
        }
    }
    pub fn available(&self) -> i64 {
        self.approved
            .saturating_sub(self.charged)
            .saturating_sub(self.outstanding)
            .saturating_sub(self.child_net)
            .max(0)
    }
    fn admit(&self, x: i64) -> Result<(), String> {
        if x <= 0 || self.overrun || x > self.available() {
            return Err("QUOTA_EXCEEDED".into());
        }
        Ok(())
    }
    pub fn allocate(&mut self, x: i64) -> Result<(), String> {
        self.admit(x)?;
        self.child_net = self.child_net.checked_add(x).ok_or("INVALID_CONTRACT")?;
        Ok(())
    }
    pub fn reserve(&mut self, x: i64) -> Result<(), String> {
        self.admit(x)?;
        self.outstanding = self.outstanding.checked_add(x).ok_or("INVALID_CONTRACT")?;
        Ok(())
    }
    // Aggregate application of a verified per-reservation charge delta.
    pub fn apply_charge(&mut self, delta: i64, released: i64) -> Result<(), String> {
        if delta < 0 || released < 0 || released > self.outstanding {
            return Err("INVALID_CONTRACT".into());
        }
        self.charged = self.charged.checked_add(delta).ok_or("INVALID_CONTRACT")?;
        self.outstanding -= released;
        self.overrun |= self.charged as i128 + self.outstanding as i128 + self.child_net as i128
            > self.approved as i128;
        Ok(())
    }
    // Single-stream fixture convenience; production uses Reservation::observe.
    pub fn cumulative(&mut self, amount: i64, finality: bool) -> Result<(), String> {
        if amount < 0 {
            return Err("INVALID_CONTRACT".into());
        }
        let delta = amount.saturating_sub(self.charged).max(0);
        let release = if finality {
            self.outstanding
        } else {
            delta.min(self.outstanding)
        };
        self.apply_charge(delta, release)
    }
    pub fn return_child(
        &mut self,
        amount: i64,
        child_charged: i64,
        child_outstanding: i64,
    ) -> Result<(), String> {
        if amount <= 0
            || child_charged < 0
            || child_outstanding < 0
            || amount as i128 + child_charged as i128 + child_outstanding as i128
                > self.child_net as i128
        {
            return Err("EVIDENCE_REQUIRED".into());
        }
        self.child_net -= amount;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reservation {
    pub maximum: i64,
    pub confirmed: i64,
    pub revision: i64,
    pub finality: bool,
    pub last_digest: String,
}

impl Reservation {
    pub fn new(maximum: i64) -> Self {
        Self {
            maximum,
            confirmed: 0,
            revision: -1,
            finality: false,
            last_digest: String::new(),
        }
    }
    pub fn outstanding(&self) -> i64 {
        if self.finality {
            0
        } else {
            (self.maximum - self.confirmed).max(0)
        }
    }
    pub fn observe(
        &mut self,
        revision: i64,
        amount: i64,
        finality: bool,
        digest: &str,
    ) -> Result<(i64, i64), String> {
        if revision < 0 || amount < 0 {
            return Err("INVALID_CONTRACT".into());
        }
        if revision < self.revision {
            return Ok((0, 0));
        }
        if revision == self.revision {
            return if digest == self.last_digest {
                Ok((0, 0))
            } else {
                Err("DISPUTED".into())
            };
        }
        if amount < self.confirmed || (self.finality && (amount != self.confirmed || !finality)) {
            return Err("DISPUTED".into());
        }
        let before = self.outstanding();
        let delta = amount - self.confirmed;
        self.confirmed = amount;
        self.revision = revision;
        self.finality = finality;
        self.last_digest = digest.to_owned();
        Ok((delta, before - self.outstanding()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    NoAttempt,
    Possible,
    Confirmed,
    ConfirmedAbsent,
    Partial,
    Disputed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    Success,
    NotFound,
    AbsentProof,
    Partial,
    Contradiction,
}

pub fn merge_effect(current: Effect, observation: Observation) -> Effect {
    use Effect::*;
    use Observation::*;
    match (current, observation) {
        (Disputed, _) | (_, Contradiction) => Disputed,
        (Confirmed, AbsentProof | Observation::Partial)
        | (ConfirmedAbsent, Success | Observation::Partial) => Disputed,
        (_, Success) => Confirmed,
        (Effect::Partial, AbsentProof) => Disputed,
        (_, AbsentProof) => ConfirmedAbsent,
        (_, Observation::Partial) => Effect::Partial,
        (_, NotFound) => current,
    }
}
