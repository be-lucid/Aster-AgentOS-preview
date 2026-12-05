//! Pure single-invocation meter stream. Refunds are recorded, never spendable credits.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MeterRecord {
    #[serde(with = "crate::protocol::decimal_i64")]
    pub revision: i64,
    #[serde(with = "crate::protocol::decimal_i64")]
    pub amount: i64,
    pub digest: String,
    pub receipt: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MeterStream {
    pub mode: String,
    pub records: BTreeMap<String, MeterRecord>,
    pub cumulative: Option<MeterRecord>,
    pub finality: bool,
    #[serde(with = "crate::protocol::decimal_i64")]
    pub recognized: i64,
    #[serde(with = "crate::protocol::decimal_i64")]
    pub debited: i64,
    #[serde(with = "crate::protocol::decimal_i64")]
    pub refunded: i64,
}
pub struct MeterObservation<'a> {
    pub mode: &'a str,
    pub record: &'a str,
    pub revision: i64,
    pub amount: i64,
    pub finality: bool,
    pub digest: &'a str,
    pub receipt: &'a str,
    pub correction_of: Option<&'a str>,
}
impl MeterStream {
    pub fn new(mode: &str) -> Self {
        Self {
            mode: mode.into(),
            records: BTreeMap::new(),
            cumulative: None,
            finality: false,
            recognized: 0,
            debited: 0,
            refunded: 0,
        }
    }
    pub fn observe(&mut self, o: &MeterObservation<'_>) -> Result<(i64, i64), String> {
        if !matches!(o.mode, "CUMULATIVE" | "DELTA")
            || self.mode != o.mode
            || o.amount < 0
            || o.revision < 0
        {
            return Err("INVALID_CONTRACT".into());
        }
        let prior = if o.mode == "CUMULATIVE" {
            self.cumulative.as_ref()
        } else {
            self.records.get(o.record)
        };
        if let Some(old) = prior {
            if o.revision < old.revision {
                return Ok((0, 0));
            }
            if o.revision == old.revision {
                return if o.digest == old.digest {
                    Ok((0, 0))
                } else {
                    Err("DISPUTED".into())
                };
            }
        }
        if let Some(target) = o.correction_of
            && !prior.is_some_and(|old| old.receipt == target)
        {
            return Err("INVALID_CONTRACT".into());
        }
        if self.finality && (!o.finality || o.correction_of.is_none()) {
            return Err("DISPUTED".into());
        }
        let previous = prior.map_or(0, |x| x.amount);
        if ((o.mode == "DELTA" && prior.is_some() && o.amount != previous) || o.amount < previous)
            && o.correction_of.is_none()
        {
            return Err("DISPUTED".into());
        }
        let debit = (o.amount - previous).max(0);
        let refund = (previous - o.amount).max(0);
        let recognized = self
            .recognized
            .checked_add(debit)
            .and_then(|x| x.checked_sub(refund))
            .ok_or("INVALID_CONTRACT")?;
        let debited = self.debited.checked_add(debit).ok_or("INVALID_CONTRACT")?;
        let refunded = self
            .refunded
            .checked_add(refund)
            .ok_or("INVALID_CONTRACT")?;
        let record = MeterRecord {
            revision: o.revision,
            amount: o.amount,
            digest: o.digest.into(),
            receipt: o.receipt.into(),
        };
        if o.mode == "CUMULATIVE" {
            self.cumulative = Some(record);
        } else {
            self.records.insert(o.record.into(), record);
        }
        self.recognized = recognized;
        self.debited = debited;
        self.refunded = refunded;
        self.finality = o.finality;
        Ok((debit, refund))
    }
}
