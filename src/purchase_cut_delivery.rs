//! Transfer a B cut to the D writer before acknowledging its durable delivery.
use crate::{
    canonical,
    egress::Cut,
    protocol::{hash_bytes, quantity},
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Message {
    message_id: String,
    causal_seq: String,
    destination: String,
    digest: String,
    body: Cut,
}

pub fn synchronize_purchase_cuts(
    mut call: impl FnMut(&str, Value) -> Result<Value, String>,
    mut install: impl FnMut(&Cut) -> Result<Value, String>,
) -> Result<usize, String> {
    let mut delivered = 0;
    for _ in 0..4 {
        let page: Vec<Message> =
            serde_json::from_value(call("reference-purchase-cuts", json!({}))?)
                .map_err(|_| "INVALID_CUT_PAGE")?;
        if page.is_empty() {
            return Ok(delivered);
        }
        if page.len() > 16 {
            return Err("INVALID_CUT_PAGE".into());
        }
        for message in page {
            let cut = message.body;
            let digest = hash_bytes(&canonical(
                &serde_json::to_value(&cut).map_err(|_| "INVALID_CUT")?,
            )?);
            if message.destination != "S2_CUT"
                || message.message_id != cut.cut_id
                || digest != message.digest
                || quantity(&message.causal_seq)? <= 0
            {
                return Err("INVALID_CUT_MESSAGE".into());
            }
            let witness = install(&cut)?;
            let receipt = call("reference-ack-purchase-cut", json!({"witness":witness}))?;
            if receipt["messageId"] != cut.cut_id
                || receipt["digest"] != digest
                || receipt["meaning"] != "DURABLE_DELIVERY_ONLY"
            {
                return Err("INVALID_CUT_RECEIPT".into());
            }
            delivered += 1;
        }
    }
    Err("CUT_BACKLOG_RECHECK_REQUIRED".into())
}
