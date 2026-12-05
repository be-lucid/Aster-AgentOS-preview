//! Host-selected recovery QUERY deadline; no request supplies a time or identity.
use super::*;

pub(super) fn deserialize_horizon<'de,D:serde::Deserializer<'de>>(deserializer:D)
    -> std::result::Result<Option<u64>,D::Error>
{
    // Omission is legacy; explicit null is an invalid declaration.
    u64::deserialize(deserializer).map(Some)
}

pub(super) fn validate(cfg:&Configuration)->Result<()> {
    if cfg.recovery_query_send_horizon_seconds.is_some_and(|h|h>17 || cfg.send_horizon_seconds==0 && h!=0) {
        return Err("INVALID_HOST_CONFIGURATION".into());
    }
    Ok(())
}

pub(super) fn is_submission(command:&Value)->bool {
    (command["payloadType"]=="AdmitAttempt" && command["payload"]["purpose"]=="QUERY"
        && command.get("extensionId").is_none())
        || (command["payloadType"]=="FirstSend" && command["extensionId"]==crate::first_send_policy::EXTENSION
            && matches!(command["payload"]["operation"].as_str(),Some("QueryAuthorize"|"QueryReauthorize")))
}

pub(super) fn apply(c:&mut VerifiedContext,cfg:&Configuration,credential:&Credential)->Result<()> {
    validate(cfg)?;
    let horizon=cfg.recovery_query_send_horizon_seconds.unwrap_or(cfg.send_horizon_seconds);
    let until=if horizon==0 {"1970-01-01T00:00:00.000Z".to_owned()} else {
        let seconds=crate::protocol::utc_seconds(&c.now)?;
        utc_from_seconds(seconds.checked_add(horizon).ok_or("TIME_UNTRUSTED")?)
    };
    c.send_not_after=until.min(credential.not_after.clone());
    Ok(())
}
