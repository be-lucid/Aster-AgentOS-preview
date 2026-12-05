//! Immutable federation statements; signature rotation never changes statement identity.
use crate::{
    VerifiedContext,
    protocol::{canonical, hash_bytes, quantity},
    work::{sql, text},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::sync::OnceLock;
type Result<T> = std::result::Result<T, String>;

pub(crate) fn spool_room(
    db: &Connection,
    c: &VerifiedContext,
    control: bool,
    added: usize,
) -> Result<()> {
    spool_room_for(db, &c.tenant, &c.domain, control, added)
}
fn spool_room_for(
    db: &Connection,
    tenant: &str,
    domain: &str,
    control: bool,
    added: usize,
) -> Result<()> {
    let mut used:i64=db.query_row("SELECT (SELECT coalesce(sum(length(body)),0) FROM federation_inbox WHERE tenant_id=?1 AND domain_id=?2)+(SELECT coalesce(sum(length(body)),0) FROM federation_outbox WHERE tenant_id=?1 AND domain_id=?2)",params![tenant,domain],|r|r.get(0)).map_err(sql)?;
    if crate::federation_artifacts::installed(db)? {
        let bodies:i64=db.query_row("SELECT coalesce(sum(length(body)),0) FROM federation_artifact_bodies WHERE tenant_id=?1 AND domain_id=?2",params![tenant,domain],|r|r.get(0)).map_err(sql)?;
        used = used.checked_add(bodies).ok_or("FEDERATION_SPOOL_FULL")?;
    }
    let limit = if control { 128 } else { 120 } * 1024 * 1024;
    if used.saturating_add(added as i64) > limit {
        return Err("FEDERATION_SPOOL_FULL".into());
    }
    Ok(())
}

pub fn unhex<const N: usize>(s: &str) -> Result<[u8; N]> {
    if s.len() != N * 2
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("INVALID_CONTRACT".into());
    }
    let mut out = [0; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| "INVALID_CONTRACT")?;
    }
    Ok(out)
}
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn payload_digest(s: &Value) -> Result<String> {
    Ok(hash_bytes(&canonical(
        &json!({"kind":"FEDERATION_PAYLOAD","schemaVersion":"1","messageKind":s["kind"],"tenantId":s["tenant"],"senderDomain":s["senderDomain"],"receiverDomain":s["receiverDomain"],"value":s["payload"]}),
    )?))
}
pub fn statement_digest(s: &Value) -> Result<String> {
    Ok(hash_bytes(&canonical(
        &json!({"kind":"FEDERATION_STATEMENT","schemaVersion":"1","value":s}),
    )?))
}
fn signed_bytes(d: &str) -> Result<Vec<u8>> {
    let mut b = b"agentos-federation/1\0".to_vec();
    b.extend(unhex::<32>(d)?);
    Ok(b)
}
pub fn sign(statement: &Value, key_id: &str, secret: &[u8; 32]) -> Result<Value> {
    let digest = statement_digest(statement)?;
    let signature = SigningKey::from_bytes(secret).sign(&signed_bytes(&digest)?);
    let envelope = json!({"statement":statement,"statementDigest":digest,"signature":{"keyId":key_id,"algorithm":"Ed25519","signature":hex(&signature.to_bytes())}});
    validate(&envelope)?;
    Ok(envelope)
}
pub fn validate(v: &Value) -> Result<()> {
    static SCHEMA: OnceLock<jsonschema::Validator> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            jsonschema::draft202012::options()
                .should_validate_formats(true)
                .build(
                    &serde_json::from_str(include_str!(
                        "../contracts/federation/messages.schema.json"
                    ))
                    .expect("message schema"),
                )
                .expect("message schema")
        })
        .validate(v)
        .map_err(|_| "INVALID_CONTRACT")?;
    let s = &v["statement"];
    if quantity(text(s, "streamSeq")?)? == 0
        || quantity(text(s, "authorityEpoch")?)? == 0
        || s["delegationId"] != s["payload"]["delegationId"]
    {
        return Err("INVALID_CONTRACT".into());
    }
    if payload_digest(s)? != s["payloadDigest"] || statement_digest(s)? != v["statementDigest"] {
        return Err("INVALID_CONTRACT".into());
    }
    Ok(())
}
pub fn verify(v: &Value, public_hex: &str) -> Result<()> {
    validate(v)?;
    VerifyingKey::from_bytes(&unhex::<32>(public_hex)?)
        .map_err(|_| "PEER_UNQUALIFIED")?
        .verify_strict(
            &signed_bytes(text(v, "statementDigest")?)?,
            &Signature::from_bytes(&unhex::<64>(text(&v["signature"], "signature")?)?),
        )
        .map_err(|_| "PEER_UNQUALIFIED".into())
}
pub(crate) fn peer(
    db: &Connection,
    c: &VerifiedContext,
    domain: &str,
    new_execution: bool,
) -> Result<Value> {
    let bytes:Vec<u8>=db.query_row("SELECT p.body FROM federation_peers p JOIN federation_peer_heads h USING(tenant_id,domain_id,peer_domain,revision) WHERE p.tenant_id=?1 AND p.domain_id=?2 AND p.peer_domain=?3",params![c.tenant,c.domain,domain],|r|r.get(0)).optional().map_err(sql)?.ok_or("PEER_UNQUALIFIED")?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| "INVALID_CONTRACT")?;
    if new_execution && (v["state"] != "ACTIVE" || text(&v, "validUntil")? <= c.now.as_str()) {
        return Err("PEER_UNQUALIFIED".into());
    }
    Ok(v)
}
// Keep the wire identity and causal fields explicit at each transition.
#[allow(clippy::too_many_arguments)]
pub(crate) fn enqueue(
    db: &Connection,
    c: &VerifiedContext,
    peer_domain: &str,
    delegation: &str,
    kind: &str,
    payload: Value,
    causation: &str,
    not_after: &str,
) -> Result<String> {
    if crate::federation_recovery::retired(db, c)? {
        return Err("AUTHORITY_EPOCH_RETIRED".into());
    }
    let (installation,epoch):(String,i64)=db.query_row("SELECT installation_id,authority_epoch FROM federation_local WHERE tenant_id=?1 AND domain_id=?2",params![c.tenant,c.domain],|r|Ok((r.get(0)?,r.get(1)?))).map_err(sql)?;
    let control = matches!(kind, "STOP" | "STOP_APPLIED");
    spool_room(db, c, control, canonical(&payload)?.len() + 4096)?;
    let stream = crate::protocol::object_id(
        if control { "control" } else { "stream" },
        &[peer_domain, delegation],
    );
    let seq:i64=db.query_row("SELECT coalesce(max(seq),0)+1 FROM federation_outbox WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND stream=?4",params![c.tenant,c.domain,peer_domain,stream],|r|r.get(0)).map_err(sql)?;
    let id = crate::protocol::object_id("fm", &[&c.domain, peer_domain, &stream, &seq.to_string()]);
    let mut statement = json!({"protocol":"agentos-federation/1","schemaVersion":"1","tenant":c.tenant,"senderDomain":c.domain,"receiverDomain":peer_domain,"senderInstallationId":installation,"authorityEpoch":epoch.to_string(),"logicalStreamId":stream,"streamSeq":seq.to_string(),"messageId":id,"kind":kind,"delegationId":delegation,"causationId":causation,"payload":payload,"payloadDigest":"","issuedAt":c.now,"notAfter":not_after});
    statement["payloadDigest"] = payload_digest(&statement)?.into();
    validate(
        &json!({"statement":statement,"statementDigest":statement_digest(&statement)?,"signature":{"keyId":"schema-only","algorithm":"Ed25519","signature":"0".repeat(128)}}),
    )?;
    db.execute(
        "INSERT INTO federation_outbox VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        params![
            c.tenant,
            c.domain,
            id,
            peer_domain,
            delegation,
            stream,
            seq,
            kind,
            statement_digest(&statement)?,
            canonical(&statement)?
        ],
    )
    .map_err(sql)?;
    Ok(id)
}

pub(crate) fn receive(db: &Connection, c: &VerifiedContext, envelope: &Value) -> Result<Value> {
    validate(envelope)?;
    let s = &envelope["statement"];
    let sender = text(s, "senderDomain")?;
    if s["tenant"] != c.tenant || s["receiverDomain"] != c.domain || sender == c.domain {
        return Err("PEER_UNQUALIFIED".into());
    }
    let p = peer(db, c, sender, false)?;
    if p["installationId"] != s["senderInstallationId"]
        || p["authorityEpoch"] != s["authorityEpoch"]
    {
        return Err("PEER_EPOCH_MISMATCH".into());
    }
    let key = p["keys"]
        .as_array()
        .ok_or("INVALID_CONTRACT")?
        .iter()
        .find(|k| k["keyId"] == envelope["signature"]["keyId"])
        .ok_or("PEER_UNQUALIFIED")?;
    // Historical signatures remain verifiable; expiry blocks admission, not fact retention.
    if text(s, "issuedAt")? > text(key, "notAfter")?
        || text(s, "issuedAt")? > text(&p, "validUntil")?
    {
        return Err("PEER_UNQUALIFIED".into());
    }
    verify(envelope, text(key, "publicKeyHex")?)?;
    let id = text(s, "messageId")?;
    let stream = text(s, "logicalStreamId")?;
    let epoch = quantity(text(s, "authorityEpoch")?)?;
    let seq = quantity(text(s, "streamSeq")?)?;
    let installation = text(s, "senderInstallationId")?;
    let digest = text(envelope, "statementDigest")?;
    let prior:Option<(String,String,Option<Vec<u8>>)>=db.query_row("SELECT digest,state,result FROM federation_inbox WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND (message_id=?4 OR (installation_id=?5 AND authority_epoch=?6 AND stream=?7 AND seq=?8))",params![c.tenant,c.domain,sender,id,installation,epoch,stream,seq],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
    if let Some((old, state, result)) = prior {
        if old == digest {
            return Ok(
                json!({"messageId":id,"state":state,"duplicate":true,"result":result.map(|b|serde_json::from_slice::<Value>(&b)).transpose().map_err(|_|"INVALID_CONTRACT")?}),
            );
        }
        let dispute = crate::protocol::object_id("dispute", &[sender, id, digest]);
        db.execute(
            "INSERT OR IGNORE INTO federation_disputes VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                c.tenant,
                c.domain,
                dispute,
                sender,
                id,
                old,
                digest,
                canonical(envelope)?
            ],
        )
        .map_err(sql)?;
        db.execute("UPDATE federation_inbox SET state='DISPUTED' WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND (message_id=?4 OR (installation_id=?5 AND authority_epoch=?6 AND stream=?7 AND seq=?8))",params![c.tenant,c.domain,sender,id,installation,epoch,stream,seq]).map_err(sql)?;
        db.execute("UPDATE federation_stream_heads SET disputed=1,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3",params![c.tenant,c.domain,sender]).map_err(sql)?;
        return Ok(json!({"messageId":id,"state":"DISPUTED","duplicate":false}));
    }
    let control = s["kind"] == "STOP" || s["kind"] == "STOP_APPLIED";
    if crate::federation_recovery::retired(db, c)? {
        return Err("AUTHORITY_EPOCH_RETIRED".into());
    }
    spool_room(db, c, control, canonical(envelope)?.len())?;
    let count:i64=db.query_row("SELECT count(*) FROM federation_inbox WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND state IN('READY','BUFFERED_GAP') AND (kind IN('STOP','STOP_APPLIED'))=?4",params![c.tenant,c.domain,sender,control],|r|r.get(0)).map_err(sql)?;
    if count >= if control { 64 } else { 1024 } {
        return Err("CAPACITY_EXCEEDED".into());
    }
    db.execute("INSERT INTO federation_inbox VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,'BUFFERED_GAP',NULL)",params![c.tenant,c.domain,sender,installation,epoch,stream,seq,id,text(s,"delegationId")?,text(s,"kind")?,digest,canonical(envelope)?,quantity(text(&p,"revision")?)?]).map_err(sql)?;
    db.execute("INSERT INTO federation_stream_heads VALUES(?1,?2,?3,?4,?5,?6,0,?7,0,0,0) ON CONFLICT(tenant_id,domain_id,peer_domain,installation_id,authority_epoch,stream) DO UPDATE SET observed=max(observed,excluded.observed),revision=revision+1",params![c.tenant,c.domain,sender,installation,epoch,stream,seq]).map_err(sql)?;
    if s["kind"] == "STOP" {
        crate::federation::deny_remote(db, c, sender, &s["payload"])?;
        db.execute("UPDATE federation_stream_heads SET deny_at=max(deny_at,?7),revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND installation_id=?4 AND authority_epoch=?5 AND stream=?6",params![c.tenant,c.domain,sender,installation,epoch,stream,seq]).map_err(sql)?;
    }
    let mut contiguous:i64=db.query_row("SELECT contiguous FROM federation_stream_heads WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND installation_id=?4 AND authority_epoch=?5 AND stream=?6",params![c.tenant,c.domain,sender,installation,epoch,stream],|r|r.get(0)).map_err(sql)?;
    loop {
        let exists:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM federation_inbox WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND installation_id=?4 AND authority_epoch=?5 AND stream=?6 AND seq=?7)",params![c.tenant,c.domain,sender,installation,epoch,stream,contiguous.checked_add(1).ok_or("MAINTENANCE_REQUIRED")?],|r|r.get(0)).map_err(sql)?;
        if !exists {
            break;
        }
        contiguous += 1;
    }
    db.execute("UPDATE federation_stream_heads SET contiguous=?7,revision=revision+1 WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND installation_id=?4 AND authority_epoch=?5 AND stream=?6",params![c.tenant,c.domain,sender,installation,epoch,stream,contiguous]).map_err(sql)?;
    db.execute("UPDATE federation_inbox SET state='READY' WHERE tenant_id=?1 AND domain_id=?2 AND peer_domain=?3 AND installation_id=?4 AND authority_epoch=?5 AND stream=?6 AND seq<=?7 AND state='BUFFERED_GAP'",params![c.tenant,c.domain,sender,installation,epoch,stream,contiguous]).map_err(sql)?;
    Ok(
        json!({"messageId":id,"state":if seq<=contiguous{"READY"}else{"BUFFERED_GAP"},"contiguous":contiguous.to_string(),"observedAtLeast":seq.to_string(),"duplicate":false}),
    )
}

#[cfg(test)]
mod spool_tests {
    use super::*;
    #[test]
    fn retained_report_bodies_consume_normal_capacity_and_preserve_control_reserve() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE federation_inbox(tenant_id TEXT,domain_id TEXT,body BLOB);CREATE TABLE federation_outbox(tenant_id TEXT,domain_id TEXT,body BLOB);CREATE TABLE federation_lifecycle_schema(version TEXT);CREATE TABLE federation_artifact_bodies(tenant_id TEXT,domain_id TEXT,body BLOB);").unwrap();
        for _ in 0..120 {
            db.execute(
                "INSERT INTO federation_artifact_bodies VALUES('t','d',zeroblob(1048576))",
                [],
            )
            .unwrap();
        }
        assert_eq!(
            spool_room_for(&db, "t", "d", false, 1).unwrap_err(),
            "FEDERATION_SPOOL_FULL"
        );
        assert!(spool_room_for(&db, "t", "d", true, 8 * 1024 * 1024).is_ok());
        assert_eq!(
            spool_room_for(&db, "t", "d", true, 8 * 1024 * 1024 + 1).unwrap_err(),
            "FEDERATION_SPOOL_FULL"
        );
    }
}
