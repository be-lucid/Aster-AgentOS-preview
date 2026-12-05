//! Signed C decisions for one standing mandate, resource and purpose.
use super::*;
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Issuer {
    pub public_key_hex: String,
    pub trust_revision: String,
}

impl Issuer {
    pub(super) fn pin(&self,issuer:&str) -> Result<String> {
        digest(&json!([issuer,self.trust_revision,self.public_key_hex]))
    }
}

pub(super) fn head(db:&Connection,c:&VerifiedContext,a:&Authority<'_>) -> Result<Option<(String,Value)>> {
    let reg = a.registration;
    let Some(pin)=&a.trust_pin else { return Ok(None); };
    let body:Option<Vec<u8>> = db.query_row("SELECT d.body FROM standing_authority_heads h
        JOIN standing_authority_decisions d ON d.tenant_id=h.tenant_id AND d.domain_id=h.domain_id
          AND d.mandate_id=h.mandate_id AND d.sequence=h.contiguous
        WHERE h.tenant_id=?1 AND h.domain_id=?2 AND h.mandate_id=?3 AND h.trust_pin=?4
          AND h.contiguous=h.observed AND d.effect='ALLOW' AND d.not_after>?5",
        params![c.tenant,c.domain,reg.mandate,pin,c.now],|r|r.get(0)).optional().map_err(sql)?;
    let decoded:Option<(String,Value)>=body.map(|raw| -> Result<_> {
        let value = parse_strict(&raw)?["statement"].clone();
        Ok((text(&value,"decisionId")?.into(),value))
    }).transpose()?;
    Ok(decoded.filter(|(_,grant)|grant["grantRef"]==r(c,&reg.grant)
        && grant["publisherRef"]==r(c,&reg.publisher) && grant["resourceRef"]==r(c,&reg.resource)))
}

pub(super) fn required(db:&Connection,c:&VerifiedContext,reg:&Registration) -> Result<bool> {
    if reg.authority_issuer.is_some() { return Ok(true); }
    db.query_row("SELECT EXISTS(SELECT 1 FROM standing_authority_heads WHERE tenant_id=?1 AND domain_id=?2 AND mandate_id=?3)",
        params![c.tenant,c.domain,reg.mandate],|r|r.get(0)).map_err(sql)
}

pub(crate) fn adopt(db:&mut Connection,c:&VerifiedContext,a:&Authority<'_>,packet:&Value,
    issuers:&BTreeMap<String,Issuer>) -> Result<Value> {
    crate::runtime_state::current(db,c,"standing.authority.adopt")?;
    let reg = a.registration;
    let issuer = reg.authority_issuer.as_ref().ok_or("NOT_VISIBLE")?;
    let trust = issuers.get(issuer).ok_or("EVIDENCE_REQUIRED")?;
    let body = &packet["statement"];
    let fields = ["version","issuerId","trustRevision","audience","decisionId","sequence","effect","notAfter",
        "mandateRef","resourceRef","purpose","publisherRef","grantRef","admissionPrincipals"];
    if !exact(packet,&["statement","signature"]) || !exact(body,&fields) { return Err("INVALID_CONTRACT".into()); }
    let sequence = qty(body,"sequence")?;
    let expires = text(body,"notAfter")?;
    instant(expires)?;
    let effect = text(body,"effect")?;
    let decision = text(body,"decisionId")?;
    let principals:BTreeSet<String> = serde_json::from_value(body["admissionPrincipals"].clone()).map_err(|_|"INVALID_CONTRACT")?;
    let installation:String = db.query_row("SELECT installation_id FROM authority_installation WHERE installation_key=1",[],|r|r.get(0)).map_err(sql)?;
    if sequence==0 || !matches!(effect,"ALLOW"|"DENY") || body["version"]!="standing-authority-1" || body["issuerId"]!=*issuer
        || body["trustRevision"]!=trust.trust_revision || qty(body,"trustRevision")?==0
        || body["audience"]!=format!("agentos/1:kernel:{installation}") || !reference(&r(c,decision))
        || body["mandateRef"]!=r(c,&reg.mandate) || body["resourceRef"]!=r(c,&reg.resource) || body["purpose"]!=PURPOSE
        || body["publisherRef"]!=r(c,&reg.publisher) || body["grantRef"]!=r(c,&reg.grant)
        || !principals.is_subset(&reg.admission_principals) || body["admissionPrincipals"].as_array().map(Vec::len)!=Some(principals.len())
        || effect=="ALLOW" && principals.is_empty() || effect=="DENY" && !principals.is_empty() {
        return Err("EVIDENCE_REQUIRED".into());
    }
    let key = crate::federation_messages::unhex::<32>(&trust.public_key_hex)?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_|"EVIDENCE_REQUIRED")?;
    let sig = crate::federation_messages::unhex::<64>(text(packet,"signature")?)?;
    let bytes = canonical(body)?;
    let mut message = b"agentos-standing-authority/1\0".to_vec();
    message.extend(&bytes);
    key.verify_strict(&message,&Signature::from_bytes(&sig)).map_err(|_|"EVIDENCE_REQUIRED")?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(sql)?;
    let hash = hash_bytes(&canonical(packet)?);
    let old:Option<(String,Vec<u8>)> = tx.query_row("SELECT digest,receipt FROM standing_authority_decisions
        WHERE tenant_id=?1 AND domain_id=?2 AND mandate_id=?3 AND (sequence=?4 OR decision_id=?5)",
        params![c.tenant,c.domain,reg.mandate,sequence,decision],|r|Ok((r.get(0)?,r.get(1)?))).optional().map_err(sql)?;
    if let Some((saved,receipt)) = old {
        return if saved==hash { parse_strict(&receipt) } else { Err("DISPUTED".into()) };
    }
    let pin=trust.pin(issuer)?;
    let existing:Option<(String,i64,i64)> = tx.query_row("SELECT trust_pin,contiguous,observed FROM standing_authority_heads
        WHERE tenant_id=?1 AND domain_id=?2 AND mandate_id=?3",params![c.tenant,c.domain,reg.mandate],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().map_err(sql)?;
    let mut contiguous=0;
    let mut observed=sequence;
    if let Some((prior,at,high))=existing {
        if pin!=prior { return Err("EVIDENCE_REQUIRED".into()); }
        contiguous=at;
        observed=observed.max(high);
    }
    tx.execute("INSERT INTO standing_authority_decisions VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,X'')",
        params![c.tenant,c.domain,reg.mandate,sequence,decision,effect,expires,hash,canonical(packet)?]).map_err(sql)?;
    while let Some(next)=contiguous.checked_add(1) {
        let found:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM standing_authority_decisions
            WHERE tenant_id=?1 AND domain_id=?2 AND mandate_id=?3 AND sequence=?4)",
            params![c.tenant,c.domain,reg.mandate,next],|r|r.get(0)).map_err(sql)?;
        if !found { break; }
        contiguous=next;
    }
    tx.execute("INSERT INTO standing_authority_heads VALUES(?1,?2,?3,?4,?5,?6,?7)
        ON CONFLICT(tenant_id,domain_id,mandate_id) DO UPDATE SET contiguous=excluded.contiguous,observed=excluded.observed",
        params![c.tenant,c.domain,reg.mandate,issuer,pin,contiguous,observed]).map_err(sql)?;
    let closure=if effect=="DENY" { control::revoke_scope(&tx,c,&reg.mandate,decision)? } else { None };
    let receipt=json!({"decisionRef":r(c,decision),"scope":{"mandateRef":r(c,&reg.mandate),"resourceRef":r(c,&reg.resource),"purpose":PURPOSE},
        "effect":effect,"contiguousVersion":contiguous.to_string(),"observedVersion":observed.to_string(),"gap":contiguous!=observed,
        "control":closure});
    tx.execute("UPDATE standing_authority_decisions SET receipt=?5 WHERE tenant_id=?1 AND domain_id=?2 AND mandate_id=?3 AND sequence=?4",
        params![c.tenant,c.domain,reg.mandate,sequence,canonical(&receipt)?]).map_err(sql)?;
    tx.commit().map_err(sql)?;
    Ok(receipt)
}
