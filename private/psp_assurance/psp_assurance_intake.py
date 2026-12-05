"""Offline host-seam intake; NOT a PSP wire extension, native T2 or issuer.

Declarations/heads/clock bounds are trusted host inputs, separate from claims.
The authenticator is an out-of-band verified-code adapter, never JSON/plugin
input. signed_originals provides detached Ed25519 verification with independently
supplied host keys; local fixture keys remain TEST_ONLY. Native B comparison
and adoption are still NOT_IMPLEMENTED.
"""
from dataclasses import dataclass
from datetime import timedelta
import hashlib
import json
import re

from conformance.guarantees import TrustedReadSet, evaluate, EVIDENCE, _timestamp
from conformance import guarantees as reference_guarantees
from conformance.wire import canonicalize, typed_digest


@dataclass(frozen=True)
class VerifiedArtifact:
    digest: str
    authority_ref: str
    role: str
    purpose: str
    policy_digest: str
    verification_kind: str
    authenticated_not_before: str | None = None
    authenticated_not_after: str | None = None
    authenticated_original_digest: str | None = None
    authenticated_key_digest: str | None = None


def digest(value):
    return 'sha256:'+hashlib.sha256(canonicalize(value)).hexdigest()


def _require(value, reason):
    if not value:
        raise ValueError(reason)


def _fixed(value):
    return json.loads(canonicalize(value))


def _same(a,b):
    return canonicalize(a)==canonicalize(b)


def _sha(value):
    return isinstance(value,str) and re.fullmatch(r'sha256:[0-9a-f]{64}',value) is not None


def _policy(value):
    return (isinstance(value,dict) and set(value)=={'ref','revision','digest'}
            and all(isinstance(value[k],str) and value[k] for k in ('ref','revision'))
            and _sha(value['digest']))


def _base():
    return dict(qualificationEvidenceComplete=False, formalRowsAccepted=0,
                qualification='NOT_ISSUED',production='NOT_CERTIFIED',wholeProgram='NOT_PROVEN')


def check_read_set(profile, requirements, context, declaration, collection, *,
                   authenticator=None, current_heads=None):
    """Validate a bounded exact-coverage intake before reference evaluation.

    The declaration is the independently supplied fixed contract/member set;
    a claim/collection may not replace it. current_heads is a trusted snapshot
    only, not a native transaction or a global order across authorities.
    An authenticator receives canonical original bytes and expected identity,
    role, purpose, policy. It must verify real external originals before
    returning VerifiedArtifact. This module cannot certify that adapter.
    """
    errors=[];missing=[];kinds=set();reference=None
    def authenticate(value,authority,role,purpose,policy):
        expected=dict(digest=digest(value),authority_ref=authority,role=role,
                      purpose=purpose,policy_digest=digest(policy))
        try:
            receipt=None if authenticator is None else authenticator(canonicalize(value),dict(expected))
        except Exception:
            receipt=None  # Unauthenticated negative input cannot become a veto.
        if (not isinstance(receipt,VerifiedArtifact)
                or any(getattr(receipt,key)!=v for key,v in expected.items())
                or receipt.verification_kind not in ('TEST_ONLY','EXTERNAL_ADAPTER')):
            missing.append('AUTHENTICATION_MISSING:'+authority+':'+purpose)
            return
        kinds.add(receipt.verification_kind)
    try:
        # Private copies protect caller inputs and isolate callbacks.
        profile,requirements,context,declaration,collection=map(_fixed,
            (profile,requirements,context,declaration,collection))
        if reference_guarantees.FORMATS is None:
            missing.append('OFFICIAL_DATE_TIME_CHECKER_MISSING')
        _require(reference_guarantees.PROFILE.is_valid(profile)
                 and reference_guarantees.CONTEXT.is_valid(context)
                 and isinstance(requirements,list)
                 and all(reference_guarantees.REQUIREMENT.is_valid(r) for r in requirements),
                 'PSP_INPUT_SCHEMA')
        _require(isinstance(declaration,dict) and set(declaration)=={
            'version','operationContract','requiredAuthorities','coverageScope',
            'readSetVersion','decisionReadSet','clockInterval','credentialTrustPolicy',
            'profileDigest','requirementsDigest','contextDigest','correctionAuthorities'},'DECLARATION_SHAPE')
        _require(declaration['version']=='PSP_ASSURANCE_INTAKE_DECLARATION/1','DECLARATION_VERSION')
        _require(_policy(declaration['operationContract']) and _policy(declaration['credentialTrustPolicy']),
                 'CONTRACT_OR_CREDENTIAL_POLICY_REQUIRED')
        coverage=declaration['coverageScope']
        _require(coverage==context['scope'] and isinstance(coverage,dict)
                 and set(coverage)=={'tenantId','authorityDomain','environment','configurationDigest',
                    'installationRef','direction','operations','resourceRefs','purposes','endpointRefs','features'},
                 'EXACT_DECLARED_COVERAGE_REQUIRED')
        _require(all(isinstance(coverage[k],list) and len(set(coverage[k]))==len(coverage[k])
                     and all(isinstance(x,str) and x and x!='*' for x in coverage[k])
                     for k in ('operations','resourceRefs','purposes','endpointRefs','features')),
                 'COVERAGE_WILDCARD_OR_DUPLICATE')
        _require(all(coverage[k] for k in ('operations','resourceRefs','purposes','endpointRefs')),
                 'COVERAGE_DIMENSION_MISSING')
        members=declaration['requiredAuthorities'];registered={}
        _require(isinstance(members,list) and members,'REQUIRED_AUTHORITY_SET_MISSING')
        for member in members:
            _require(isinstance(member,dict) and set(member)=={'authorityRef','role','coverageScope','trustPolicy','freshness'},
                     'AUTHORITY_DECLARATION_SHAPE')
            authority=member['authorityRef']
            _require(isinstance(authority,str) and authority and authority not in registered
                     and isinstance(member['role'],str) and member['role'],'DUPLICATE_OR_INVALID_AUTHORITY')
            _require(member['coverageScope']==coverage and _policy(member['trustPolicy']),
                     'AUTHORITY_COVERAGE_OR_POLICY_CHANGED')
            registered[authority]=member
        correction_authorities={}
        _require(isinstance(declaration['correctionAuthorities'],list),'CORRECTION_AUTHORITY_DECLARATION_REQUIRED')
        for member in declaration['correctionAuthorities']:
            _require(isinstance(member,dict) and set(member)=={'authorityRef','role','trustPolicy'}
                     and member['role']=='EVIDENCE_CORRECTION_AUTHORITY'
                     and isinstance(member['authorityRef'],str)
                     and member['authorityRef'] in context['trustedCorrectionAuthorities']
                     and member['authorityRef'] not in correction_authorities
                     and _policy(member['trustPolicy']),'CORRECTION_AUTHORITY_ROLE_OR_POLICY')
            correction_authorities[member['authorityRef']]=member
        _require(isinstance(collection,dict) and set(collection)=={'version','operationContract',
            'requiredAuthoritySetDigest','coverageScope','profileDigest','requirementsDigest','contextDigest',
            'readSetVersion','decisionReadSet','authorityResults'},'COLLECTION_SHAPE')
        _require(collection['version']=='PSP_ASSURANCE_INTAKE_COLLECTION/1','COLLECTION_VERSION')
        input_digests=dict(profileDigest=typed_digest('PSP_GUARANTEE_CREDENTIAL',profile),
            requirementsDigest=typed_digest('PSP_REQUIREMENTS',requirements),
            contextDigest=typed_digest('PSP_OPERATION_CONTEXT',context))
        _require(all(declaration[k]==v for k,v in input_digests.items()),'OWNER_FIXED_INPUT_DIGEST_CHANGED')
        expected=dict(operationContract=declaration['operationContract'],
            requiredAuthoritySetDigest=digest(members),coverageScope=coverage,
            **input_digests,
            readSetVersion=declaration['readSetVersion'],decisionReadSet=declaration['decisionReadSet'])
        _require(all(_same(collection[k],v) for k,v in expected.items()),'FIXED_READ_SET_CHANGED')
        _require(declaration['readSetVersion']==context['readSetVersion'],'READ_SET_VERSION_CHANGED')
        clock=declaration['clockInterval'];_require(set(clock)=={'lower','upper'},'CLOCK_INTERVAL_REQUIRED')
        lower,upper=_timestamp(clock['lower']),_timestamp(clock['upper'])
        _require(lower<=_timestamp(context['now'])<=upper,'CLOCK_INTERVAL_INVALID')
        _require(_timestamp(profile['issuedAt'])<=lower and upper<_timestamp(profile['expiresAt']),
                 'CREDENTIAL_OUTSIDE_FULL_TRUSTED_INTERVAL')
        authenticate(profile,profile['issuer'],'CREDENTIAL_ISSUER','PSP_GUARANTEE_CREDENTIAL',
                     declaration['credentialTrustPolicy'])
        if current_heads is None:
            missing.append('CURRENT_AUTHORITY_HEAD_VECTOR_MISSING')
        else:
            current_heads=_fixed(current_heads)
            _require(isinstance(current_heads,dict) and set(current_heads)==set(registered),'CURRENT_HEAD_MEMBERSHIP_CHANGED')
        rows=collection['authorityResults'];_require(isinstance(rows,list),'AUTHORITY_RESULTS_SHAPE')
        seen=set();facts={};corrections=[]
        categories=('positiveRefs','negativeRefs','revocationRefs','disputeRefs')
        for row in rows:
            _require(isinstance(row,dict) and set(row)=={'authorityRef','role','trustPolicyDigest','coverageScope',
                'head','sampledAt','expiresAt','complete','gaps','facts','corrections','evidenceSetDigest',*categories},
                'QUERY_RESULT_SHAPE')
            authority=row['authorityRef']
            _require(authority in registered and authority not in seen,'UNKNOWN_OR_DUPLICATE_AUTHORITY')
            seen.add(authority);member=registered[authority]
            _require(row['coverageScope']==member['coverageScope'] and row['role']==member['role']
                     and row['trustPolicyDigest']==digest(member['trustPolicy']),'QUERY_SCOPE_OR_POLICY_CHANGED')
            _require(isinstance(row['head'],dict) and set(row['head'])=={'epoch','watermark'}
                and all(isinstance(v,str) and v for v in row['head'].values()),'AUTHORITY_HEAD_SHAPE')
            if current_heads is not None:
                _require(row['head']==current_heads[authority],'AUTHORITY_HEAD_CHANGED:'+authority)
            _require(type(row['complete']) is bool and isinstance(row['gaps'],list),'QUERY_COMPLETENESS_SHAPE')
            if row['complete'] is not True or row['gaps']:
                missing.append('QUERY_INCOMPLETE:'+authority)
            freshness=member['freshness']
            _require(isinstance(freshness,dict),'FRESHNESS_POLICY_REQUIRED')
            if freshness.get('mode')!='BOUNDED':
                missing.append('FRESHNESS_MODE_NOT_IMPLEMENTED:'+authority)
            else:
                _require(set(freshness)=={'mode','maxAgeMicros'} and type(freshness['maxAgeMicros']) is int
                         and 0<=freshness['maxAgeMicros']<=9_007_199_254_740_991,'FIXED_FRESHNESS_POLICY_REQUIRED')
                sampled,expiry=_timestamp(row['sampledAt']),_timestamp(row['expiresAt'])
                _require(sampled<=lower and upper<expiry
                         and upper-sampled<=timedelta(microseconds=freshness['maxAgeMicros']),
                         'QUERY_OUTSIDE_ORIGINAL_FRESHNESS:'+authority)
            _require(isinstance(row['facts'],list) and isinstance(row['corrections'],list)
                     and digest(row['facts'])==row['evidenceSetDigest'],'FACT_SET_DIGEST_OR_SHAPE')
            expected_categories={k:[] for k in categories}
            for fact in row['facts']:
                _require(EVIDENCE.is_valid(fact),'VERIFIED_FACT_SCHEMA')
                ref=fact['evidenceRef'];_require(ref not in facts,'AMBIGUOUS_FACT_IDENTITY')
                facts[ref]=fact
                issued,expires=_timestamp(fact['issuedAt']),_timestamp(fact['expiresAt'])
                probe=max(lower,issued)
                if probe<=upper and probe<expires and any(
                    reference_guarantees._fact_verdict(fact,ref,profile,req,coverage,probe) is not None
                    for req in requirements):
                    if not (issued<=lower and upper<expires):
                        missing.append('FACT_VALIDITY_UNPROVEN_OVER_FULL_CLOCK_INTERVAL:'+ref)
                key=('revocationRefs' if fact['validity']=='REVOKED' else
                     'disputeRefs' if fact['validity']=='DISPUTED' else
                     'negativeRefs' if fact['verdict']=='FAIL' else 'positiveRefs')
                expected_categories[key].append(ref)
            _require(all(isinstance(row[k],list) and len(row[k])==len(set(row[k]))
                         and set(row[k])==set(expected_categories[k]) for k in categories),
                     'FACT_CATEGORY_MEMBERSHIP_CHANGED')
            corrections.extend(row['corrections'])
            authenticate(row,authority,member['role'],'PSP_COMPLETE_AUTHORITY_QUERY',member['trustPolicy'])
        if seen!=set(registered):
            missing.extend('REQUIRED_AUTHORITY_QUERY_MISSING:'+a for a in sorted(set(registered)-seen))
        for correction in corrections:
            _require(isinstance(correction,dict) and set(correction)=={
                'oldRef','newRef','oldDigest','newDigest','authorityRef','reason'},'CORRECTION_SHAPE')
            authority=correction['authorityRef']
            if authority not in correction_authorities:
                missing.append('CORRECTION_AUTHORITY_REGISTRATION_MISSING:'+str(authority))
                continue
            member=correction_authorities[authority]
            authenticate(correction,authority,member['role'],'PSP_EVIDENCE_CORRECTION',member['trustPolicy'])
        if not errors and not missing:
            view=TrustedReadSet.capture(profile,requirements,context,facts,complete=True,corrections=corrections)
            # Reuse the actual existing reference semantics; no second engine.
            reference=evaluate(profile,requirements,context,facts.get,trusted_read_set=view)
    except (ValueError,KeyError,TypeError,OverflowError,RecursionError) as error:
        errors.append(str(error))
    return dict(_base(),status='INTAKE_REJECTED' if errors else 'MISSING_EVIDENCE' if missing else 'LOCAL_INTAKE_MATCHED',
        scope='OFFLINE_FIXED_AUTHORITY_READ_SET_INTAKE_ONLY', errors=errors,missingEvidence=sorted(set(missing)),
        authentication='TEST_ONLY' if 'TEST_ONLY' in kinds else 'ADAPTER_REPORTED' if kinds else 'MISSING_EVIDENCE',
        referenceEvaluation=reference,nativeAdoption='NOT_IMPLEMENTED',independence='NOT_ATTESTED',
        remainingGaps=['OFFICIAL_AUTHENTICATOR_AND_REQUIREMENTS_OWNER_REGISTRATION_REQUIRED',
                       'TRUSTED_CLOCK_AND_HEAD_SNAPSHOT_PROVENANCE_REQUIRED',
                       'B_TRANSACTION_COMPARE_AND_ADOPTION_NOT_IMPLEMENTED',
                       'INDEPENDENT_COLLECTOR_OPERATOR_NOT_ATTESTED'])


GROUPS=('stateMachine','schema','bindings','guarantees','regressions','mutationSensitivity','publicWire','repairs')
ATTRIBUTES=('testedTarget','entryPoint','driver','observation')
REPORT_METADATA=frozenset(('packageVersion','executedAt','suiteComplete','selectedStateMachineCase',
    'environment','scope','qualification','realAgentOSIntegration','realProtocolInteroperability',
    'realBusinessValue','summary','sutCommand','externalSutIdentity','referenceArtifacts',
    'attributionSummary','attributionByEntry','externalInstallationEvidence','legacySuiteComplete',
    'conformanceDisposition'))


def check_denominator(plan, report):
    """Compare to caller-pinned original inventory; never derive it from SUT rows."""
    errors=[];missing=[];functional=dict(expected=0,passed=0,failed=0,notRun=0)
    mutants=dict(expected=0,detected=0,failed=0,notRun=0);outcomes=[];observed={};invalid=set()
    try:
        plan,report=_fixed(plan),_fixed(report)
        _require(isinstance(plan,dict) and set(plan)=={'version','origin','rows'}
                 and plan['version']=='PSP_EXPECTED_ROWS/1' and isinstance(plan['rows'],list)
                 and plan['rows'],'EXPECTED_INDEPENDENT_INVENTORY_REQUIRED')
        expected={}
        for row in plan['rows']:
            _require(isinstance(row,dict) and set(row)=={'group','id',*ATTRIBUTES},'EXPECTED_ROW_SHAPE')
            key=(row['group'],row['id'])
            _require(row['group'] in GROUPS and isinstance(row['id'],str) and row['id']
                     and key not in expected,'DUPLICATE_OR_INVALID_EXPECTED_ROW')
            _require(row['testedTarget'] in ('EXTERNAL_SUT','LOCAL_REFERENCE')
                     and all(isinstance(row[k],str) and row[k] for k in ATTRIBUTES),'EXPECTED_ATTRIBUTION_REQUIRED')
            expected[key]=row
        functional['expected']=sum(k[0]!='mutationSensitivity' for k in expected)
        mutants['expected']=sum(k[0]=='mutationSensitivity' for k in expected)
        _require(isinstance(report,dict),'REPORT_SHAPE')
        errors.extend('UNKNOWN_REPORT_TOP_LEVEL_FIELD:'+key for key in sorted(set(report)-set(GROUPS)-REPORT_METADATA))
        for group in GROUPS:
            rows=report.get(group,[])
            if not isinstance(rows,list):
                errors.append('REPORT_GROUP_SHAPE:'+group);continue
            for row in rows:
                if not isinstance(row,dict) or not isinstance(row.get('id'),str):
                    errors.append('REPORT_ROW_SHAPE:'+group);continue
                key=(group,row['id'])
                if key not in expected:
                    errors.append('EXTRA_REPORT_ROW:'+group+':'+row['id']);continue
                if key in observed:
                    errors.append('DUPLICATE_REPORT_ROW:'+group+':'+row['id']);invalid.add(key);continue
                observed[key]=row
                if not all(row.get(k)==expected[key][k] for k in ATTRIBUTES):
                    errors.append('ROW_ATTRIBUTION_CHANGED:'+group+':'+row['id']);invalid.add(key)
        for key,row in expected.items():
            actual=observed.get(key);status='NOT_RUN' if actual is None else actual.get('status')
            mutant=key[0]=='mutationSensitivity';bucket=mutants if mutant else functional
            if status not in (('DETECTED','FAIL','NOT_RUN') if mutant else ('PASS','FAIL','NOT_RUN')):
                errors.append('MUTANT_OR_ROW_STATUS_INVALID:'+key[0]+':'+key[1]);invalid.add(key)
            if key in invalid:status='FAIL'
            bucket[{'PASS':'passed','FAIL':'failed','NOT_RUN':'notRun','DETECTED':'detected'}[status]]+=1
            if actual is None:missing.append(key[0]+':'+key[1])
            outcomes.append(dict(group=key[0],id=key[1],status=status,testedTarget=row['testedTarget']))
        attribution={}
        for key,row in observed.items():
            if row.get('testedTarget') not in ('EXTERNAL_SUT','LOCAL_REFERENCE') or row.get('status') not in ('PASS','FAIL','NOT_RUN','DETECTED'):
                continue
            bucket=attribution.setdefault(row['testedTarget'],dict(total=0,passed=0,failed=0,notRun=0,detected=0))
            bucket['total']+=1
            bucket[{'PASS':'passed','FAIL':'failed','NOT_RUN':'notRun','DETECTED':'detected'}[row['status']]]+=1
        if 'attributionSummary' in report:
            _require(_same(report['attributionSummary'],attribution),'REPORT_ATTRIBUTION_SUMMARY_MISMATCH')
        if 'summary' in report:
            summary=report['summary']
            actual=dict(total=sum(k[0]!='mutationSensitivity' for k in observed),
                passed=sum(k[0]!='mutationSensitivity' and v['status']=='PASS' for k,v in observed.items()),
                failed=sum(k[0]!='mutationSensitivity' and v['status']=='FAIL' for k,v in observed.items()),
                notRun=sum(k[0]!='mutationSensitivity' and v['status']=='NOT_RUN' for k,v in observed.items()))
            _require(all(type(summary.get(k)) is int and summary[k]==v for k,v in actual.items()),
                     'REPORT_FUNCTIONAL_SUMMARY_MISMATCH')
    except (ValueError,KeyError,TypeError,RecursionError) as error:
        errors.append(str(error))
    return dict(_base(),status='INTAKE_REJECTED' if errors else 'MISSING_EVIDENCE' if missing else 'LOCAL_DENOMINATOR_MATCHED',
        scope='PINNED_EXPECTED_ROW_COMPARISON_ONLY',functional=functional,mutants=mutants,
        rows=outcomes,missingRows=missing,errors=errors,independence='MISSING_EVIDENCE',
        remainingGaps=['INDEPENDENT_PREREGISTRATION_AND_SUT_COLLECTOR_IDENTITY_REQUIRED',
                       'SELF_REPORT_NOT_INDEPENDENT_OBSERVATION','NO_NATIVE_ROUTE_OR_FORMAL_QUALIFICATION'])
