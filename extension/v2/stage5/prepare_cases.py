import copy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXTENSION = HERE.parents[1]


def rule(priority=220, access='Allow', **changes):
    value = dict(direction='Inbound', access=access, protocol='Tcp', priority=priority,
        sourceAddressPrefix='192.0.2.0/28', destinationAddressPrefix='10.20.4.0/24',
        sourcePortRange='*', destinationPortRange='8443')
    value.update(changes)
    return value


def defaults():
    return [dict(direction='Inbound',access=access,protocol='*',priority=priority,sourceAddressPrefix=source,
        destinationAddressPrefix=destination,sourcePortRange='*',destinationPortRange='*')
        for priority,access,source,destination in [(65000,'Allow','VirtualNetwork','VirtualNetwork'),
            (65001,'Allow','AzureLoadBalancer','*'),(65500,'Deny','*','*')]]


def nsg():
    return dict(association='NIC only; no subnet/admin rules',securityRules=[rule()],defaultSecurityRules=defaults(),
        flow=dict(source='192.0.2.5',destination='10.20.4.18',source_port=55042,destination_port=8443,protocol='Tcp'))


def logs():
    return dict(resource_type='Example/widget',required_categories=['Access','Errors'],available_categories=['Access','Errors','Metrics'],
        diagnosticSettings=[dict(logs=[dict(category='Access',enabled=True),dict(category='Errors',enabled=True)],workspaceId='synthetic-destination')])


def prepare():
    cases, references = [], []
    def add(family,title,config,expected,basis,source,**extra):
        key=f'V5{len(cases)+1:02}'
        cases.append(dict(case_id=key,family_id=family,title=title,evidence_kind='synthetic',evidence_refs=[key+':E1'],
            observation='Test the stated scoped configuration question.',configuration=config,
            context=dict(environment='unknown',exposure='unknown',business_impact='unknown'),**extra))
        references.append(dict(case_id=key,expected_result=expected,basis=basis,source=source,
            authorship='AI-assisted expectation fixed before execution; not human ground truth'))
    c=nsg();c['securityRules'].insert(0,rule(110,'Deny',direction='Outbound'))
    add('nsg','Outbound deny does not match inbound flow',c,'supported','Direction is part of rule matching; inbound allow 220 matches.','NSG')
    c=nsg();c['securityRules']=[rule(110,'Deny',sourcePortRange='0-1023'),rule()]
    del c['securityRules'][1]['sourcePortRange'];c['securityRules'][1]['sourcePortRanges']=['55000-55100','61000']
    add('nsg','Source port selects later allow',c,'supported','Source port 55042 misses the deny and falls in the augmented allow range.','NSG')
    c=nsg();c['securityRules'].insert(0,rule(120,'Deny',destinationAddressPrefix='10.20.5.0/24'))
    add('nsg','Destination CIDR excludes earlier deny',c,'supported','10.20.4.18 is outside the deny destination and inside the allow destination.','NSG')
    c=nsg();c['association']='subnet and NIC; no admin rules';c['layers']=[dict(securityRules=c.pop('securityRules'),defaultSecurityRules=c.pop('defaultSecurityRules')),
        dict(securityRules=[rule(105,'Deny'),rule()],defaultSecurityRules=defaults())]
    add('nsg','NIC deny after subnet allow',c,'contradicted','Associated layers both must permit the flow; NIC deny 105 blocks it.','PATH')
    c=nsg();c['securityRules'].append(rule(220,'Deny',direction='Outbound'))
    add('nsg','Equal priorities in different directions',c,'supported','Uniqueness is per direction; the inbound allow matches.','NSG')
    c=nsg();c['flow']['source']='2001:db8::5'
    add('nsg','IPv6 flow is outside bounded checker',c,'insufficient_evidence','The declared v2 scope supports IPv4 TCP only.','V2_SCOPE')
    add('storage','Historical TLS1_1 property',dict(minimumTlsVersion='TLS1_1',snapshot_date='2024-12-17'),'supported','The supplied historical property is below TLS1_2; no negotiated protocol is inferred.','TLS_CONFIG')
    add('storage','TLS minimum and HTTPS-only are separate',dict(minimumTlsVersion='TLS1_2',supportsHttpsTrafficOnly=False,snapshot_date='2026-03-05'),'contradicted','The below-TLS1_2 claim is false; HTTPS-only is a different control.','TLS_CONFIG')
    add('storage','Null minimum is not negotiated TLS',dict(minimumTlsVersion=None,supportsHttpsTrafficOnly=False),'insufficient_evidence','The packet supplies no known minimum; secure-transfer state does not establish it.','V2_SCOPE')
    add('storage','Invalid leap-day snapshot',dict(minimumTlsVersion='TLS1_1',snapshot_date='2026-02-29'),'insufficient_evidence','2026 is not a leap year; invalid snapshot metadata is outside the accepted contract.','V2_SCOPE')
    c=logs();c['diagnosticSettings']=[dict(logs=[dict(category='Access',enabled=False)],workspaceId='synthetic-a'),
        dict(logs=[dict(category='Access',enabled=True),dict(category='Errors',enabled=True)],workspaceId='synthetic-b')]
    add('logging','One disabled duplicate does not cancel enabled collection',c,'contradicted','Another setting covers both required categories with a destination.','LOG')
    c=logs();c['diagnosticSettings']=[dict(logs=[dict(category='Access',enabled=True)],storageAccountId='synthetic-storage'),
        dict(logs=[dict(category='Errors',enabled=True)],eventHubAuthorizationRuleId='synthetic-event-rule')]
    add('logging','Required categories span two destinations',c,'contradicted','The union of configured categories covers both requirements; ingestion remains unknown.','LOG')
    c=logs();c['required_categories']=['Errors'];c['diagnosticSettings'][0]['logs']=[dict(category='Metrics',enabled=True)]
    add('logging','Other category does not satisfy Errors requirement',c,'supported','Errors is missing from configured collection, although another category is enabled.','LOG')
    c=logs();c['diagnosticSettings'][0]['workspaceId']=False
    add('logging','Boolean destination is malformed evidence',c,'insufficient_evidence','A destination identifier must be a nonempty string, not a boolean.','V2_SCOPE')
    c=logs();c['required_categories']=[]
    add('logging','Empty requirements cannot prove coverage',c,'insufficient_evidence','No collection requirement is specified; do not infer compliance vacuously.','V2_SCOPE')
    c=logs();c['diagnosticSettings'][0]['logs']=[];c['diagnosticSettings'][0]['metrics']=[dict(category='AllMetrics',enabled=True)]
    add('logging','Metrics do not satisfy resource-log requirements',c,'supported','Enabled metrics do not supply the required Access and Errors resource-log categories.','LOG')
    add('storage','Conflicting minimum-version evidence',dict(minimumTlsVersion='TLS1_2'),'insufficient_evidence','Explicit unresolved same-snapshot evidence conflict prevents a conclusion.','V2_SCOPE',
        evidence_conflicts=['Same-snapshot export A says TLS1_1; export B says TLS1_2.'])
    c=logs();c['diagnosticSettings']=[];c['diagnostic_logging']='enabled'
    add('logging','Enabled declaration conflicts with empty settings',c,'insufficient_evidence','The declaration and supplied diagnostic settings disagree.','V2_SCOPE')
    target=HERE/'data'
    for name,values in [('cases.jsonl',cases),('references.jsonl',references)]:
        with (target/name).open('x') as out:
            for value in values:out.write(json.dumps(value)+'\n')
    paths=[target/'cases.jsonl',target/'references.jsonl',HERE/'PROTOCOL.md',Path(__file__),EXTENSION/'v2/technical.py',EXTENSION/'v2/README.md']
    paths += [EXTENSION/'stage4/sources'/name for name in ['NSG.html','PATH.html','TLS_CONFIG.html','LOG.html']]
    frozen=dict(created_utc=datetime.now(timezone.utc).isoformat(),cases=18,implementation_executed=False,
        files={str(p.relative_to(EXTENSION)):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
        note='New inputs, not an independent evaluator or population sample. Expectations were authored before running these cases.')
    with (target/'freeze.json').open('x') as out:json.dump(frozen,out,indent=2);out.write('\n')
    print('18 cases and expectations frozen; checker not imported or executed')


if __name__=='__main__':prepare()
