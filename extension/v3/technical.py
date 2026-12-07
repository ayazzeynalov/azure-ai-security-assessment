from datetime import date
import ipaddress
import re

from stage4_checks import matches

ACTIONS = {
    'collect_evidence': 'Obtain the missing configuration, scope and snapshot evidence.',
    'review_sources': 'If access is required, agree permitted sources with the owner before restricting access.',
    'keep_block': 'Preserve the blocking policy; review redundant allows separately.',
    'review_tls': 'If this policy still applies, check clients before requiring minimum TLS1_2.',
    'review_logging': 'Confirm the required categories and destination before enabling missing collection.',
    'confirm_context': 'Confirm exposure and business impact with the resource owner.',
}
ASSOCIATIONS = {'NIC only; no subnet/admin rules': 1, 'subnet and NIC; no admin rules': 2}
SELECTORS = ['sourceAddressPrefix', 'destinationAddressPrefix', 'sourcePortRange', 'destinationPortRange']


def required(condition, reason):
    if not condition:
        raise ValueError(reason)


def ipv4(value, network=False):
    try:
        return (ipaddress.ip_network(value, strict=False) if network else ipaddress.ip_address(value)).version == 4
    except (ValueError, TypeError):
        return False


def rule_valid(rule):
    required(isinstance(rule, dict), 'Invalid rule')
    required(rule.get('direction') in {'Inbound', 'Outbound'}, 'Unknown direction')
    required(rule.get('access') in {'Allow', 'Deny'}, 'Unknown access')
    required(rule.get('protocol') in {'Tcp', 'Udp', '*', 'Any'}, 'Unsupported protocol')
    required(type(rule.get('priority')) is int and 100 <= rule['priority'] <= 4096, 'Invalid priority')
    for field in SELECTORS:
        plural = field + ('es' if field.endswith('Prefix') else 's')
        required((field in rule) != (plural in rule), 'Missing or conflicting selectors')
        values = rule[plural] if plural in rule else [rule[field]]
        required(isinstance(values, list) and bool(values), 'Missing selectors')
        for value in values:
            required(isinstance(value, str) and bool(value), 'Invalid selector')
            if value in {'*', 'Any'}:
                continue
            if field.endswith('Prefix'):
                required(ipv4(value, True), 'Unsupported address')
            else:
                bounds = value.split('-')
                required(len(bounds) in {1, 2} and all(x.isdigit() for x in bounds), 'Invalid port')
                required(0 <= int(bounds[0]) <= int(bounds[-1]) <= 65535, 'Invalid port')


def defaults_valid(rules):
    required(isinstance(rules, list) and all(isinstance(x, dict) and x.get('direction') in {'Inbound','Outbound'} for x in rules), 'Missing default rules')
    rules = [x for x in rules if x['direction'] == 'Inbound']
    required(len(rules) == 3, 'Missing default rules')
    expected = {65000: ('Allow', 'VirtualNetwork', 'VirtualNetwork'),
                65001: ('Allow', 'AzureLoadBalancer', '*'), 65500: ('Deny', '*', '*')}
    seen = set()
    for rule in rules:
        required(isinstance(rule, dict), 'Invalid default rules')
        priority = rule.get('priority')
        required(type(priority) is int and priority in expected and priority not in seen, 'Invalid default rules')
        access, source, destination = expected[priority]
        required(all(rule.get(k) == v for k,v in dict(direction='Inbound', access=access, protocol='*',
            sourceAddressPrefix=source, destinationAddressPrefix=destination,
            sourcePortRange='*', destinationPortRange='*').items()), 'Unsupported default rules')
        seen.add(priority)


def nsg_check(config, facts):
    association = config.get('association')
    required(isinstance(association, str) and association in ASSOCIATIONS, 'Unknown associations or admin scope')
    required(not config.get('securityAdminRules'), 'Unsupported admin rules')
    required(not ('layers' in config and any(key in config for key in ['securityRules','defaultSecurityRules'])), 'Conflicting policy representations')
    layers = config.get('layers', [config])
    required(isinstance(layers, list) and len(layers) == ASSOCIATIONS[association], 'Missing associated layers')
    flow = config.get('flow')
    required(isinstance(flow, dict), 'Missing flow')
    for key in ['source', 'destination']:
        required(isinstance(flow.get(key), str) and ipv4(flow[key]), 'Invalid flow address')
    for key in ['source_port', 'destination_port']:
        required(type(flow.get(key)) is int and 0 <= flow[key] <= 65535, 'Invalid flow port')
    required(flow.get('protocol') == 'Tcp', 'Missing or unsupported flow protocol')
    decisions = []
    for index, layer in enumerate(layers):
        required(isinstance(layer, dict), 'Missing layer export')
        required(not layer.get('securityAdminRules') and 'properties' not in layer, 'Unsupported layer export')
        defaults_valid(layer.get('defaultSecurityRules'))
        rules = layer.get('securityRules')
        required(isinstance(rules, list), 'Missing custom rules')
        for rule in rules:
            rule_valid(rule)
        priorities = [rule['priority'] for rule in rules if rule['direction'] == 'Inbound']
        required(len(priorities) == len(set(priorities)), 'Duplicate priorities')
        match = next((rule for rule in sorted(rules, key=lambda x:x['priority']) if matches(rule, flow)), None)
        required(match is not None, 'Default-rule membership unresolved')
        decisions.append(match['access'] == 'Allow')
        facts.append((f'Layer {index+1}: matching TCP rule {match["priority"]} is {match["access"]}.',
                      f'configuration.layers[{index}].securityRules' if 'layers' in config else 'configuration.securityRules'))
    return all(decisions)


def tls_check(config, facts):
    value = config.get('minimumTlsVersion')
    required(isinstance(value, str) and value in {'TLS1_0', 'TLS1_1', 'TLS1_2'}, 'Missing or unsupported minimum TLS')
    snapshot = config.get('snapshot_date')
    if snapshot is not None:
        required(isinstance(snapshot, str), 'Invalid snapshot date')
        try:
            date.fromisoformat(snapshot)
        except ValueError:
            raise ValueError('Invalid snapshot date') from None
    facts.append((f'Supplied minimum TLS is {value}; snapshot: {snapshot or "undated"}.', 'configuration.minimumTlsVersion'))
    return value != 'TLS1_2'


def logging_check(config, facts):
    settings = config.get('diagnosticSettings')
    required(isinstance(settings, list), 'Missing diagnostic settings')
    enabled, categories = set(), set()
    for setting in settings:
        required(isinstance(setting, dict) and isinstance(setting.get('logs'), list), 'Missing log selectors')
        required(not any(key in setting for key in ['marketplacePartnerId', 'categoryGroup']), 'Unsupported destination or group')
        destinations = [setting[key] for key in ['workspaceId', 'storageAccountId', 'eventHubAuthorizationRuleId'] if key in setting]
        required(bool(destinations), 'Missing destination evidence')
        required(all(isinstance(value, str) and bool(value.strip()) for value in destinations), 'Invalid destination')
        for log in setting['logs']:
            required(isinstance(log, dict) and type(log.get('enabled')) is bool, 'Invalid log selector')
            required(isinstance(log.get('category'), str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', log['category']) and 'categoryGroup' not in log, 'Unknown category')
            categories.add(log['category'])
            if log['enabled'] and destinations:
                enabled.add(log['category'])
    state = config.get('diagnostic_logging')
    required(state is None or state in {'enabled', 'disabled'}, 'Unknown logging declaration')
    required(state is None or (state == 'enabled') == bool(enabled), 'Conflicting logging evidence')
    needed, available = config.get('required_categories'), config.get('available_categories')
    required(isinstance(config.get('resource_type'), str) and bool(config['resource_type']), 'Missing resource type')
    required(all(isinstance(values, list) and bool(values) and all(isinstance(x, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', x) for x in values)
                 for values in [needed, available]), 'Missing category requirements or capabilities')
    required((set(needed) | categories).issubset(available), 'Unsupported categories')
    missing = sorted(set(needed) - enabled)
    facts.append(('Required categories missing configured destinations: ' + (', '.join(missing) or 'none') + '.',
                  'configuration.diagnosticSettings'))
    return bool(missing)


def check_case(case):
    result = dict(result='insufficient_evidence', basis='supplied evidence only', facts=[], reasons=[], eligible_actions=['collect_evidence'])
    facts = []
    try:
        required(isinstance(case, dict), 'Invalid case')
        evidence = case.get('evidence_refs')
        required(isinstance(evidence, list) and bool(evidence) and all(isinstance(x, str) and re.fullmatch(r'[A-Za-z0-9_.:-]{1,100}', x) for x in evidence), 'Missing evidence IDs')
        config = case.get('configuration')
        required(isinstance(config, dict) and bool(config), 'Missing configuration')
        required('properties' not in config, 'Unsupported nested export')
        required('complete' not in config or config['complete'] is True, 'Incomplete or invalid export declaration')
        required(not case.get('evidence_conflicts'), 'Conflicting evidence')
        family = case.get('family_id')
        checks = {'nsg': nsg_check, 'storage': tls_check, 'logging': logging_check}
        required(isinstance(family, str) and family in checks, 'Unsupported control')
        outcome = checks[family](config, facts)
        result['result'] = 'supported' if outcome else 'contradicted'
        if outcome:
            actions = {'nsg':'review_sources', 'storage':'review_tls', 'logging':'review_logging'}
            result['eligible_actions'] = [actions[family], 'confirm_context']
        elif family == 'nsg':
            result['eligible_actions'] = ['keep_block']
        else:
            result['eligible_actions'] = []
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        result['reasons'] = [str(error) if isinstance(error, ValueError) else 'Malformed evidence']
    result['facts'] = [dict(id=f'F{i}', text=text, path=path, evidence_ids=list(case['evidence_refs'])) for i,(text,path) in enumerate(facts,1)]
    family = case.get('family_id') if isinstance(case, dict) else None
    if not isinstance(family, str):
        family = None
    result['scope'] = {'nsg':'Selected TCP flow through supplied policy; no reachability claim.',
                       'storage':'Supplied minimum-version property; no handshake or current-state claim.',
                       'logging':'Required categories in supplied diagnostic settings; no ingestion claim.'}.get(family, 'Unsupported evidence scope.')
    return result
