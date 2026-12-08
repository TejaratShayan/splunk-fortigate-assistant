"""Deterministic, read-only SPL. Models choose a view name; they never write SPL."""
import re
from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo

from .config import Settings
from .models import Query

VIEWS = ('policies', 'events', 'actions', 'timeline', 'usage')
BLOCKED_ACTIONS = ('blocked', 'deny', 'denied', 'drop')
NETWORK_KEYS = 'srcintf dstintf trandisp transip tranip'

# Commands that write, call out, or run code. Checked on every pipeline segment as a last line of defence.
FORBIDDEN = {
    'outputlookup', 'outputcsv', 'outputtext', 'collect', 'mcollect', 'meventcollect', 'tscollect', 'delete',
    'sendemail', 'sendalert', 'script', 'run', 'runshellscript', 'dbxquery', 'dbxoutput', 'rest', 'savedsearch',
    'map', 'fit', 'apply', 'deletemodel', 'crawl', 'input', 'audit', 'sethealth', 'loadjob', 'sendresults',
    'summaryindex', 'webhook', 'ldapsearch', 'ldapfetch', 'ldapgroup', 'ldapfilter',
}


class GuardError(ValueError):
    pass


def resolve_window(query: Query, settings: Settings, *, now: datetime | None = None) -> tuple[str, str]:
    """Explicit UTC boundaries; start inclusive, end exclusive."""
    zone = ZoneInfo(settings.timezone)
    now = (now or datetime.now(UTC)).astimezone(UTC)
    if query.period == 'custom':
        start, end = query.start.astimezone(UTC), query.end.astimezone(UTC)
        if start >= end:
            raise ValueError('The end must be after the start.')
        if end - start > timedelta(days=settings.max_days):
            raise ValueError(f'The interval is limited to {settings.max_days} days.')
        if start > now:
            raise ValueError('The start is in the future.')
        end = min(end, now)
    elif query.period == 'today':
        local = now.astimezone(zone)
        start, end = local.replace(hour=0, minute=0, second=0, microsecond=0).astimezone(UTC), now
    else:
        start, end = now - {'hour': timedelta(hours=1), 'day': timedelta(days=1), 'week': timedelta(days=7)}[query.period], now
    return start.strftime('%Y-%m-%dT%H:%M:%SZ'), end.strftime('%Y-%m-%dT%H:%M:%SZ')


def base_spl(query: Query, settings: Settings) -> str:
    """Scoped search terms shared by every view. All values are validated by the Query model."""
    terms = ['search', settings.fortigate_search, 'type=traffic']
    for field, value in (('srcip', query.source_ip), ('dstip', query.destination_ip),
                         ('transip', query.translated_source_ip), ('tranip', query.translated_destination_ip)):
        if value is not None:
            terms.append(f'{field}="{value}"')
    for field, value in (('srcintf', query.source_interface), ('dstintf', query.destination_interface)):
        if value:
            terms.append(f'{field}="{value}"')
    if query.nat != 'any':
        terms.append(f'trandisp="{query.nat}"')
    if query.policy_id is not None:
        terms.append(f'policyid={query.policy_id}')
    if query.firewall:
        terms.append(f'(devid="{query.firewall}" OR devname="{query.firewall}")')
    if query.port is not None:
        terms.append(f'dstport={query.port}')
    if query.blocked_only:
        terms.append(f'action IN ({",".join(BLOCKED_ACTIONS)})')
    if query.exclude_sources and settings.excluded:
        terms.append('NOT srcip IN (' + ','.join(f'"{_safe_term(item)}"' for item in settings.excluded) + ')')
    return ' '.join(terms)


def _safe_term(value: str) -> str:
    if not re.fullmatch(r'[0-9A-Fa-f:.*/]+', value):
        raise GuardError(f'Excluded source {value!r} must be an IP, CIDR or wildcard.')
    return value


def compile_spl(query: Query, view: str, settings: Settings) -> str:
    if view not in VIEWS:
        raise ValueError('Unsupported view.')
    rows = settings.max_rows
    # FortiGate's raw action (close, client-rst, timeout, deny…) is kept separately from the normalized one.
    original = (r'| rex field=_raw "(?:^|\s)action=\x22?(?<original_action>[^\x22\s]+)" '
                r'| eval original_action=coalesce(original_action,"(missing)") ')
    identity = ('| eval firewall=coalesce(devname,devid,host,"(missing)"), vd=coalesce(vd,"(missing)"), '
                'policy_id=coalesce(policyid,"(missing)") ')
    tuple_keys = ('| eval srcip=coalesce(srcip,"(missing)"), dstip=coalesce(dstip,"(missing)"), '
                  'dstport=coalesce(dstport,"(missing)"), action=coalesce(action,"(missing)"), '
                  + ', '.join(f'{key}=coalesce({key},"(missing)")' for key in NETWORK_KEYS.split()) + ' ')
    totals = '| eventstats count AS total_rows sum(log_count) AS total_logs '
    if view == 'events':
        pipeline = (f'| sort {rows} - _time ' + original +
                    '| table _time devname devid vd policyid policyname srcip srcport srcintf dstip dstport dstintf '
                    'trandisp transip transport tranip tranport proto service action original_action user sessionid '
                    'sentbyte rcvdbyte')
    elif view == 'usage':
        blocked = ','.join(f'"{action}"' for action in BLOCKED_ACTIONS)
        pipeline = (identity +
                    '| stats count AS log_count min(_time) AS first_seen max(_time) AS last_seen '
                    f'sum(eval(if(in(action,{blocked}),1,0))) AS blocked_logs '
                    'dc(srcip) AS distinct_sources dc(dstip) AS distinct_destinations dc(dstport) AS distinct_ports '
                    'values(dstport) AS port_list values(policyname) AS policy_name values(action) AS actions '
                    'sum(sentbyte) AS bytes_sent sum(rcvdbyte) AS bytes_received by firewall vd policy_id '
                    '| eval dst_ports=if(mvcount(port_list)>10, mvappend(mvindex(port_list,0,9), "+".(mvcount(port_list)-10)." more"), port_list) '
                    '| fields - port_list ' + totals + f'| sort {rows} - log_count')
    elif view == 'timeline':
        pipeline = (original + identity + tuple_keys +
                    '| bin _time span=1h | stats count AS log_count values(action) AS actions '
                    f'by _time firewall vd policy_id original_action {NETWORK_KEYS} ' + totals + f'| sort {rows} - _time')
    else:
        group = 'firewall vd policy_id action' if view == 'actions' else 'firewall vd policy_id srcip dstip dstport'
        pipeline = (original + identity + tuple_keys +
                    '| stats count AS log_count min(_time) AS first_seen max(_time) AS last_seen '
                    'values(policyname) AS policy_name values(action) AS actions values(user) AS users '
                    f'by {group} original_action {NETWORK_KEYS} ' + totals + f'| sort {rows} - last_seen')
    return guard(base_spl(query, settings) + ' ' + pipeline)


def count_spl(query: Query, settings: Settings) -> str:
    return guard(base_spl(query, settings) + ' | stats count AS total')


def _mask_literals(spl: str) -> str:
    return re.sub(r'"(?:\\.|[^"\\])*"', lambda match: '"' + ' ' * (len(match.group()) - 2) + '"', spl)


def guard(spl: str) -> str:
    """Rejects anything that is not a bounded read: time modifiers, macros, subsearches or write commands."""
    masked = _mask_literals(spl)
    if '`' in masked:
        raise GuardError('Macros are not allowed.')
    if '[' in masked:
        raise GuardError('Subsearches are not allowed.')
    if re.search(r'(?<![\w.])(earliest|latest|_index_earliest|_index_latest)\s*=', masked, re.I):
        raise GuardError('Time bounds are passed separately, never inside SPL.')
    for segment in masked.split('|'):
        match = re.match(r'\s*([A-Za-z_][A-Za-z0-9_]*)', segment)
        if match and match.group(1).lower() in FORBIDDEN:
            raise GuardError(f'Command {match.group(1)!r} is not allowed (read-only).')
    if not masked.lstrip().startswith('search '):
        raise GuardError('A search must start with the configured search terms.')
    return spl


def nat_status(recorded) -> str:
    statuses = {'snat': 'Source NAT (SNAT)', 'dnat': 'Destination NAT (DNAT)',
                'snat+dnat': 'Source and destination NAT', 'noop': 'No translation (recorded noop)'}
    if not recorded or recorded == '(missing)':
        return 'NAT status unavailable'
    return statuses.get(str(recorded).lower(), 'Unrecognized NAT type')


def traffic_status(original, normalized) -> str:
    statuses = {'accept': 'Allowed', 'deny': 'Blocked', 'close': 'Session ended normally', 'timeout': 'Session timed out',
                'client-rst': 'Reset by client', 'server-rst': 'Reset by server', 'ip-conn': 'Connection failed',
                'start': 'Session started', 'dns': 'DNS error'}
    if original and original != '(missing)':
        return statuses.get(str(original).lower(), 'Unrecognized action')
    actions = set(normalized if isinstance(normalized, list) else [normalized])
    if actions == {'teardown'}:
        return 'Session ended - reason not recorded'
    if actions in ({'allowed'}, {'blocked'}):
        return str(next(iter(actions))).capitalize() + ' - original action unavailable'
    return 'Status unavailable'
