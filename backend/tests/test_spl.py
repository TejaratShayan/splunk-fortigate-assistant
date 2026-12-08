"""Synthetic values only (RFC 5737 documentation addresses)."""
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from app.config import Settings
from app.models import Query
from app.spl import GuardError, VIEWS, base_spl, compile_spl, count_spl, guard, resolve_window, traffic_status


@pytest.fixture
def settings():
    return Settings(_env_file=None, fortigate_search='index=fw sourcetype=fortigate_traffic', excluded_sources='192.0.2.250, 192.0.2.251')


@pytest.mark.parametrize('changes', [
    {'source_ip': '192.0.2.1" | collect index=x'}, {'firewall': 'x" OR index=*'}, {'policy_id': -1},
    {'port': 70000}, {'source_interface': 'lan" | delete'}, {'unexpected': 1},
])
def test_filters_reject_injection(changes):
    with pytest.raises(ValidationError):
        Query.model_validate({'destination_ip': '198.51.100.20', **changes})


def test_scope_is_required():
    with pytest.raises(ValidationError):
        Query()
    with pytest.raises(ValidationError):
        Query(destination_ip='198.51.100.20', period='custom')
    assert Query(source_interface='lan').source_interface == 'lan'


@pytest.mark.parametrize('view', VIEWS)
def test_every_view_is_scoped_and_read_only(view, settings):
    query = Query(source_ip='192.0.2.10', destination_ip='198.51.100.20', policy_id=22, firewall='FGT-EDGE-01',
                  port=443, blocked_only=True, exclude_sources=True)
    spl = compile_spl(query, view, settings)
    assert spl.startswith('search index=fw sourcetype=fortigate_traffic type=traffic ')
    for term in ('srcip="192.0.2.10"', 'dstip="198.51.100.20"', 'policyid=22', 'dstport=443',
                 '(devid="FGT-EDGE-01" OR devname="FGT-EDGE-01")', 'action IN (blocked,deny,denied,drop)',
                 'NOT srcip IN ("192.0.2.250","192.0.2.251")'):
        assert term in spl
    assert 'earliest' not in spl and 'latest' not in spl
    assert f'sort {settings.max_rows}' in spl


def test_usage_counts_distinct_values_on_raw_fields(settings):
    spl = compile_spl(Query(policy_id=22), 'usage', settings)
    assert 'dc(srcip) AS distinct_sources' in spl and 'srcip=coalesce' not in spl
    assert 'by firewall vd policy_id' in spl and spl.endswith('sort 200 - log_count')


def test_summary_views_compute_totals_before_the_row_cap(settings):
    for view in ('policies', 'actions', 'timeline', 'usage'):
        spl = compile_spl(Query(policy_id=1), view, settings)
        assert spl.index('eventstats count AS total_rows') < spl.index('| sort 200')
    assert count_spl(Query(policy_id=1), settings) == base_spl(Query(policy_id=1), settings) + ' | stats count AS total'


@pytest.mark.parametrize('spl', [
    'search index=x | collect index=y', 'search index=x | outputlookup a.csv', 'search index=x earliest=-1y',
    'search index=x [search index=y]', 'search `macro`', 'search index=x | rest /services', '| makeresults',
])
def test_guard_blocks_writes_and_scope_changes(spl):
    with pytest.raises(GuardError):
        guard(spl)


def test_guard_ignores_quoted_text():
    assert guard('search index=x policyname="a | collect [x] earliest=1"')


def test_configured_search_cannot_carry_a_pipeline():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, fortigate_search='index=fw | delete')
    with pytest.raises(GuardError):
        compile_spl(Query(policy_id=1), 'events', Settings(_env_file=None, fortigate_search='index=fw earliest=-10y'))


def test_bad_exclusion_values_are_refused():
    settings = Settings(_env_file=None, excluded_sources='192.0.2.1") OR (x')
    with pytest.raises(GuardError):
        base_spl(Query(policy_id=1, exclude_sources=True), settings)


def test_today_follows_the_configured_timezone():
    now = datetime(2026, 1, 10, 10, tzinfo=UTC)
    settings = Settings(_env_file=None, timezone='Asia/Tehran')
    assert resolve_window(Query(policy_id=1), settings, now=now) == ('2026-01-09T20:30:00Z', '2026-01-10T10:00:00Z')


def test_custom_range_is_bounded():
    settings = Settings(_env_file=None, max_days=7)
    with pytest.raises(ValueError):
        resolve_window(Query(policy_id=1, period='custom', start='2026-01-01T00:00:00Z', end='2026-01-20T00:00:00Z'), settings,
                       now=datetime(2026, 2, 1, tzinfo=UTC))


@pytest.mark.parametrize(('original', 'normalized', 'expected'), [
    ('close', 'teardown', 'Session ended normally'), ('client-rst', 'teardown', 'Reset by client'),
    ('deny', 'blocked', 'Blocked'), ('(missing)', ['teardown'], 'Session ended - reason not recorded'),
    ('(missing)', ['allowed', 'blocked'], 'Status unavailable'),
])
def test_traffic_status_never_invents_success(original, normalized, expected):
    assert traffic_status(original, normalized) == expected
