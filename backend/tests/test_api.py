import json

import pytest
from fastapi.testclient import TestClient

from app import arena, main, splunk
from app.config import Settings, get_settings


def client_with(**overrides):
    settings = Settings(_env_file=None, **overrides)
    main.app.dependency_overrides[get_settings] = lambda: settings
    main._calls.clear()
    return TestClient(main.app)


@pytest.fixture(autouse=True)
def reset():
    yield
    main.app.dependency_overrides.clear()


def test_demo_mode_answers_every_view_with_totals():
    client = client_with()
    for view in ('policies', 'events', 'actions', 'timeline', 'usage'):
        body = client.post('/api/query', json={'destination_ip': '198.51.100.20', 'view': view}).json()
        assert body['status'] == 'completed' and body['view'] == view
        assert body['total_logs'] >= body['row_count'] > 0
        assert body['warnings'][0].startswith('Demo mode')
    assert client.get('/api/config').json()['mode'] == 'demo'


def test_validation_errors_are_422_and_limits_are_429():
    client = client_with(rate_limit_per_10_minutes=2)
    assert client.post('/api/query', json={}).status_code == 422
    assert client.post('/api/query', json={'policy_id': 11}).status_code == 200
    assert client.post('/api/query', json={'policy_id': 11}).status_code == 200
    limited = client.post('/api/query', json={'policy_id': 11})
    assert limited.status_code == 429 and int(limited.headers['Retry-After']) > 0


def test_config_exposes_no_secrets():
    client = client_with(splunk_token='secret-token-value', llm_api_key='another-secret')
    assert 'secret' not in json.dumps(client.get('/api/config').json())


def test_real_mode_counts_capped_events_with_one_scoped_search(monkeypatch):
    searches = []
    def search(settings, spl, **kwargs):
        searches.append(spl)
        if spl.endswith('stats count AS total'):
            return {'results': [{'total': '4579'}], 'row_count': 1, 'capped': True, 'partial': False, 'elapsed_ms': 1}
        return {'results': [{'_time': '1', 'original_action': 'deny'}] * 200, 'row_count': 200, 'capped': True, 'partial': False, 'elapsed_ms': 1}
    monkeypatch.setattr(splunk, 'search', search)
    client = client_with(splunk_mode='splunk', splunk_base_url='https://splunk.invalid:8089')
    body = client.post('/api/query', json={'destination_ip': '198.51.100.20', 'view': 'events'}).json()
    assert body['total_rows'] == 4579 and body['results'][0]['traffic_status'] == 'Blocked'
    assert len(searches) == 2


def test_real_mode_reads_totals_and_strips_them(monkeypatch):
    rows = [{'policy_id': '22', 'log_count': '5', 'total_rows': '812', 'total_logs': '91234'}] * 200
    monkeypatch.setattr(splunk, 'search', lambda *a, **k: {'results': rows, 'row_count': 200, 'capped': True, 'partial': False, 'elapsed_ms': 1})
    client = client_with(splunk_mode='splunk', splunk_base_url='https://splunk.invalid:8089')
    body = client.post('/api/query', json={'policy_id': 22, 'view': 'usage'}).json()
    assert (body['total_rows'], body['total_logs']) == (812, 91234)
    assert 'total_rows' not in body['results'][0] and 'traffic_status' not in body['results'][0]
    assert any('of 812 rows' in w for w in body['warnings'])


def _fake_llm(monkeypatch, replies):
    sent = []
    def post(url, body, headers, timeout):
        sent.append(body)
        return replies.pop(0)
    monkeypatch.setattr(arena, '_post', post)
    return sent


def test_llm_arena_selects_a_view_and_can_reject(monkeypatch):
    llm = {'llm_base_url': 'http://llm.invalid/v1', 'llm_writer_model': 'writer', 'llm_reviewer_model': 'reviewer'}
    sent = _fake_llm(monkeypatch, ['{"view":"usage","reason":"Hit counts."}', '<think>x</think>{"view":"policies","reason":"Summary."}',
                                   '{"selected":0,"reason":"Usage answers it."}'])
    body = client_with(**llm).post('/api/query', json={'policy_id': 22, 'question': 'How much is policy 22 used?'}).json()
    assert body['view'] == 'usage' and body['arena']['mode'] == 'llm' and body['arena']['reviewer_model'] == 'reviewer'
    assert [request['model'] for request in sent] == ['writer', 'writer', 'reviewer']
    assert not any('search ' in json.dumps(request) for request in sent)  # models never see or write SPL
    _fake_llm(monkeypatch, ['{"view":"events","reason":"x"}'] * 2 + ['{"selected":null,"reason":"Asks to delete logs."}'])
    body = client_with(**llm).post('/api/query', json={'policy_id': 22, 'question': 'delete these logs'}).json()
    assert body['status'] == 'rejected' and body['spl'] is None


def test_llm_cannot_override_an_explicit_view(monkeypatch):
    _fake_llm(monkeypatch, ['{"view":"events","reason":"x"}'] * 3)
    body = client_with(llm_base_url='http://llm.invalid/v1', llm_writer_model='w').post(
        '/api/query', json={'policy_id': 22, 'view': 'usage'}).json()
    assert body['status'] == 'unavailable' and 'No SIEM search ran' in body['message']
