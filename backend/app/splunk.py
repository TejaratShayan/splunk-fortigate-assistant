"""Minimal Splunk REST client: one bounded oneshot search, read-only by construction."""
import ssl
import time
from datetime import UTC, datetime

import httpx

from .config import Settings


class SplunkError(RuntimeError):
    pass


def _verify(settings: Settings):
    if not settings.splunk_verify_tls:
        return False
    if settings.splunk_ca_file:
        context = ssl.create_default_context(cafile=settings.splunk_ca_file)
        # Self-signed management certificates often lack a matching host name; the pinned CA is the trust anchor.
        context.check_hostname = False
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        return context
    return True


def _epoch(value: str) -> str:
    return str(int(datetime.strptime(value, '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=UTC).timestamp()))


def search(settings: Settings, spl: str, *, earliest: str, latest: str, max_rows: int) -> dict:
    if not settings.splunk_base_url:
        raise SplunkError('SPLUNK_BASE_URL is not configured.')
    token = settings.splunk_token.get_secret_value() if settings.splunk_token else ''
    auth = None if token else (settings.splunk_username, settings.splunk_password.get_secret_value() if settings.splunk_password else '')
    data = {'search': spl, 'exec_mode': 'oneshot', 'output_mode': 'json', 'count': str(max_rows),
            'earliest_time': _epoch(earliest), 'latest_time': _epoch(latest)}
    started = time.monotonic()
    try:
        with httpx.Client(base_url=settings.splunk_base_url.rstrip('/'), verify=_verify(settings), auth=auth,
                          headers={'Authorization': f'Bearer {token}'} if token else {}, trust_env=False,
                          follow_redirects=False, timeout=httpx.Timeout(settings.splunk_timeout_seconds, connect=5)) as client:
            response = client.post('/services/search/jobs', data=data)
    except httpx.TimeoutException:
        raise SplunkError('The SIEM search timed out; narrow the time range or add filters.') from None
    except httpx.HTTPError:
        raise SplunkError('The SIEM is unreachable.') from None
    if response.status_code >= 400:
        raise SplunkError(f'The SIEM rejected the search (HTTP {response.status_code}).')
    try:
        body = response.json()
    except ValueError:
        raise SplunkError('The SIEM returned an invalid response.') from None
    rows = body.get('results', [])
    messages = [m for m in body.get('messages', []) if isinstance(m, dict)]
    if not isinstance(rows, list) or any(m.get('type') in {'ERROR', 'FATAL'} for m in messages):
        raise SplunkError('The SIEM reported a search error.')
    return {'results': rows, 'row_count': len(rows), 'capped': len(rows) >= max_rows,
            'partial': any(m.get('type') == 'WARN' for m in messages),
            'elapsed_ms': int((time.monotonic() - started) * 1000)}
