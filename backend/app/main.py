import math
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .config import Settings, get_settings
from .models import Query, Response
from .service import investigate

app = FastAPI(title='Splunk FortiGate Assistant', version=__version__, docs_url='/api/docs', openapi_url='/api/openapi.json')
_calls: dict[str, deque] = defaultdict(deque)
_lock = threading.Lock()
_capacity = threading.BoundedSemaphore(4)


def _subject(request: Request, settings: Settings) -> str:
    if settings.trusted_user_header and request.headers.get(settings.trusted_user_header):
        return 'user:' + request.headers[settings.trusted_user_header]
    return 'ip:' + (request.client.host if request.client else 'unknown')


def _rate_limit(subject: str, limit: int) -> None:
    now = time.monotonic()
    with _lock:
        calls = _calls[subject]
        while calls and now - calls[0] > 600:
            calls.popleft()
        if len(calls) >= limit:
            wait = max(1, math.ceil(600 - (now - calls[0])))
            raise HTTPException(429, f'Search limit reached. Try again in {math.ceil(wait / 60)} minute(s).',
                                headers={'Retry-After': str(wait)})
        calls.append(now)


@app.get('/api/health')
def health():
    return {'status': 'ok'}


@app.get('/api/config')
def public_config(settings: Settings = Depends(get_settings)):
    """Non-secret settings the UI needs."""
    return {'mode': settings.splunk_mode, 'llm': settings.llm_enabled, 'timezone': settings.timezone,
            'calendar': settings.calendar, 'max_rows': settings.max_rows, 'max_days': settings.max_days,
            'rate_limit': settings.rate_limit_per_10_minutes,
            'exclusion': {'available': bool(settings.excluded), 'label': settings.excluded_sources_label}}


@app.post('/api/query', response_model=Response)
def query(payload: Query, request: Request, settings: Settings = Depends(get_settings)):
    _rate_limit(_subject(request, settings), settings.rate_limit_per_10_minutes)
    if not _capacity.acquire(blocking=False):
        raise HTTPException(429, 'The assistant is busy. Try again shortly.')
    try:
        return investigate(settings, payload)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    finally:
        _capacity.release()


_static = Path(__file__).resolve().parent.parent / 'static'
if _static.is_dir():
    app.mount('/assets', StaticFiles(directory=_static / 'assets'), name='assets')

    @app.get('/{path:path}', include_in_schema=False)
    def spa(path: str):
        candidate = (_static / path).resolve()
        if path and candidate.is_file() and _static in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(_static / 'index.html')
