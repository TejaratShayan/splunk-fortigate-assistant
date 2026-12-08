from . import arena as arena_module
from . import demo, splunk
from .config import Settings
from .models import Arena, Query, Response
from .spl import GuardError, compile_spl, count_spl, nat_status, resolve_window, traffic_status

TOTAL_KEYS = ('total_rows', 'total_logs')


def _int(value) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def investigate(settings: Settings, query: Query) -> Response:
    earliest, latest = resolve_window(query, settings)
    common = {'earliest': earliest, 'latest': latest, 'timezone': settings.timezone}
    try:
        arena, view = arena_module.choose(settings, query)
    except arena_module.ArenaError as exc:
        return Response(status='unavailable', message=f'{exc} No SIEM search ran.', arena=Arena(mode='llm'), **common)
    if view is None:
        return Response(status='rejected', message='The reviewer rejected both report plans. Refine the question or choose a view.',
                        arena=arena, **common)
    try:
        spl = compile_spl(query, view, settings)
    except GuardError as exc:
        return Response(status='rejected', message=str(exc), arena=arena, view=view, **common)
    warnings = ['Counts are log events, not connections or successful logins.',
                'Policy IDs are scoped by firewall and VDOM. Missing fields stay unknown.']
    total_rows = total_logs = None
    if settings.splunk_mode == 'demo':
        result = demo.search(query, view, earliest=earliest, latest=latest, max_rows=settings.max_rows, excluded=settings.excluded)
        total_rows, total_logs = result['total_rows'], result['total_logs']
        warnings.insert(0, 'Demo mode: synthetic data, not a real network.')
    else:
        try:
            result = splunk.search(settings, spl, earliest=earliest, latest=latest, max_rows=settings.max_rows)
        except splunk.SplunkError as exc:
            return Response(status='unavailable', message=str(exc), arena=arena, view=view, spl=spl, **common)
        first = result['results'][0] if result['results'] else {}
        total_rows, total_logs = _int(first.get('total_rows')), _int(first.get('total_logs'))
        if view == 'events':
            total_rows = total_logs = None if result['capped'] else result['row_count']
            if result['capped']:
                try:  # a separate, cheap count; its failure never hides the events
                    counted = splunk.search(settings, count_spl(query, settings), earliest=earliest, latest=latest, max_rows=1)
                    total_rows = total_logs = _int(counted['results'][0]['total'])
                except (splunk.SplunkError, LookupError, KeyError):
                    warnings.append('The total number of matching events could not be counted.')
    if result['capped']:
        shown = f' of {total_rows:,}' if total_rows is not None else ''
        warnings.append(f'Showing the first {settings.max_rows}{shown} rows. Narrow the filters; this is not a complete export.')
    if result['partial']:
        warnings.append('The SIEM reported warnings; results may be incomplete.')
    rows = [{k: v for k, v in row.items() if k not in TOTAL_KEYS} for row in result['results']]
    if view != 'usage':
        rows = [{'traffic_status': traffic_status(row.get('original_action'), row.get('actions', row.get('action'))),
                 'nat_status': nat_status(row.get('trandisp')), **row} for row in rows]
    return Response(status='completed', message='Read-only search completed.', view=view, arena=arena, spl=spl,
                    results=rows, row_count=len(rows), total_rows=total_rows, total_logs=total_logs,
                    capped=result['capped'], partial=result['partial'], warnings=warnings,
                    elapsed_ms=result['elapsed_ms'], **common)
