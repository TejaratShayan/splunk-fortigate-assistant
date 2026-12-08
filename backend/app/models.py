from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, model_validator

View = Literal['policies', 'events', 'actions', 'timeline', 'usage']
Period = Literal['today', 'hour', 'day', 'week', 'custom']
InterfaceName = Annotated[str, Field(max_length=64, pattern=r'^[A-Za-z0-9_.:/@ &-]*$')]


class Query(BaseModel):
    """Structured filters define the scope. The question is untrusted text and never reaches the SIEM."""
    model_config = ConfigDict(extra='forbid')
    question: str = Field(default='', max_length=1200)
    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None
    source_interface: InterfaceName = ''
    destination_interface: InterfaceName = ''
    nat: Literal['any', 'snat', 'dnat', 'snat+dnat', 'noop'] = 'any'
    translated_source_ip: IPvAnyAddress | None = None
    translated_destination_ip: IPvAnyAddress | None = None
    policy_id: int | None = Field(default=None, ge=0, le=4294967295, strict=True)
    firewall: str = Field(default='', max_length=128, pattern=r'^[A-Za-z0-9_.:@-]*$')
    port: int | None = Field(default=None, ge=1, le=65535, strict=True)
    period: Period = 'today'
    start: datetime | None = None
    end: datetime | None = None
    blocked_only: bool = False
    exclude_sources: bool = False
    view: Literal['auto', 'policies', 'events', 'actions', 'timeline', 'usage'] = 'auto'

    @model_validator(mode='after')
    def scope(self):
        if (all(value is None for value in (self.source_ip, self.destination_ip, self.translated_source_ip,
                                            self.translated_destination_ip, self.policy_id))
                and not (self.source_interface.strip() or self.destination_interface.strip())):
            raise ValueError('Provide an IP, translated IP, interface or policy ID.')
        if self.period == 'custom':
            if not self.start or not self.end or self.start.utcoffset() is None or self.end.utcoffset() is None:
                raise ValueError('A custom range needs timezone-aware start and end.')
        elif self.start is not None or self.end is not None:
            raise ValueError('Explicit start/end require period=custom.')
        return self


class Candidate(BaseModel):
    model_config = ConfigDict(extra='forbid')
    view: View
    reason: str = Field(min_length=1, max_length=500)


class Judgment(BaseModel):
    model_config = ConfigDict(extra='forbid')
    selected: Annotated[int, Field(strict=True, ge=0, le=1)] | None
    reason: str = Field(min_length=1, max_length=500)


class Arena(BaseModel):
    mode: Literal['llm', 'manual'] = 'manual'
    writer_model: str | None = None
    reviewer_model: str | None = None
    candidates: list[Candidate] = Field(default_factory=list)
    selected: int | None = None
    reason: str = ''


class Response(BaseModel):
    status: Literal['completed', 'rejected', 'unavailable']
    message: str
    view: View | None = None
    arena: Arena
    earliest: str
    latest: str
    timezone: str
    spl: str | None = None
    results: list[dict] = Field(default_factory=list)
    row_count: int = 0
    total_rows: int | None = None
    total_logs: int | None = None
    capped: bool = False
    partial: bool = False
    warnings: list[str] = Field(default_factory=list)
    elapsed_ms: int | None = None
