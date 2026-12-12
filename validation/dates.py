import re
from datetime import datetime,timezone

def utc_date(value):
    """Normalize official UTC-without-offset timestamps and preserve fractional precision."""
    if value is None:return None
    if not isinstance(value,str):raise ValueError('Timestamp must be an ISO-8601 string')
    parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
    if len(value)==10:return value+'T00:00:00Z'
    if value.endswith('Z'):return value
    if parsed.tzinfo is None:return value+'Z'
    fraction=re.search(r'\.([0-9]+)',value)
    result=parsed.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')
    return result+('.'+fraction.group(1) if fraction else '')+'Z'
