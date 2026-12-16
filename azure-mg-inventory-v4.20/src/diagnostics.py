import json
import sys
import traceback
from datetime import datetime, timezone

class AzureError(RuntimeError):
    def __init__(self, message, **details):
        super().__init__(message)
        self.details = details

def diagnostic(operation, exc, args=()):
    message = str(exc)
    lower = message.lower()
    hint = ('Check read permissions at the requested scope; do not elevate automatically.' if any(x in lower for x in ('authorizationfailed','forbidden','403','denied')) else 'Check Azure CLI syntax/version and scope; retry only after reviewing the failure.')
    if any(x in lower for x in ('proxy','tunnel connection failed','502 bad','504 gateway')): hint='Check corporate proxy/VPN connectivity and retry Azure CLI directly; do not bypass the approved network path.'
    return dict(operation=operation,error=message,exception=type(exc).__name__,arguments=list(args),timestamp=datetime.now(timezone.utc).isoformat(),hint=hint,traceback=traceback.format_exception(type(exc),exc,exc.__traceback__),**getattr(exc,'details',{}))

def emit(record):
    print('[ERROR] '+str(record.get('operation'))+' | '+str(record.get('exception'))+'\n'+str(record.get('error'))+'\nHint: '+str(record.get('hint'))+'\nCommand: '+str(record.get('command','(local operation)')),file=sys.stderr,flush=True)
