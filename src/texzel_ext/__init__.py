"""The Texzel Extension SDK (Apache-2.0). Build, test, sign and publish extensions for a Texzel server.

The public names are exactly the ones in `__all__`. A test (tests/test_ext_sdk.py) keeps the list fixed.
"""

from .errors import Changed, NeedsSignIn, RateLimited, Refused, StateFull, TryAgain
from .ext import CalendarSource, Extension, TaskConnector
from .models import CalendarEntry, CalendarEvent, Decision, Health, Item, Items, Option
from .schedules import More
from .webhooks import Webhook

__version__ = "0.7.0"
__all__ = [
    "CalendarEntry", "CalendarEvent", "CalendarSource", "Changed", "Decision", "Extension", "Health", "Item", "Items", "More", "NeedsSignIn", "Option",
    "RateLimited", "Refused", "StateFull", "TaskConnector", "TryAgain", "Webhook",
]

def schemas_dir():
    """The folder with the schemas that the SDK ships (the server serves the same files)."""
    from pathlib import Path
    return Path(__file__).parent / "schemas"
