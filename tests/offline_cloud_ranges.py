from typing import Any, cast

from guard_core.models import SecurityConfig
from guard_core.sync.handlers.cloud_handler import cloud_handler_for
from guard_core.sync.protocols.request_protocol import SyncGuardRequest
from guard_core.sync.testing import offline_data_settings


def load_offline_cloud_ranges(config: SecurityConfig[SyncGuardRequest]) -> None:
    """Without Redis the cloud ranges load on demand, in the background of the first
    request, and that request is inside the first-fetch grace only. A test that must
    not depend on the grace reads the offline snapshot of every provider once, after
    the app started: a route can block a provider the config does not."""
    cast(Any, config).cloud_ip_store = offline_data_settings()["cloud_ip_store"]
    cloud_handler_for(config, bind=True).refresh()
