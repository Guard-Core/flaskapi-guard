from flask import Flask
from guard_core.models import SecurityConfig
from guard_core.sync.handlers.cloud_handler import cloud_handler_for
from guard_core.sync.protocols.request_protocol import SyncGuardRequest
from guard_core.sync.testing import OfflineCloudIpStore, offline_data_settings

from flaskapi_guard.extension import FlaskAPIGuard

INSIDE = "203.0.113.7"
OUTSIDE = "198.51.100.9"


def _app_that_blocks_cloud_providers() -> Flask:
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        **offline_data_settings(),
        enable_penetration_detection=False,
        block_cloud_providers=frozenset({"AWS", "GCP", "Azure"}),
    )
    config.cloud_ip_store = OfflineCloudIpStore([f"{INSIDE}/32"])
    cloud_handler_for(config, bind=True)
    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    cloud_handler_for(config).refresh()
    return app


def test_a_client_inside_the_cloud_ranges_is_blocked_unpatched() -> None:
    app = _app_that_blocks_cloud_providers()

    with app.test_client() as client:
        response = client.get("/", environ_base={"REMOTE_ADDR": INSIDE})

    assert response.status_code == 403


def test_a_client_outside_the_cloud_ranges_is_allowed() -> None:
    app = _app_that_blocks_cloud_providers()

    with app.test_client() as client:
        response = client.get("/", environ_base={"REMOTE_ADDR": OUTSIDE})

    assert response.status_code == 200
