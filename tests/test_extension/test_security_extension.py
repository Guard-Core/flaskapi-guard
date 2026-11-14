import logging
import os
import time
from typing import Any, cast
from unittest.mock import MagicMock, Mock, PropertyMock, patch

import pytest
from flask import Flask, Response
from guard_core.exceptions import GuardRedisError
from guard_core.models import SecurityConfig
from guard_core.protocols.geo_ip_protocol import GeoIPHandler
from guard_core.sync.detection_result import DetectionResult
from guard_core.sync.handlers.cloud_handler import cloud_handler_for
from guard_core.sync.handlers.ipban_handler import ip_ban_manager_for
from guard_core.sync.handlers.ipinfo_handler import IPInfoManager
from guard_core.sync.handlers.ratelimit_handler import rate_limit_handler
from guard_core.sync.handlers.redis_handler import redis_handler
from guard_core.sync.handlers.suspatterns_handler import sus_patterns_manager_for
from guard_core.sync.protocols.request_protocol import SyncGuardRequest
from redis.exceptions import RedisError

from flaskapi_guard import SecurityDecorator
from flaskapi_guard.adapters import FlaskGuardRequest, FlaskGuardResponse
from flaskapi_guard.extension import FlaskAPIGuard
from tests.offline_cloud_ranges import load_offline_cloud_ranges

IPINFO_TOKEN = str(os.getenv("IPINFO_TOKEN"))


def test_rate_limiting() -> None:
    """
    Test the rate limiting functionality
    of the FlaskAPIGuard extension.
    """
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        geo_ip_handler=cast(GeoIPHandler, IPInfoManager(IPINFO_TOKEN)),
        enable_penetration_detection=False,
        rate_limit=2,
        rate_limit_window=1,
        enable_rate_limiting=True,
    )
    guard = FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/")
        assert response.status_code == 200

        response = client.get("/")
        assert response.status_code == 200

        response = client.get("/")
        assert response.status_code == 429

        assert guard.rate_limit_handler is not None
        guard.rate_limit_handler.reset()

        response = client.get("/")
        assert response.status_code == 200


def test_ip_whitelist_blacklist() -> None:
    """
    Test the IP whitelist/blacklist
    functionality of the FlaskAPIGuard extension.
    """
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        geo_ip_handler=cast(GeoIPHandler, IPInfoManager(IPINFO_TOKEN)),
        whitelist=("127.0.0.1",),
        blacklist=("192.168.1.1",),
        enable_penetration_detection=False,
        trusted_proxies=("127.0.0.1",),
    )

    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/", headers={"X-Forwarded-For": "127.0.0.1"})
        assert response.status_code == 200

        response = client.get("/", headers={"X-Forwarded-For": "192.168.1.1"})
        assert response.status_code == 403

        response = client.get("/", headers={"X-Forwarded-For": "10.0.0.1"})
        assert response.status_code == 403


def test_user_agent_filtering() -> None:
    """
    Test the user agent filtering
    functionality of the FlaskAPIGuard extension.
    """
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        geo_ip_handler=cast(GeoIPHandler, IPInfoManager(IPINFO_TOKEN)),
        enable_penetration_detection=False,
        blocked_user_agents=[r"badbot"],
    )

    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/", headers={"User-Agent": "badbot"})
        assert response.status_code == 403

        response = client.get("/", headers={"User-Agent": "goodbot"})
        assert response.status_code == 200


def test_rate_limiting_multiple_ips(reset_state: None) -> None:
    """
    Test the rate limiting functionality
    of the FlaskAPIGuard extension with multiple IPs.
    """
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        geo_ip_handler=cast(GeoIPHandler, IPInfoManager(IPINFO_TOKEN)),
        rate_limit=2,
        rate_limit_window=1,
        enable_rate_limiting=True,
        whitelist=(),
        blacklist=(),
        enable_penetration_detection=False,
        trusted_proxies=("127.0.0.1",),
    )

    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        for i in range(1, 4):
            response = client.get("/", headers={"X-Forwarded-For": "192.168.1.1"})
            assert response.status_code == (200 if i <= 2 else 429)

        for i in range(1, 4):
            response = client.get("/", headers={"X-Forwarded-For": "192.168.1.5"})
            assert response.status_code == (200 if i <= 2 else 429)

        response = client.get("/", headers={"X-Forwarded-For": "192.168.1.1"})
        assert response.status_code == 429

        response = client.get("/", headers={"X-Forwarded-For": "192.168.1.5"})
        assert response.status_code == 429


def test_custom_request_check() -> None:
    """
    Test the custom request check
    functionality of the FlaskAPIGuard extension.
    """
    app = Flask(__name__)

    def custom_check(request: Any) -> FlaskGuardResponse | None:
        if request.headers.get("X-Custom-Header") == "block":
            return FlaskGuardResponse(Response("Custom block", status=403))
        return None

    config = SecurityConfig[SyncGuardRequest](
        geo_ip_handler=cast(GeoIPHandler, IPInfoManager(IPINFO_TOKEN)),
        enable_penetration_detection=False,
        custom_request_check=custom_check,
    )

    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/", headers={"X-Custom-Header": "block"})
        assert response.status_code == 403
        assert response.data == b"Custom block"

        response = client.get("/", headers={"X-Custom-Header": "allow"})
        assert response.status_code == 200


def test_custom_error_responses() -> None:
    """
    Test the custom error responses.
    """
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        geo_ip_handler=cast(GeoIPHandler, IPInfoManager(IPINFO_TOKEN)),
        blacklist=("192.168.1.3",),
        custom_error_responses={
            403: "Custom Forbidden",
            429: "Custom Too Many Requests",
        },
        rate_limit=5,
        rate_limit_window=1,
        auto_ban_threshold=10,
        enable_penetration_detection=False,
        trusted_proxies=("127.0.0.1",),
    )

    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/", headers={"X-Forwarded-For": "192.168.1.3"})
        assert response.status_code == 403
        assert response.data == b"Custom Forbidden"

        for _ in range(5):
            response = client.get("/", headers={"X-Forwarded-For": "192.168.1.4"})
            assert response.status_code == 200

        response = client.get("/", headers={"X-Forwarded-For": "192.168.1.4"})
        assert response.status_code == 429
        assert response.data == b"Custom Too Many Requests"


@pytest.mark.parametrize(
    (
        "test_scenario, expected_status_code, extra_config, "
        "request_path, request_headers, use_custom_check"
    ),
    [
        (
            "normal",
            200,
            {},
            "/",
            {},
            False,
        ),
        (
            "blacklisted",
            403,
            {},
            "/",
            {"X-Forwarded-For": "192.168.1.5"},
            False,
        ),
        (
            "https_enforcement",
            301,
            {"enforce_https": True},
            "/",
            {},
            False,
        ),
        (
            "excluded_path",
            200,
            {"exclude_paths": ["/excluded"]},
            "/excluded",
            {},
            False,
        ),
        (
            "custom_request_check",
            418,
            {},
            "/",
            {"X-Custom-Check": "true"},
            True,
        ),
        (
            "custom_request_check_no_trigger",
            200,
            {},
            "/",
            {},
            True,
        ),
    ],
)
def test_custom_response_modifier_parameterized(
    test_scenario: str,
    expected_status_code: int,
    extra_config: dict[str, Any],
    request_path: str,
    request_headers: dict[str, str],
    use_custom_check: bool,
) -> None:
    """
    Parameterized test for the custom response modifier covering all scenarios.
    """
    app = Flask(__name__)

    def custom_modifier(response: FlaskGuardResponse) -> FlaskGuardResponse:
        response.headers["X-Modified"] = "True"

        if response.status_code >= 400:
            import json

            body = response.body or b""
            content = body.decode("utf-8", errors="replace")

            new_response = Response(
                json.dumps({"detail": content}),
                status=response.status_code,
                content_type="application/json",
            )
            new_response.headers["X-Modified"] = "True"
            return FlaskGuardResponse(new_response)

        return response

    def custom_check(request: Any) -> FlaskGuardResponse | None:
        if "X-Custom-Check" in request.headers:
            return FlaskGuardResponse(Response("I'm a teapot", status=418))
        return None

    config_args: dict[str, Any] = {
        "geo_ip_handler": IPInfoManager(IPINFO_TOKEN),
        "enable_penetration_detection": False,
        "blacklist": ["192.168.1.5"],
        "custom_response_modifier": custom_modifier,
        "trusted_proxies": ["127.0.0.1"],
    }

    if use_custom_check:
        config_args["custom_request_check"] = custom_check

    config_args.update(extra_config)
    config = SecurityConfig[SyncGuardRequest](**config_args)

    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    @app.route("/excluded")
    def excluded_path() -> dict[str, str]:
        return {"message": "Excluded Path"}

    with app.test_client() as client:
        response = client.get(request_path, headers=request_headers)

        assert response.headers.get("X-Modified") == "True"
        assert response.status_code == expected_status_code

        if expected_status_code >= 400:
            response = client.get(request_path, headers=request_headers)
            response_json = response.get_json()
            assert "detail" in response_json


def test_cloud_ip_blocking() -> None:
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        geo_ip_handler=cast(GeoIPHandler, IPInfoManager(IPINFO_TOKEN)),
        enable_penetration_detection=False,
        block_cloud_providers=frozenset({"AWS", "GCP", "Azure"}),
    )

    cloud_handler_for(config, bind=True)
    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    load_offline_cloud_ranges(config)
    with patch.object(cloud_handler_for(config), "is_cloud_ip", return_value=True):
        with app.test_client() as client:
            response = client.get("/", headers={"X-Forwarded-For": "13.59.255.255"})
            assert response.status_code == 403

    with patch.object(cloud_handler_for(config), "is_cloud_ip", return_value=False):
        with app.test_client() as client:
            response = client.get("/", headers={"X-Forwarded-For": "8.8.8.8"})
            assert response.status_code == 200


def test_excluded_paths() -> None:
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        geo_ip_handler=cast(GeoIPHandler, IPInfoManager(IPINFO_TOKEN)),
        enable_penetration_detection=False,
        exclude_paths=["/health"],
    )

    FlaskAPIGuard(app, config=config)

    @app.route("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    with app.test_client() as client:
        response = client.get("/health")
        assert response.status_code == 200


def test_cleanup_expired_request_times() -> None:
    """Test cleanup of expired request times"""
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        geo_ip_handler=cast(GeoIPHandler, IPInfoManager(IPINFO_TOKEN)),
        enable_penetration_detection=False,
        rate_limit=2,
        rate_limit_window=1,
    )
    guard = FlaskAPIGuard(app, config=config)

    handler = guard.rate_limit_handler
    assert handler is not None
    handler.reset()

    assert len(handler.request_timestamps) == 0

    current_time = time.time()
    handler.request_timestamps["ip1"].append(current_time)
    handler.request_timestamps["ip1"].append(current_time)
    handler.request_timestamps["ip2"].append(current_time)

    assert len(handler.request_timestamps["ip1"]) == 2
    assert len(handler.request_timestamps["ip2"]) == 1
    assert len(handler.request_timestamps) == 2

    handler.reset()
    assert len(handler.request_timestamps) == 0


def test_penetration_detection_disabled() -> None:
    """Test when penetration detection is disabled"""
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        geo_ip_handler=cast(GeoIPHandler, IPInfoManager(IPINFO_TOKEN)),
        enable_penetration_detection=False,
    )

    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    @app.route("/wp-admin")
    def admin_page() -> dict[str, str]:
        return {"message": "Admin"}

    with app.test_client() as client:
        response = client.get("/")
        assert response.status_code == 200

        response = client.get("/wp-admin")
        assert response.status_code == 200


def test_redis_initialization(
    security_config_redis: SecurityConfig[SyncGuardRequest],
) -> None:
    """Test Redis initialization in FlaskAPIGuard"""
    app = Flask(__name__)

    security_config_redis.block_cloud_providers = frozenset({"AWS"})
    security_config_redis.lazy_init = False

    with (
        patch(
            "guard_core.sync.handlers.redis_handler.RedisManager.initialize"
        ) as redis_init,
        patch.object(
            cloud_handler_for(security_config_redis, bind=True), "initialize_redis"
        ) as cloud_init,
        patch.object(
            ip_ban_manager_for(security_config_redis, bind=True), "initialize_redis"
        ) as ipban_init,
        patch.object(IPInfoManager, "initialize_redis") as ipinfo_init,
        patch.object(
            sus_patterns_manager_for(security_config_redis, bind=True),
            "initialize_redis",
        ) as sus_init,
        patch(
            "guard_core.sync.handlers.ratelimit_handler.RateLimitManager.initialize_redis"
        ) as rate_init,
    ):
        guard = FlaskAPIGuard(app, config=security_config_redis)
        guard._ensure_initialized()

        redis_init.assert_called_once()

        cloud_init.assert_called_once()
        ipban_init.assert_called_once()
        ipinfo_init.assert_called_once()
        sus_init.assert_called_once()
        rate_init.assert_called_once()


def test_redis_initialization_without_ipinfo_and_cloud(
    security_config_redis: SecurityConfig[SyncGuardRequest],
) -> None:
    """Test Redis initialization in FlaskAPIGuard"""
    app = Flask(__name__)

    security_config_redis.blocked_countries = frozenset({})
    security_config_redis.lazy_init = False
    security_config_redis.geo_ip_handler = None

    with (
        patch(
            "guard_core.sync.handlers.redis_handler.RedisManager.initialize"
        ) as redis_init,
        patch.object(
            cloud_handler_for(security_config_redis, bind=True), "initialize_redis"
        ) as cloud_init,
        patch.object(
            ip_ban_manager_for(security_config_redis, bind=True), "initialize_redis"
        ) as ipban_init,
        patch.object(IPInfoManager, "initialize_redis") as ipinfo_init,
        patch.object(
            sus_patterns_manager_for(security_config_redis, bind=True),
            "initialize_redis",
        ) as sus_init,
        patch(
            "guard_core.sync.handlers.ratelimit_handler.RateLimitManager.initialize_redis"
        ) as rate_init,
    ):
        guard = FlaskAPIGuard(app, config=security_config_redis)
        guard._ensure_initialized()

        redis_init.assert_called_once()

        cloud_init.assert_not_called()
        ipban_init.assert_called_once()
        ipinfo_init.assert_not_called()
        sus_init.assert_called_once()
        rate_init.assert_called_once()


def test_redis_disabled(security_config: SecurityConfig[SyncGuardRequest]) -> None:
    """Test guard behavior when Redis is disabled"""
    app = Flask(__name__)
    security_config.enable_redis = False
    guard = FlaskAPIGuard(app, config=security_config)

    assert guard.redis_handler is None

    assert guard.rate_limit_handler is not None
    guard.rate_limit_handler.reset()


def test_rate_limiting_disabled() -> None:
    """Test when rate limiting is disabled"""
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        geo_ip_handler=cast(GeoIPHandler, IPInfoManager(IPINFO_TOKEN)),
        enable_penetration_detection=False,
        enable_rate_limiting=False,
    )

    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        for _ in range(10):
            response = client.get("/")
            assert response.status_code == 200


def test_rate_limiting_with_redis(
    security_config_redis: SecurityConfig[SyncGuardRequest],
) -> None:
    """Test rate limiting with Redis"""

    app = Flask(__name__)
    security_config_redis.rate_limit = 2
    security_config_redis.rate_limit_window = 10
    security_config_redis.whitelist = ()

    cleanup = redis_handler(security_config_redis)
    cleanup.initialize()
    cleanup.delete_pattern("rate_limit:rate:*")

    guard = FlaskAPIGuard(app, config=security_config_redis)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/")
        assert response.status_code == 200

        response = client.get("/")
        assert response.status_code == 200

        response = client.get("/")
        assert response.status_code == 429

        assert guard.rate_limit_handler is not None
        guard.rate_limit_handler.reset()
        guard.rate_limit_handler.initialize_redis(guard.redis_handler)

        response = client.get("/")
        assert response.status_code == 200


def test_rate_limit_reset_with_redis_errors(
    security_config_redis: SecurityConfig[SyncGuardRequest],
) -> None:
    """Test rate limit reset handling Redis errors"""

    security_config_redis.rate_limit = 2
    security_config_redis.enable_rate_limiting = True

    handler = redis_handler(security_config_redis)

    rate_handler = rate_limit_handler(security_config_redis)
    rate_handler.initialize_redis(handler)

    def mock_keys(*args: Any) -> None:
        raise Exception("Redis keys error")

    with (
        patch.object(rate_handler.redis_handler, "keys", mock_keys),
        patch.object(rate_handler.redis_handler, "delete_pattern", mock_keys),
        patch.object(logging.Logger, "error") as mock_logger,
    ):
        rate_handler.reset()

        mock_logger.assert_called_once()
        args = mock_logger.call_args[0]
        assert "Failed to reset Redis rate limits" in args[0]


def test_passive_mode_penetration_detection() -> None:
    """Test penetration detection in passive mode"""
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        geo_ip_handler=cast(GeoIPHandler, IPInfoManager(IPINFO_TOKEN)),
        passive_mode=True,
        whitelist=(),
    )
    FlaskAPIGuard(app, config=config)

    @app.route("/login")
    def login() -> dict[str, str]:
        return {"message": "Login"}

    with (
        patch(
            "guard_core.sync.core.checks.implementations.suspicious_activity.log_activity"
        ),
        patch(
            "guard_core.sync.core.checks.helpers.detect_penetration_attempt",
            return_value=DetectionResult(
                is_threat=True, trigger_info="SQL injection attempt"
            ),
        ),
    ):
        with app.test_client() as client:
            response = client.get("/login")
            assert response.status_code == 200


def test_sliding_window_rate_limiting() -> None:
    """Test that sliding window rate limiting works correctly"""
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        geo_ip_handler=cast(GeoIPHandler, IPInfoManager(IPINFO_TOKEN)),
        enable_penetration_detection=False,
        rate_limit=3,
        rate_limit_window=1,
        enable_rate_limiting=True,
    )

    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    handler = rate_limit_handler(config)
    handler.reset()

    with app.test_client() as client:
        for _ in range(3):
            response = client.get("/")
            assert response.status_code == 200

        response = client.get("/")
        assert response.status_code == 429

        time.sleep(1.5)

        response = client.get("/")
        assert response.status_code == 200


def test_rate_limiter_deque_cleanup(
    security_config: SecurityConfig[SyncGuardRequest],
) -> None:
    """Test cleanup of old requests from the deque"""
    handler = rate_limit_handler(security_config)
    handler.reset()

    current_time = time.time()
    window_start = current_time - security_config.rate_limit_window

    client_ip = "192.168.1.1"

    old_queue = handler.request_timestamps[client_ip]
    old_queue.append(window_start - 0.5)
    old_queue.append(window_start - 0.7)
    old_queue.append(window_start - 0.2)

    assert len(old_queue) == 3
    assert all(ts < window_start for ts in old_queue)

    app = Flask(__name__)
    app.config["TESTING"] = True

    def create_error_response(status_code: int, message: str) -> FlaskGuardResponse:
        return FlaskGuardResponse(Response(message, status=status_code))

    response = create_error_response(429, "Test message")
    assert response.status_code == 429
    assert response.body == b"Test message"

    with app.test_request_context("/"):
        from flask import request

        result = handler.check_rate_limit(
            FlaskGuardRequest(request), client_ip, create_error_response
        )

    assert result is None

    assert len(handler.request_timestamps[client_ip]) == 1

    handler.request_timestamps[client_ip].clear()
    handler.request_timestamps[client_ip].append(window_start - 10)
    handler.request_timestamps[client_ip].append(window_start + 0.5)

    with app.test_request_context("/"):
        from flask import request

        result = handler.check_rate_limit(
            FlaskGuardRequest(request), client_ip, create_error_response
        )

    assert result is None

    assert len(handler.request_timestamps[client_ip]) == 2
    assert all(ts >= window_start for ts in handler.request_timestamps[client_ip])


def _create_error_response(status_code: int, message: str) -> FlaskGuardResponse:
    return FlaskGuardResponse(Response(message, status=status_code))


def _three_checks(app: Flask, handler: Any) -> list[Any]:
    with app.test_request_context("/"):
        from flask import request

        guard_request = FlaskGuardRequest(request)
        return [
            handler.check_rate_limit(
                guard_request, "192.168.1.1", _create_error_response
            )
            for _ in range(3)
        ]


def _evalsha_calls(handler: Any) -> int:
    with handler.redis_handler.get_connection() as conn:
        stats = conn.info("commandstats").get("cmdstat_evalsha", {})
    return int(stats.get("calls", 0))


def test_lua_script_execution(
    security_config_redis: SecurityConfig[SyncGuardRequest],
) -> None:
    """The Lua script is loaded and used for rate limiting with Redis"""
    app = Flask(__name__)
    config = security_config_redis
    config.rate_limit = 2
    config.rate_limit_window = 60
    config.enable_rate_limiting = True

    guard = FlaskAPIGuard(app, config=config)
    guard._ensure_initialized()
    handler = guard.rate_limit_handler
    assert handler is not None
    assert handler.redis_handler is not None

    try:
        assert handler.rate_limit_script_sha is not None
        before = _evalsha_calls(handler)
        results = _three_checks(app, handler)
        after = _evalsha_calls(handler)

        assert results[0] is None
        assert results[1] is None
        assert results[2] is not None
        assert results[2].status_code == 429
        assert after - before >= 3
    finally:
        handler.redis_handler.delete_pattern("rate_limit:rate:*")


def test_fallback_to_pipeline(
    security_config_redis: SecurityConfig[SyncGuardRequest],
) -> None:
    """Rate limiting still works on Redis when the Lua script is not loaded"""
    app = Flask(__name__)
    config = security_config_redis
    config.rate_limit = 2
    config.rate_limit_window = 60
    config.enable_rate_limiting = True

    guard = FlaskAPIGuard(app, config=config)
    guard._ensure_initialized()
    handler = guard.rate_limit_handler
    assert handler is not None
    assert handler.redis_handler is not None

    try:
        handler.rate_limit_script_sha = None
        with handler.redis_handler.get_connection() as conn:
            spy = patch.object(conn, "evalsha", wraps=conn.evalsha)
        with spy as evalsha_spy:
            results = _three_checks(app, handler)

        assert results[0] is None
        assert results[1] is None
        assert results[2] is not None
        assert results[2].status_code == 429
        assert results[2].body == b"Too many requests"
        evalsha_spy.assert_not_called()
    finally:
        handler.redis_handler.delete_pattern("rate_limit:rate:*")


def test_rate_limiter_redis_errors(
    security_config_redis: SecurityConfig[SyncGuardRequest],
) -> None:
    """Test Redis error handling in rate limit check"""
    app = Flask(__name__)
    config = security_config_redis
    config.rate_limit = 2
    config.rate_limit_window = 1
    config.enable_rate_limiting = True

    guard = FlaskAPIGuard(app, config=config)
    guard._ensure_initialized()
    handler = guard.rate_limit_handler
    assert handler is not None

    def create_error_response(status_code: int, message: str) -> FlaskGuardResponse:
        return FlaskGuardResponse(Response(message, status=status_code))

    error_response = create_error_response(429, "Rate limited")
    assert error_response.status_code == 429
    assert error_response.body == b"Rate limited"

    with (
        patch.object(handler.redis_handler, "get_connection") as mock_get_connection,
        patch.object(logging.Logger, "error") as mock_error,
    ):
        mock_conn = MagicMock()
        mock_conn.__enter__ = MagicMock(
            side_effect=RedisError("Redis connection error")
        )
        mock_get_connection.return_value = mock_conn

        handler.rate_limit_script_sha = "test_script_sha"

        with app.test_request_context("/"):
            from flask import request

            with pytest.raises(GuardRedisError):
                handler.check_rate_limit(
                    FlaskGuardRequest(request), "192.168.1.1", create_error_response
                )

            mock_error.assert_called_once()
            assert "Redis rate limiting error" in mock_error.call_args[0][0]

            mock_error.reset_mock()
            config.redis_fail_open = True

            result = handler.check_rate_limit(
                FlaskGuardRequest(request), "192.168.1.1", create_error_response
            )

            assert result is None
            mock_error.assert_not_called()

            config.redis_fail_open = False

    with (
        patch.object(handler.redis_handler, "get_connection") as mock_get_connection,
        patch.object(logging.Logger, "error") as mock_error,
    ):
        mock_conn = MagicMock()
        mock_conn.__enter__ = MagicMock(side_effect=Exception("Unexpected error"))
        mock_get_connection.return_value = mock_conn

        with app.test_request_context("/"):
            from flask import request

            with pytest.raises(GuardRedisError):
                handler.check_rate_limit(
                    FlaskGuardRequest(request), "192.168.1.1", create_error_response
                )

            mock_error.assert_called_once()
            assert "Unexpected error in rate limiting" in mock_error.call_args[0][0]

            mock_error.reset_mock()
            config.redis_fail_open = True

            result = handler.check_rate_limit(
                FlaskGuardRequest(request), "192.168.1.1", create_error_response
            )

            assert result is None
            mock_error.assert_not_called()


def test_rate_limiter_init_redis_exception(
    security_config_redis: SecurityConfig[SyncGuardRequest],
) -> None:
    """Test exception handling during Redis script loading"""
    handler = rate_limit_handler(security_config_redis)

    mock_redis = Mock()
    mock_cm = MagicMock()
    mock_conn = MagicMock()
    mock_conn.script_load = MagicMock(side_effect=Exception("Script load failed"))
    mock_cm.__enter__.return_value = mock_conn
    mock_cm.__exit__ = MagicMock(return_value=False)
    mock_redis.get_connection.return_value = mock_cm

    mock_logger = Mock()
    handler.logger = mock_logger

    handler.initialize_redis(mock_redis)

    mock_logger.error.assert_called_once()
    error_msg = mock_logger.error.call_args[0][0]
    assert "Failed to load rate limiting Lua script: Script load failed" == error_msg


def test_ipv6_rate_limiting(
    security_config_redis: SecurityConfig[SyncGuardRequest], clean_rate_limiter: None
) -> None:
    """
    Test the rate limiting functionality
    of the FlaskAPIGuard extension with IPv6 addresses.
    """
    app = Flask(__name__)
    config = security_config_redis
    config.rate_limit = 2
    config.rate_limit_window = 1
    config.enable_rate_limiting = True
    config.trusted_proxies = ("127.0.0.1",)
    config.whitelist = ()
    config.blocked_countries = frozenset({})
    config.enable_penetration_detection = False

    guard = FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/", headers={"X-Forwarded-For": "2001:db8::1"})
        assert response.status_code == 200

        response = client.get("/", headers={"X-Forwarded-For": "2001:db8::1"})
        assert response.status_code == 200

        response = client.get("/", headers={"X-Forwarded-For": "2001:db8::1"})
        assert response.status_code == 429

        assert guard.rate_limit_handler is not None
        guard.rate_limit_handler.reset()
        guard.rate_limit_handler.initialize_redis(guard.redis_handler)

        response = client.get("/", headers={"X-Forwarded-For": "2001:db8::1"})
        assert response.status_code == 200


def test_ipv6_whitelist_blacklist(
    security_config_redis: SecurityConfig[SyncGuardRequest],
) -> None:
    """
    Test the IPv6 whitelist/blacklist
    functionality of the FlaskAPIGuard extension.
    """
    app = Flask(__name__)
    config = security_config_redis
    config.whitelist = ("::1", "2001:db8::1")
    config.blacklist = ("2001:db8::dead:beef",)
    config.enable_penetration_detection = False
    config.trusted_proxies = ("127.0.0.1", "::1")

    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/", headers={"X-Forwarded-For": "::1"})
        assert response.status_code == 200

        response = client.get("/", headers={"X-Forwarded-For": "2001:db8::1"})
        assert response.status_code == 200

        response = client.get("/", headers={"X-Forwarded-For": "2001:db8::dead:beef"})
        assert response.status_code == 403

        response = client.get("/", headers={"X-Forwarded-For": "2001:db8::2"})
        assert response.status_code == 403


def test_ipv6_cidr_whitelist_blacklist(
    security_config_redis: SecurityConfig[SyncGuardRequest],
) -> None:
    """
    Test IPv6 CIDR notation in whitelist/blacklist.
    """
    app = Flask(__name__)
    config = security_config_redis
    config.whitelist = ("2001:db8::/32",)
    config.blacklist = ("2001:db8:dead::/48",)
    config.enable_penetration_detection = False
    config.trusted_proxies = ("127.0.0.1", "::1")

    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/", headers={"X-Forwarded-For": "2001:db8::1"})
        assert response.status_code == 200

        response = client.get("/", headers={"X-Forwarded-For": "2001:db8:1::1"})
        assert response.status_code == 200

        response = client.get("/", headers={"X-Forwarded-For": "2001:db8:dead::beef"})
        # In both a whitelist CIDR and the blacklist: the blacklist denies
        assert response.status_code == 403

        response = client.get("/", headers={"X-Forwarded-For": "2001:db9::1"})
        assert response.status_code == 403


def test_mixed_ipv4_ipv6_handling(
    security_config_redis: SecurityConfig[SyncGuardRequest],
) -> None:
    """
    Test handling of mixed IPv4 and IPv6 addresses in configuration.
    """
    app = Flask(__name__)
    config = security_config_redis
    config.whitelist = ("127.0.0.1", "::1", "192.168.1.0/24", "2001:db8::/32")
    config.blacklist = ("192.168.1.100", "2001:db8:dead::beef")
    config.enable_penetration_detection = False
    config.trusted_proxies = ("127.0.0.1", "::1")

    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/", headers={"X-Forwarded-For": "127.0.0.1"})
        assert response.status_code == 200

        response = client.get("/", headers={"X-Forwarded-For": "192.168.1.50"})
        assert response.status_code == 200

        response = client.get("/", headers={"X-Forwarded-For": "192.168.1.100"})
        # In both a whitelist CIDR and the blacklist: the blacklist denies
        assert response.status_code == 403

        response = client.get("/", headers={"X-Forwarded-For": "::1"})
        assert response.status_code == 200

        response = client.get("/", headers={"X-Forwarded-For": "2001:db8::1"})
        assert response.status_code == 200

        response = client.get("/", headers={"X-Forwarded-For": "2001:db8:dead::beef"})
        # In both a whitelist CIDR and the blacklist: the blacklist denies
        assert response.status_code == 403


def test_emergency_mode_passive(
    security_config: SecurityConfig[SyncGuardRequest],
) -> None:
    """Test emergency mode in passive mode."""
    app = Flask(__name__)
    security_config.emergency_mode = True
    security_config.passive_mode = True
    security_config.trusted_proxies = ("127.0.0.1",)

    @app.route("/test")
    def test_endpoint() -> dict[str, str]:
        return {"message": "ok"}

    FlaskAPIGuard(app, config=security_config)

    with app.test_client() as client:
        response = client.get("/test", headers={"X-Forwarded-For": "8.8.8.8"})
        assert response.status_code == 200


def test_cors_preflight() -> None:
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        enable_cors=True,
        cors_allow_origins=["https://example.com"],
        cors_allow_methods=["GET", "POST"],
        cors_allow_headers=["Content-Type"],
    )
    app = Flask(__name__)
    app.config["TESTING"] = True
    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.options(
            "/",
            headers={
                "Origin": "https://example.com",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert response.status_code == 200
        assert response.headers["Access-Control-Allow-Origin"] == "https://example.com"


def test_cors_disabled() -> None:
    """Test that no CORS headers are added when enable_cors=False."""
    from guard_core.sync.handlers.security_headers_handler import (
        security_headers_manager,
    )

    security_headers_manager.reset()
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        enable_cors=False,
    )
    app = Flask(__name__)
    app.config["TESTING"] = True
    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/", headers={"Origin": "https://example.com"})
        assert response.status_code == 200
        assert "Access-Control-Allow-Origin" not in response.headers


def test_request_to_unregistered_route_does_not_crash() -> None:
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
    )
    app = Flask(__name__)
    app.config["TESTING"] = True
    FlaskAPIGuard(app, config=config)

    with app.test_client() as client:
        response = client.get("/nonexistent")
        assert response.status_code == 404


def test_cloud_ip_refresh_no_providers() -> None:
    """Test that refresh_cloud_ip_ranges returns early when no providers configured."""
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        block_cloud_providers=None,
    )
    app = Flask(__name__)
    app.config["TESTING"] = True
    guard = FlaskAPIGuard(app, config=config)

    initial_refresh_time = guard.last_cloud_ip_refresh
    guard.refresh_cloud_ip_ranges()
    assert guard.last_cloud_ip_refresh == initial_refresh_time


def test_init_without_config() -> None:
    """Test that ValueError is raised when no config is provided."""
    app = Flask(__name__)
    guard = FlaskAPIGuard()

    with pytest.raises(ValueError, match="SecurityConfig must be provided"):
        guard.init_app(app)


def test_agent_initialization_import_error() -> None:
    """Test agent initialization when guard_agent package is not installed."""
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_agent=True,
        agent_api_key="test-key",
    )
    app = Flask(__name__)
    app.config["TESTING"] = True

    with (
        patch.dict("sys.modules", {"guard_agent": None}),
        patch.object(
            SecurityConfig,
            "to_agent_config",
            return_value=MagicMock(),
        ),
        patch("flaskapi_guard.extension.setup_custom_logging") as setup_logging,
    ):
        guard = FlaskAPIGuard(app, config=config)

    assert guard.agent_handler is None
    assert guard.agent_stats.get("degraded") is True
    (message,), _ = setup_logging.return_value.error.call_args
    assert message.startswith("Failed to initialize Guard Agent:")
    setup_logging.return_value.warning.assert_any_call(
        "Continuing without agent functionality"
    )


def test_agent_initialization_success() -> None:
    """Test successful agent initialization with mocked guard_agent."""
    import sys

    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_agent=True,
        agent_api_key="test-key",
    )
    app = Flask(__name__)
    app.config["TESTING"] = True

    mock_agent_instance = MagicMock()
    mock_guard_agent_fn = MagicMock(return_value=mock_agent_instance)
    mock_agent_module = MagicMock()
    mock_agent_module.SyncGuardAgentHandler = mock_guard_agent_fn

    mock_agent_config = MagicMock()

    with patch.object(
        SecurityConfig,
        "to_agent_config",
        return_value=mock_agent_config,
    ):
        with patch.dict(sys.modules, {"guard_agent": mock_agent_module}):
            guard = FlaskAPIGuard(app, config=config)
            guard._ensure_initialized()
            from guard_core.sync.core.events.composite_handler import (
                CompositeAgentHandler,
            )

            assert isinstance(guard.agent_handler, CompositeAgentHandler)
            assert mock_agent_instance in guard.agent_handler._handlers
            mock_guard_agent_fn.assert_called_once_with(mock_agent_config)


def test_agent_initialization_invalid_config() -> None:
    """Test agent initialization when to_agent_config returns None."""
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_agent=True,
        agent_api_key="test-key",
    )
    app = Flask(__name__)
    app.config["TESTING"] = True

    with patch("guard_core.models.SecurityConfig.to_agent_config", return_value=None):
        guard = FlaskAPIGuard(app, config=config)
        assert guard.agent_handler is None


def test_passive_mode_rate_limiting() -> None:
    """Test that in passive mode, rate limit is logged but request is not blocked."""
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        passive_mode=True,
        rate_limit=1,
        rate_limit_window=60,
        enable_rate_limiting=True,
    )
    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/")
        assert response.status_code == 200


def test_reset_method() -> None:
    """Test that FlaskAPIGuard.reset() clears rate limits."""
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        rate_limit=2,
        rate_limit_window=60,
        enable_rate_limiting=True,
    )
    guard = FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        client.get("/")
        client.get("/")
        response = client.get("/")
        assert response.status_code == 429

        guard.reset()

        response = client.get("/")
        assert response.status_code == 200


def test_request_without_client() -> None:
    """A request with no resolvable client address resolves to the "unknown"
    identity, which is allowed when neither whitelist nor whitelist_countries
    is configured, because the address-dependent checks (blacklist,
    blocked_countries, cloud-provider) cannot match without an address.
    Detection and rate limiting still apply.
    """
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
    )
    app = Flask(__name__)
    app.config["TESTING"] = True
    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        with patch(
            "flaskapi_guard.extension.extract_client_ip", return_value="unknown"
        ):
            response = client.get("/")
            assert response.status_code == 200
            assert response.get_json() == {"message": "Hello World"}

        baseline = client.get("/")
        assert baseline.status_code == 200
        assert baseline.get_json() == {"message": "Hello World"}


def test_request_without_client_unknown_identity_with_whitelist_is_blocked() -> None:
    """An unknown identity is still blocked when a whitelist is configured."""
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        whitelist=("127.0.0.1",),
    )
    app = Flask(__name__)
    app.config["TESTING"] = True
    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        with patch(
            "flaskapi_guard.extension.extract_client_ip", return_value="unknown"
        ):
            response = client.get("/")
            assert response.status_code == 403


def test_set_decorator_handler() -> None:
    """Test that setting decorator handler updates all components."""
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
    )
    app = Flask(__name__)
    app.config["TESTING"] = True
    guard = FlaskAPIGuard(app, config=config)

    mock_decorator = SecurityDecorator(config)
    guard.set_decorator_handler(mock_decorator)

    assert guard.guard_decorator is mock_decorator
    assert guard.route_resolver is not None
    assert guard.route_resolver.context.guard_decorator is mock_decorator
    assert guard.behavioral_processor is not None
    assert guard.behavioral_processor.context.guard_decorator is mock_decorator
    assert guard.response_factory is not None
    assert guard.response_factory.context.guard_decorator is mock_decorator
    assert guard.handler_initializer is not None
    assert guard.handler_initializer.guard_decorator is mock_decorator

    ext = app.extensions.get("flaskapi_guard")
    assert ext is not None
    assert ext["guard_decorator"] is mock_decorator


def test_init_app_factory_pattern() -> None:
    """Test FlaskAPIGuard() then guard.init_app(app, config=config) pattern."""
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
    )
    app = Flask(__name__)
    app.config["TESTING"] = True

    guard = FlaskAPIGuard()
    assert guard.config is None

    pre_init_app: Flask | None = guard._app
    assert pre_init_app is None

    guard.init_app(app, config=config)

    assert guard._app is not None
    assert "flaskapi_guard" in guard._app.extensions

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/")
        assert response.status_code == 200


def test_security_headers_disabled() -> None:
    """Test when security_headers has enabled=False."""
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        security_headers={"enabled": False},
    )
    app = Flask(__name__)
    app.config["TESTING"] = True
    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def read_root() -> dict[str, str]:
        return {"message": "Hello World"}

    with app.test_client() as client:
        response = client.get("/")
        assert response.status_code == 200
        assert "X-Content-Type-Options" not in response.headers


def test_guard_response_factory_property() -> None:
    from flaskapi_guard.adapters import FlaskResponseFactory

    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False, enable_penetration_detection=False
    )
    guard = FlaskAPIGuard(app, config=config)
    assert isinstance(guard.guard_response_factory, FlaskResponseFactory)


def test_security_headers_not_configured() -> None:
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        security_headers=None,
    )
    FlaskAPIGuard(app, config=config)


def test_security_headers_hsts_none_configures_manager() -> None:
    from guard_core.sync.handlers.security_headers_handler import (
        security_headers_manager,
    )

    security_headers_manager.reset()
    security_headers_manager.enabled = False
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        security_headers={"enabled": True, "hsts": None},
    )
    FlaskAPIGuard(app, config=config)
    assert security_headers_manager.enabled is True
    assert security_headers_manager.hsts_config is None


def test_security_headers_explicitly_disabled() -> None:
    from guard_core.sync.handlers.security_headers_handler import (
        security_headers_manager,
    )

    security_headers_manager.reset()
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        security_headers={"enabled": False},
    )
    FlaskAPIGuard(app, config=config)


def test_agent_init_with_mock_module() -> None:
    import sys

    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        enable_agent=True,
        agent_api_key="test-key-long-enough-for-validation",
    )
    mock_agent = MagicMock()
    mock_module = MagicMock()
    mock_module.SyncGuardAgentHandler = MagicMock(return_value=mock_agent)
    mock_config = MagicMock()

    with (
        patch.object(SecurityConfig, "to_agent_config", return_value=mock_config),
        patch.dict(sys.modules, {"guard_agent": mock_module}),
    ):
        guard = FlaskAPIGuard(app, config=config)
        guard._ensure_initialized()
        from guard_core.sync.core.events.composite_handler import (
            CompositeAgentHandler,
        )

        assert isinstance(guard.agent_handler, CompositeAgentHandler)
        assert mock_agent in guard.agent_handler._handlers


def test_agent_init_import_blocked() -> None:
    import builtins
    import sys

    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        enable_agent=True,
        agent_api_key="test-key-long-enough-for-validation",
    )
    mock_agent_config = MagicMock()
    original_import = builtins.__import__
    saved_modules = {
        k: sys.modules.pop(k) for k in list(sys.modules) if k.startswith("guard_agent")
    }

    def mock_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "guard_agent":
            raise ImportError("No module named 'guard_agent'")
        return original_import(name, *args, **kwargs)

    try:
        with (
            patch.object(
                SecurityConfig,
                "to_agent_config",
                return_value=mock_agent_config,
            ),
            patch("builtins.__import__", side_effect=mock_import),
        ):
            guard = FlaskAPIGuard(app, config=config)
            assert guard.agent_handler is None
    finally:
        sys.modules.update(saved_modules)


def test_agent_init_runtime_error() -> None:
    import sys

    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        enable_agent=True,
        agent_api_key="test-key-long-enough-for-validation",
    )
    mock_module = MagicMock()
    mock_module.SyncGuardAgentHandler = MagicMock(
        side_effect=RuntimeError("init failed")
    )
    mock_config = MagicMock()

    with (
        patch.object(SecurityConfig, "to_agent_config", return_value=mock_config),
        patch.dict(sys.modules, {"guard_agent": mock_module}),
    ):
        guard = FlaskAPIGuard(app, config=config)
        assert guard.agent_handler is None


def test_agent_init_config_returns_none() -> None:
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        enable_agent=True,
        agent_api_key="test-key-long-enough-for-validation",
    )
    with patch.object(SecurityConfig, "to_agent_config", return_value=None):
        guard = FlaskAPIGuard(app, config=config)
        assert guard.agent_handler is None


def test_adapter_scope_property() -> None:
    from flaskapi_guard.adapters import FlaskGuardRequest

    app = Flask(__name__)
    with app.test_request_context("/test"):
        from flask import request

        guard_request = FlaskGuardRequest(request)
        assert "environ" in guard_request.scope


def test_adapter_url_replace_scheme_https() -> None:
    from flaskapi_guard.adapters import FlaskGuardRequest

    app = Flask(__name__)
    with app.test_request_context("https://example.com/test"):
        from flask import request

        guard_request = FlaskGuardRequest(request)
        result = guard_request.url_replace_scheme("wss")
        assert result.startswith("wss://")


def test_refresh_cloud_ip_ranges_updates_timestamp() -> None:
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        block_cloud_providers=frozenset({"AWS"}),
    )
    guard = FlaskAPIGuard(app, config=config)
    guard.last_cloud_ip_refresh = 0
    with patch.object(cloud_handler_for(config), "refresh_async"):
        guard.refresh_cloud_ip_ranges()
    assert guard.last_cloud_ip_refresh > 0


def test_adapter_url_replace_scheme_no_protocol() -> None:
    from flaskapi_guard.adapters import FlaskGuardRequest

    mock_request = MagicMock()
    mock_request.url = "ftp://example.com/test"
    guard_request = FlaskGuardRequest(mock_request)
    result = guard_request.url_replace_scheme("wss")
    assert result == "ftp://example.com/test"


def test_before_request_passthrough_response() -> None:
    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        blacklist=("127.0.0.1",),
    )
    FlaskAPIGuard(app, config=config)

    @app.route("/")
    def root() -> dict[str, str]:
        return {"msg": "ok"}

    with patch.object(
        FlaskGuardRequest, "client_host", new_callable=PropertyMock, return_value=None
    ):
        with app.test_client() as client:
            response = client.get("/")
            assert response.status_code == 403
            assert "Client address could not be determined" in response.get_data(
                as_text=True
            )

    with app.test_client() as client:
        baseline = client.get("/")
        assert baseline.status_code == 403


def test_before_request_bypass_response() -> None:
    from flaskapi_guard import SecurityDecorator

    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        blacklist=("127.0.0.1",),
    )
    guard = FlaskAPIGuard(app, config=config)
    decorator = SecurityDecorator(config)
    guard.set_decorator_handler(decorator)

    @app.route("/")
    @decorator.bypass(["all"])
    def root() -> dict[str, str]:
        return {"msg": "ok"}

    @app.route("/locked")
    def locked() -> dict[str, str]:
        return {"msg": "locked"}

    with app.test_client() as client:
        response = client.get("/")
        assert response.status_code == 200
        assert response.get_json() == {"msg": "ok"}

    with app.test_client() as client:
        baseline = client.get("/locked")
        assert baseline.status_code == 403


def test_before_request_bypass_passive_mode() -> None:
    from flaskapi_guard import SecurityDecorator

    app = Flask(__name__)
    config = SecurityConfig[SyncGuardRequest](
        enable_redis=False,
        enable_penetration_detection=False,
        blacklist=("127.0.0.1",),
        passive_mode=True,
    )
    guard = FlaskAPIGuard(app, config=config)
    decorator = SecurityDecorator(config)
    guard.set_decorator_handler(decorator)

    @app.route("/")
    @decorator.bypass(["all"])
    def root() -> dict[str, str]:
        return {"msg": "ok"}

    with app.test_client() as client:
        response = client.get("/")
        assert response.status_code == 200
        assert response.get_json() == {"msg": "ok"}
