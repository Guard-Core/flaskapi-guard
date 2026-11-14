import logging
import threading
import weakref
from typing import TYPE_CHECKING, TypeVar

from flask import Flask
from guard_core.models import SecurityConfig
from guard_core.sync.adapter_support import Problem
from guard_core.sync.core.behavioral import BehavioralProcessor
from guard_core.sync.core.bypass import BypassHandler
from guard_core.sync.core.checks.pipeline import SecurityCheckPipeline
from guard_core.sync.core.events import MetricsCollector, SecurityEventBus
from guard_core.sync.core.initialization import HandlerInitializer
from guard_core.sync.core.responses import ErrorResponseFactory
from guard_core.sync.core.routing import RouteConfigResolver
from guard_core.sync.core.validation import RequestValidator
from guard_core.sync.decorators.base import BaseSecurityDecorator
from guard_core.sync.handlers.cors_handler import CorsHandler
from guard_core.sync.handlers.ratelimit_handler import RateLimitManager
from guard_core.sync.protocols.agent_protocol import SyncAgentHandlerProtocol
from guard_core.sync.protocols.geo_ip_protocol import SyncGeoIPHandler
from guard_core.sync.protocols.redis_protocol import SyncRedisHandlerProtocol
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

from flaskapi_guard.adapters import FlaskResponseFactory

if TYPE_CHECKING:
    from flaskapi_guard.extension import FlaskAPIGuard


_T = TypeVar("_T")


def _present(value: _T | None, name: str) -> _T:
    if value is None:
        raise RuntimeError(f"{name} is not initialized")
    return value


class FlaskGuardState:
    """The attributes FlaskAPIGuard holds, declared once for the mixins."""

    config: SecurityConfig[SyncGuardRequest] | None
    logger: logging.Logger | None
    last_cloud_ip_refresh: int
    suspicious_request_counts: dict[str, dict[str, int]]
    last_cleanup: float
    rate_limit_handler: RateLimitManager | None
    guard_decorator: BaseSecurityDecorator | None
    geo_ip_handler: SyncGeoIPHandler | None
    redis_handler: SyncRedisHandlerProtocol | None
    agent_handler: SyncAgentHandlerProtocol | None
    agent_degraded: bool
    security_pipeline: SecurityCheckPipeline | None
    event_bus: SecurityEventBus | None
    metrics_collector: MetricsCollector | None
    handler_initializer: HandlerInitializer | None
    response_factory: ErrorResponseFactory | None
    route_resolver: RouteConfigResolver | None
    validator: RequestValidator | None
    bypass_handler: BypassHandler | None
    behavioral_processor: BehavioralProcessor | None
    _global_throttle_rules: bool
    _cors_handler: CorsHandler | None
    _app: Flask | None
    _initialized: bool
    _declared_problems: list[Problem] | None
    _init_lock: threading.Lock
    _guard_response_factory: FlaskResponseFactory
    _decorator_unbound_by_the_app: bool
    _decorator_ambiguity: str | None
    _alive_decorators_seen: list[weakref.ReferenceType[BaseSecurityDecorator]]
    _decorator_candidates: list[BaseSecurityDecorator]
    _decorator_missing_warned: bool
    _several_places_warned: set[object]
    _further_apps: "weakref.WeakSet[FlaskAPIGuard]"
