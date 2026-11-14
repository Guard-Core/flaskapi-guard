import os
import threading
import time
import weakref
from collections import OrderedDict
from typing import TypeGuard, cast

from flask import Flask, Response, g
from flask.sansio.blueprints import Blueprint
from guard_core.exceptions import GuardRedisError
from guard_core.models import SecurityConfig
from guard_core.protocols.response_protocol import GuardResponse
from guard_core.sync.adapter_support import (
    hold_app_scope,
    observe_sampled_key,
    release_app_scope,
)
from guard_core.sync.core.bypass import BypassHandler
from guard_core.sync.core.checks.route_prefixes import template_route_prefix
from guard_core.sync.core.routing import RouteConfigResolver
from guard_core.sync.decorators.base import BaseSecurityDecorator
from guard_core.sync.handlers.cloud_handler import cloud_handler_for
from guard_core.sync.handlers.cors_handler import (
    CorsHandler,
    CorsPreflightResponse,
    is_preflight,
)
from guard_core.sync.handlers.ratelimit_handler import RateLimitManager
from guard_core.sync.protocols.agent_protocol import (
    JsonValue,
)
from guard_core.sync.protocols.middleware_protocol import SyncGuardMiddlewareProtocol
from guard_core.sync.protocols.request_protocol import SyncGuardRequest
from guard_core.sync.utils import extract_client_ip, setup_custom_logging
from werkzeug.security import safe_join

from flaskapi_guard._declared_path_params import (
    declared_path_param_problems,
    report_declared_path_params,
)
from flaskapi_guard._decorator_adoption import (
    alive_decorators,
    ambiguity_message,
    decorators_holding_routes_of,
)
from flaskapi_guard._decorator_rules import DecoratorRulesMixin
from flaskapi_guard._routing import _path_params
from flaskapi_guard._state import _present
from flaskapi_guard._view_routes import endpoint_id_of_view, route_ids_of_view
from flaskapi_guard.adapters import (
    FlaskGuardRequest,
    FlaskGuardResponse,
    FlaskResponseFactory,
    set_cors_headers,
    unwrap_response,
)


def _config_and_logger_resolved(
    guard: "FlaskAPIGuard",
) -> TypeGuard[SyncGuardMiddlewareProtocol]:
    # the middleware protocol wants a config and a logger, the extension holds
    # them as None until init_app resolves them: that is the only mismatch
    return guard.config is not None and guard.logger is not None


_INIT_OUTAGE_SAMPLE_WINDOW_SECONDS = 60
_INIT_OUTAGE_SAMPLE_KEY = "redis_unavailable_during_initialization"
_init_outage_lock = threading.Lock()
_init_outage_samples: OrderedDict[str, float] = OrderedDict()


def _sample_init_outage_line() -> bool:
    return observe_sampled_key(
        _init_outage_samples,
        _init_outage_lock,
        _INIT_OUTAGE_SAMPLE_KEY,
        window=_INIT_OUTAGE_SAMPLE_WINDOW_SECONDS,
        max_tracked=1,
    )


class FlaskAPIGuard(DecoratorRulesMixin):
    def __init__(
        self,
        app: Flask | None = None,
        *,
        config: "SecurityConfig[SyncGuardRequest] | None" = None,
    ) -> None:
        self.config = config
        self.logger = None
        self.last_cloud_ip_refresh = 0
        self.suspicious_request_counts = {}
        self.last_cleanup = 0
        self.rate_limit_handler = None
        self.guard_decorator = None
        self.geo_ip_handler = None
        self.redis_handler = None
        self.agent_handler = None
        self.agent_degraded = False
        self.security_pipeline = None
        self.event_bus = None
        self.metrics_collector = None
        self.handler_initializer = None
        self.response_factory = None
        self.route_resolver = None
        self.validator = None
        self.bypass_handler = None
        self.behavioral_processor = None
        self._global_throttle_rules = False
        self._cors_handler = None
        self._app = None
        self._initialized = False
        self._declared_problems = None
        self._init_lock = threading.Lock()
        self._guard_response_factory = FlaskResponseFactory()
        self._decorator_unbound_by_the_app = False
        self._decorator_ambiguity = None
        self._alive_decorators_seen = []
        self._decorator_candidates = []
        self._decorator_missing_warned = False
        self._several_places_warned = set()
        # one extension serves each further app through a copy of its own
        self._further_apps = weakref.WeakSet()

        if app is not None:
            self.init_app(app, config=config)

    def init_app(
        self, app: Flask, config: "SecurityConfig[SyncGuardRequest] | None" = None
    ) -> None:
        if self._app is not None and self._app is not app:
            # the first app keeps this object's state; a reset here would swap its
            # config, handlers and pipeline under the requests it is serving
            further = FlaskAPIGuard(config=config or self.config)
            self._further_apps.add(further)
            further.init_app(app)
            return
        self._resolve_config(config)
        resolved = _present(self.config, "config")

        self.logger = setup_custom_logging(
            resolved.custom_log_file, log_format=resolved.log_format
        )
        self.last_cloud_ip_refresh = 0
        self.suspicious_request_counts = {}
        self.last_cleanup = time.time()
        self.rate_limit_handler = RateLimitManager(resolved)
        self._initialized = False
        self._declared_problems = None

        self._configure_security_headers(resolved)
        self._init_geo_ip_handler()
        self._init_redis_handler()
        self._init_agent_handler()
        self._init_core_components()
        self._init_route_resolver()
        self._build_event_bus_and_contexts()

        self._app = app

        app.extensions["flaskapi_guard"] = {
            "guard": self,
            "config": resolved,
            "guard_decorator": self.guard_decorator,
        }

        self._build_security_pipeline()
        self._cors_handler = CorsHandler(resolved) if resolved.enable_cors else None

        app.before_request(self._before_request)
        app.after_request(self._after_request)
        app.teardown_request(self._teardown_request)

    def _redis_unavailable_response(self) -> Response:
        guard_response = self.create_error_response(
            503, "Service temporarily unavailable"
        )
        guard_response.headers["Retry-After"] = "5"
        return unwrap_response(guard_response)

    def _ensure_initialized(self) -> Response | None:
        if not self._initialized:
            with self._init_lock:
                failure = self._initialize_handlers_once()
            if not self._initialized:
                return failure
        self._adopt_a_live_decorator()
        if self.handler_initializer is not None:
            self.handler_initializer.complete_decorator_adoption()
        return None

    def _initialize_handlers_once(self) -> Response | None:
        logger = _present(self.logger, "logger")
        if self._initialized:
            return None
        self._adopt_a_live_decorator_unlocked()
        problems = self._declared_problems
        first = problems is None
        from flask import current_app

        if problems is None:
            problems = declared_path_param_problems(current_app, self.guard_decorator)
            self._declared_problems = problems
        report_declared_path_params(
            _present(self.config, "config"),
            current_app,
            self.guard_decorator,
            problems=problems,
            first=first,
        )
        try:
            self._initialize_handlers()
        except GuardRedisError as e:
            if self.config is not None and self.config.passive_mode:
                if _sample_init_outage_line():
                    logger.error(
                        "Redis unavailable during initialization: %s "
                        "(passive_mode=True, request passed through unguarded)",
                        e,
                    )
                g.guard_init_passthrough = True
                return None
            logger.error("Redis unavailable during initialization: %s", e)
            return self._redis_unavailable_response()
        self._initialized = True
        return None

    def _build_security_pipeline(self) -> None:
        logger = _present(self.logger, "logger")
        from guard_core.sync.core.checks import build_default_pipeline

        middleware = self
        if not _config_and_logger_resolved(middleware):
            raise ValueError("SecurityConfig and logger must be resolved first")
        pipeline = build_default_pipeline(middleware)
        self.security_pipeline = pipeline
        logger.info(
            f"Security pipeline initialized with {len(pipeline)} checks: "
            f"{pipeline.get_check_names()}"
        )

    @property
    def guard_response_factory(self) -> FlaskResponseFactory:
        return self._guard_response_factory

    @property
    def agent_stats(self) -> dict[str, JsonValue]:
        if self.agent_handler is None:
            return {"enabled": False, "degraded": self.agent_degraded}
        handler_stats = self.agent_handler.get_stats()
        return {"enabled": True, "degraded": self.agent_degraded, **handler_stats}

    def resolve_route(
        self, path: str
    ) -> tuple[tuple[object, tuple[tuple[str, str], ...]], ...]:
        from flask import current_app

        url_adapter = self._url_adapter()
        identities: dict[tuple[object, tuple[tuple[str, str], ...]], None] = {}
        for method in url_adapter.allowed_methods(path):
            endpoint, args = url_adapter.match(path, method=method)
            identities[
                (current_app.view_functions.get(endpoint), _path_params(args))
            ] = None
        return tuple(identities)

    def static_file_exists(self, path: str) -> bool:
        from flask import current_app

        matched = self._endpoint_and_args(path)
        if matched is None:
            return False
        endpoint, args = matched
        if endpoint == "static":
            owner: Flask | Blueprint | None = current_app
        elif endpoint.endswith(".static"):
            owner = current_app.blueprints.get(endpoint.removesuffix(".static"))
        else:
            return False
        folder = getattr(owner, "static_folder", None)
        filename = args.get("filename")
        if folder is None or not isinstance(filename, str):
            return False
        served = safe_join(os.fspath(folder), filename)
        return served is not None and os.path.isfile(served)

    def allowed_methods(self, path: str) -> tuple[str, ...]:

        return tuple(self._url_adapter().allowed_methods(path))

    def static_route_prefixes(self) -> tuple[str, ...]:
        from flask import current_app, has_app_context

        if not has_app_context():
            return ("/",)
        return tuple(
            template_route_prefix(rule.rule)
            for rule in current_app.url_map.iter_rules()
        )

    def set_decorator_handler(
        self, decorator_handler: BaseSecurityDecorator | None
    ) -> None:
        # The engine goes first: it can raise, and then nothing here changes. The
        # contexts bind after it returns, so a request on another thread never sees
        # the decorator before its ban manager is injected.
        initializer = self.handler_initializer
        if initializer is not None:
            initializer.adopt_decorator(decorator_handler)
            self.geo_ip_handler = initializer.geo_ip_handler
        self._decorator_unbound_by_the_app = decorator_handler is None
        self._bind_decorator(decorator_handler)
        if initializer is not None and self._initialized:
            initializer.complete_decorator_adoption()
        for further in list(self._further_apps):
            further.set_decorator_handler(decorator_handler)

    def _adopt_a_live_decorator(self) -> None:
        if self.guard_decorator is None and alive_decorators():
            with self._init_lock:
                self._adopt_a_live_decorator_unlocked()

    def _adopt_a_live_decorator_unlocked(self) -> None:
        if self.guard_decorator is not None or self._decorator_unbound_by_the_app:
            return
        alive = alive_decorators()
        if [ref() for ref in self._alive_decorators_seen] != alive:
            self._alive_decorators_seen = [weakref.ref(d) for d in alive]
            self._decorator_candidates = decorators_holding_routes_of(
                _present(self._app, "app"), alive
            )
        candidates = self._decorator_candidates
        if len(candidates) == 1:
            self.set_decorator_handler(candidates[0])
        elif len(candidates) > 1:
            message = ambiguity_message(candidates)
            if message != self._decorator_ambiguity:
                self._decorator_ambiguity = message
                _present(self.logger, "logger").error(message)
            if _present(self.config, "config").fail_on_misconfiguration:
                raise RuntimeError(message)

    def guard_of(self, app: Flask) -> "FlaskAPIGuard":
        """The guard serving ``app``: one extension shared by several apps builds a
        guard per app, and ``config`` and ``agent_stats`` of the extension itself
        describe the first app only."""
        guard = app.extensions.get("flaskapi_guard", {}).get("guard")
        if guard is self or guard in self._further_apps:
            return cast("FlaskAPIGuard", guard)
        raise LookupError("this extension was not initialized for that app")

    def config_of(self, app: Flask) -> "SecurityConfig[SyncGuardRequest]":
        return _present(self.guard_of(app).config, "config")

    def agent_stats_of(self, app: Flask) -> dict[str, JsonValue]:
        return self.guard_of(app).agent_stats

    def _execute_security_pipeline(
        self, guard_request: FlaskGuardRequest
    ) -> Response | None:
        if self.security_pipeline:
            result = self.security_pipeline.execute(guard_request)
            if result is not None:
                return unwrap_response(result)
        return None

    def _populate_guard_state(self, guard_request: FlaskGuardRequest) -> None:
        from flask import current_app, request

        if not request.endpoint:
            guard_request.state.guard_route_unresolved = True
            return
        view_func = current_app.view_functions.get(request.endpoint)
        if not view_func:
            guard_request.state.guard_route_unresolved = True
            return
        guard_request.state.guard_route_template = getattr(
            request.url_rule, "rule", None
        )
        guard_request.state.guard_endpoint_id = endpoint_id_of_view(
            view_func, request.endpoint
        )
        route_ids = route_ids_of_view(view_func, request.method.lower())
        if route_ids:
            guard_request.state.guard_route_id = route_ids[0][1]
            self._warn_once_decorator_missing()
            self._warn_once_decorators_in_several_places(view_func, route_ids)
        if getattr(self.security_pipeline, "needs_route_identity", False):
            guard_request.state.guard_route_identity = (
                view_func,
                _path_params(request.view_args or {}),
            )

    def _handle_preflight(
        self,
        guard_request: FlaskGuardRequest,
        method: str,
        request_headers: dict[str, str],
    ) -> Response | None:
        if self._cors_handler is None:
            return None
        if not is_preflight(method, request_headers):
            return None
        blocking = self._execute_security_pipeline(guard_request)
        if blocking is not None:
            return self._attach_cors_to_blocked(blocking, request_headers)
        preflight = self._cors_handler.build_preflight_response(request_headers)
        return self._build_flask_preflight_response(preflight)

    def _call_view(self, _guard_request: object) -> FlaskGuardResponse:
        from flask import current_app

        # Flask's own dispatch: it raises the routing exception (404, 405,
        # redirect) and answers the automatic OPTIONS as it does without the guard
        rv = current_app.dispatch_request()
        return FlaskGuardResponse(current_app.make_response(rv))

    def _early_response(
        self, early: GuardResponse | None, request_headers: dict[str, str]
    ) -> Response | None:
        if early is None:
            return None
        return self._attach_cors_to_blocked(unwrap_response(early), request_headers)

    def _guard_request_phase(
        self,
        config: SecurityConfig[SyncGuardRequest],
        bypass_handler: BypassHandler,
        route_resolver: RouteConfigResolver,
    ) -> Response | None:
        from flask import request

        init_failure = self._ensure_initialized()
        if g.get("guard_init_passthrough", False):
            return None
        request_headers = dict(request.headers)
        if init_failure is not None:
            return self._attach_cors_to_blocked(init_failure, request_headers)

        g.guard_app_scope_token = hold_app_scope(config)
        g.request_start_time = time.time()
        guard_request = FlaskGuardRequest(request)
        self._populate_guard_state(guard_request)

        preflight_response = self._handle_preflight(
            guard_request, request.method, request_headers
        )
        if preflight_response is not None:
            return preflight_response

        early = self._early_response(
            bypass_handler.handle_passthrough(guard_request, self._call_view),
            request_headers,
        )
        if early is not None:
            return early

        client_ip = extract_client_ip(guard_request, config, self.agent_handler)
        route_config = route_resolver.get_route_config(guard_request)

        guard_request.state.client_ip = client_ip
        guard_request.state.route_config = route_config

        early = self._early_response(
            bypass_handler.handle_security_bypass(
                guard_request, self._call_view, route_config
            ),
            request_headers,
        )
        if early is not None:
            return early

        blocking = self._execute_security_pipeline(guard_request)
        if blocking is not None:
            return self._attach_cors_to_blocked(blocking, request_headers)

        throttled = self._process_behavioral_usage(
            guard_request, client_ip, route_config
        )
        if throttled is not None:
            return self._attach_cors_to_blocked(throttled, request_headers)
        return None

    def _before_request(self) -> Response | None:
        config = self.config
        bypass_handler = self.bypass_handler
        route_resolver = self.route_resolver
        if config is None or bypass_handler is None or route_resolver is None:
            raise RuntimeError("the extension is not initialized")
        early = self._guard_request_phase(config, bypass_handler, route_resolver)
        # The phase holds the scope once lazy init ran; a phase that returned
        # before that point (init failure, passthrough) holds it here.
        if "guard_app_scope_token" not in g:
            g.guard_app_scope_token = hold_app_scope(config)
        if early is None and not g.get("guard_init_passthrough", False):
            g.guard_response_pass = True
        return early

    def _teardown_request(self, error: BaseException | None = None) -> None:
        release_app_scope(g.pop("guard_app_scope_token", None))

    def _after_request(self, response: Response) -> Response:
        response_factory = self.response_factory
        if response_factory is None:
            raise RuntimeError("response_factory is not initialized")
        behavioral_processor = self.behavioral_processor
        if behavioral_processor is None:
            raise RuntimeError("behavioral_processor is not initialized")
        from flask import request

        if not getattr(g, "guard_response_pass", False):
            return response

        start_time = getattr(g, "request_start_time", time.time())
        response_time = time.time() - start_time
        route_config = getattr(g, "route_config", None)

        guard_request = FlaskGuardRequest(request)
        guard_response = FlaskGuardResponse(response)
        result = response_factory.process_response(
            guard_request,
            guard_response,
            response_time,
            route_config,
            process_behavioral_rules=behavioral_processor.process_return_rules,
            process_global_behavioral_rules=(
                behavioral_processor.process_global_return_rules
            ),
        )
        flask_response = unwrap_response(result)

        if self._cors_handler is not None:
            set_cors_headers(
                flask_response,
                self._cors_handler.build_response_headers(dict(request.headers)),
            )

        return flask_response

    def _attach_cors_to_blocked(
        self, response: Response, request_headers: dict[str, str]
    ) -> Response:
        if self._cors_handler is not None:
            set_cors_headers(
                response, self._cors_handler.build_response_headers(request_headers)
            )
        return response

    def _build_flask_preflight_response(
        self, preflight: CorsPreflightResponse
    ) -> Response:
        flask_response = Response(
            preflight.body,
            status=preflight.status_code,
        )
        for k, v in preflight.headers.items():
            flask_response.headers[k] = v
        return flask_response

    def refresh_cloud_ip_ranges(self) -> None:
        config = self.config
        if config is None:
            raise RuntimeError("config is not initialized")

        if not config.block_cloud_providers:
            return

        providers: set[str] = {
            str(provider) for provider in config.block_cloud_providers
        }
        cloud_handler_for(config).refresh_async(providers)
        self.last_cloud_ip_refresh = int(time.time())

    def create_error_response(
        self, status_code: int, default_message: str
    ) -> GuardResponse:
        response_factory = self.response_factory
        if response_factory is None:
            raise RuntimeError("response_factory is not initialized")
        result: GuardResponse = response_factory.create_error_response(
            status_code, default_message
        )
        return result

    def reset(self) -> None:
        rate_limit_handler = _present(self.rate_limit_handler, "rate_limit_handler")
        rate_limit_handler.reset()
