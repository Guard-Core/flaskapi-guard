import logging

from guard_core.models import SecurityConfig
from guard_core.sync import apply_security_headers_settings
from guard_core.sync.adapter_support import (
    initialize_agent_handler,
)
from guard_core.sync.core.behavioral import BehavioralContext, BehavioralProcessor
from guard_core.sync.core.bypass import BypassContext, BypassHandler
from guard_core.sync.core.events import MetricsCollector, SecurityEventBus
from guard_core.sync.core.initialization import HandlerInitializer
from guard_core.sync.core.responses import ErrorResponseFactory, ResponseContext
from guard_core.sync.core.routing import RouteConfigResolver, RoutingContext
from guard_core.sync.core.validation import RequestValidator, ValidationContext
from guard_core.sync.handlers.security_headers_handler import security_headers_manager
from guard_core.sync.protocols.agent_protocol import SyncAgentHandlerProtocol
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

from flaskapi_guard._agent_exit import _load_agent_handler_class, _stop_agent_at_exit
from flaskapi_guard._state import FlaskGuardState, _present


class InitializationMixin(FlaskGuardState):
    def _resolve_config(
        self, config: "SecurityConfig[SyncGuardRequest] | None"
    ) -> None:
        if config is not None:
            self.config = config
        elif self.config is None:
            raise ValueError("SecurityConfig must be provided")

    def _init_geo_ip_handler(self) -> None:
        # The handler is resolved for this tree by HandlerInitializer, which takes
        # config.geo_ip_handler as configured (v4.4.0 accepted any object here).
        self.geo_ip_handler = None

    def _init_redis_handler(self) -> None:
        config = _present(self.config, "config")
        self.redis_handler = None
        if config.enable_redis:
            from guard_core.sync.handlers.redis_handler import RedisManager

            self.redis_handler = RedisManager(config)

    def _init_agent_handler(self) -> None:
        config = _present(self.config, "config")
        logger = _present(self.logger, "logger")
        self.agent_handler, self.agent_degraded = initialize_agent_handler(
            config,
            logger,
            _load_agent_handler_class,
            "pip install flaskapi-guard[agent]",
        )
        if self.agent_handler is not None:
            self._register_agent_stop_at_exit(self.agent_handler, logger)

    def _register_agent_stop_at_exit(
        self, handler: SyncAgentHandlerProtocol, logger: logging.Logger
    ) -> None:
        # The agent is already running here, so a failed registration stops it.
        try:
            _stop_agent_at_exit(handler, logger)
        except Exception:
            handler.stop()
            raise

    def _init_core_components(self) -> None:
        config = _present(self.config, "config")
        _present(self.logger, "logger")

        self.handler_initializer = HandlerInitializer(
            config=config,
            redis_handler=self.redis_handler,
            agent_handler=self.agent_handler,
            geo_ip_handler=config.geo_ip_handler,
            rate_limit_handler=self.rate_limit_handler,
            guard_decorator=self.guard_decorator,
            adapter="flaskapi-guard",
        )
        self.geo_ip_handler = self.handler_initializer.geo_ip_handler

    def _init_route_resolver(self) -> None:
        config = _present(self.config, "config")
        logger = _present(self.logger, "logger")

        routing_context = RoutingContext(
            config=config,
            logger=logger,
            guard_decorator=self.guard_decorator,
        )
        self.route_resolver = RouteConfigResolver(routing_context)

    def _build_event_bus_and_contexts(self) -> None:
        config = _present(self.config, "config")
        logger = _present(self.logger, "logger")
        route_resolver = _present(self.route_resolver, "route_resolver")
        handler_initializer = _present(self.handler_initializer, "handler_initializer")

        if handler_initializer.composite_handler is not None:
            self.event_bus = handler_initializer.build_event_bus(
                geo_ip_handler=self.geo_ip_handler
            )
            self.metrics_collector = handler_initializer.build_metrics_collector()
        else:
            self.event_bus = SecurityEventBus(
                self.agent_handler, config, self.geo_ip_handler
            )
            self.metrics_collector = MetricsCollector(self.agent_handler, config)

        response_context = ResponseContext(
            config=config,
            logger=logger,
            metrics_collector=self.metrics_collector,
            agent_handler=self.agent_handler,
            redis_handler=self.redis_handler,
            guard_decorator=self.guard_decorator,
            response_factory=self._guard_response_factory,
        )
        self.response_factory = ErrorResponseFactory(response_context)

        validation_context = ValidationContext(
            config=config,
            logger=logger,
            event_bus=self.event_bus,
        )
        self.validator = RequestValidator(validation_context)

        bypass_context = BypassContext(
            config=config,
            logger=logger,
            event_bus=self.event_bus,
            route_resolver=route_resolver,
            response_factory=self.response_factory,
            validator=self.validator,
        )
        self.bypass_handler = BypassHandler(bypass_context)

        behavioral_context = BehavioralContext(
            config=config,
            logger=logger,
            event_bus=self.event_bus,
            guard_decorator=self.guard_decorator,
            behavior_tracker=handler_initializer.behavior_tracker,
            middleware=self,
        )
        self.behavioral_processor = BehavioralProcessor(behavioral_context)
        self._global_throttle_rules = any(
            rule.action == "throttle" for rule in config.global_behavior_rules
        )

    def _initialize_handlers(self) -> None:
        handler_initializer = _present(self.handler_initializer, "handler_initializer")
        handler_initializer.initialize_redis_handlers()
        self.geo_ip_handler = handler_initializer.geo_ip_handler
        handler_initializer.initialize_agent_integrations()

        if handler_initializer.composite_handler is not None:
            self.agent_handler = handler_initializer.composite_handler
            self._build_event_bus_and_contexts()

    def _configure_security_headers(
        self, config: "SecurityConfig[SyncGuardRequest]"
    ) -> None:
        apply_security_headers_settings(security_headers_manager, config)
