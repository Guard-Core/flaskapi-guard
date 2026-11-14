from flask import Request, Response
from guard_core.sync.decorators.base import RouteConfig

from flaskapi_guard._routing import RoutingMixin
from flaskapi_guard.adapters import (
    FlaskGuardRequest,
    FlaskGuardResponse,
    unwrap_response,
)


class DecoratorRulesMixin(RoutingMixin):
    def _check_time_window(self, time_restrictions: dict[str, str]) -> bool:
        validator = self.validator
        if validator is None:
            raise RuntimeError("validator is not initialized")
        result: bool = validator.check_time_window(time_restrictions)
        return result

    def _check_route_ip_access(
        self, client_ip: str, route_config: RouteConfig
    ) -> bool | None:
        from guard_core.sync.core.checks.helpers import check_route_ip_access

        result: bool | None = check_route_ip_access(client_ip, route_config, self)
        return result

    def _check_user_agent_allowed(
        self, user_agent: str, route_config: RouteConfig | None
    ) -> bool:
        from guard_core.sync.core.checks.helpers import check_user_agent_allowed

        if self.config is None:
            raise ValueError("SecurityConfig must be provided")
        result: bool = check_user_agent_allowed(user_agent, route_config, self.config)
        return result

    def _process_decorator_usage_rules(
        self, request: Request, client_ip: str, route_config: RouteConfig
    ) -> Response | None:
        behavioral_processor = self.behavioral_processor
        if behavioral_processor is None:
            raise RuntimeError("behavioral_processor is not initialized")
        guard_request = FlaskGuardRequest(request)
        refused = behavioral_processor.process_usage_rules(
            guard_request, client_ip, route_config
        )
        return None if refused is None else unwrap_response(refused)

    def _process_decorator_return_rules(
        self,
        request: Request,
        response: Response,
        client_ip: str,
        route_config: RouteConfig,
    ) -> None:
        behavioral_processor = self.behavioral_processor
        if behavioral_processor is None:
            raise RuntimeError("behavioral_processor is not initialized")
        guard_request = FlaskGuardRequest(request)
        guard_response = FlaskGuardResponse(response)
        behavioral_processor.process_return_rules(
            guard_request, guard_response, client_ip, route_config
        )

    def _process_behavioral_usage(
        self,
        guard_request: FlaskGuardRequest,
        client_ip: str,
        route_config: RouteConfig | None,
    ) -> Response | None:
        behavioral_processor = self.behavioral_processor
        if behavioral_processor is None:
            raise RuntimeError("behavioral_processor is not initialized")
        has_route_rules = route_config is not None and bool(route_config.behavior_rules)
        if not client_ip or not (has_route_rules or self._global_throttle_rules):
            return None
        refused = behavioral_processor.process_usage_rules(
            guard_request, client_ip, route_config
        )
        return None if refused is None else unwrap_response(refused)
