from collections.abc import Mapping

from flask import Request
from werkzeug.exceptions import HTTPException
from werkzeug.routing import MapAdapter

from flaskapi_guard._decorator_binding import DecoratorBindingMixin
from flaskapi_guard.adapters import (
    FlaskGuardRequest,
)


def _path_params(values: Mapping[str, object]) -> tuple[tuple[str, str], ...]:
    return tuple(sorted((name, str(value)) for name, value in values.items()))


class RoutingMixin(DecoratorBindingMixin):
    def _url_adapter(self) -> MapAdapter:
        """The URL map bound as Flask binds it for the request being served, so a
        subdomain or `host_matching` route is found; unbound outside a request."""
        from flask import current_app, has_request_context, request

        adapter = current_app.create_url_adapter(
            request if has_request_context() else None
        )
        return adapter or current_app.url_map.bind("")

    def _endpoint_and_args(self, path: str) -> tuple[str, Mapping[str, object]] | None:
        from flask import has_request_context, request

        if has_request_context() and request.endpoint and request.path == path:
            return request.endpoint, request.view_args or {}
        try:
            endpoint, args = self._url_adapter().match(path, method="GET")
        except HTTPException:
            return None
        return endpoint, args

    def _get_endpoint_id(self, request: Request) -> str:
        behavioral_processor = self.behavioral_processor
        if behavioral_processor is None:
            raise RuntimeError("behavioral_processor is not initialized")
        guard_request = FlaskGuardRequest(request)
        result: str = behavioral_processor.get_endpoint_id(guard_request)
        return result
