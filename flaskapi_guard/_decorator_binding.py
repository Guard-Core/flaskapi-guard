from guard_core.sync.decorators.base import BaseSecurityDecorator

from flaskapi_guard._initialization import InitializationMixin
from flaskapi_guard._state import _present


class DecoratorBindingMixin(InitializationMixin):
    def _warn_once_decorator_missing(self) -> None:
        if self.guard_decorator is not None or self._decorator_missing_warned:
            return
        self._decorator_missing_warned = True
        _present(self.logger, "logger").warning(
            "A decorated view was reached but no decorator is registered with "
            "FlaskAPIGuard, so its route decorators are not enforced. Build the "
            "decorator with flaskapi_guard.SecurityDecorator (adopted "
            "automatically when it is the only one alive) or call "
            "set_decorator_handler with it."
        )

    def _warn_once_decorators_in_several_places(
        self, view: object, route_ids: list[tuple[str, str]]
    ) -> None:
        if (
            len({rid for _, rid in route_ids}) < 2
            or view in self._several_places_warned
        ):
            return
        self._several_places_warned.add(view)
        _present(self.logger, "logger").warning(
            "Route decorators are applied to %s of %s: their rules are not merged, "
            "only those of %s are enforced. Apply the decorators in one place.",
            ", ".join(place for place, _ in route_ids),
            getattr(view, "__qualname__", view),
            route_ids[0][0],
        )

    def _bind_decorator(self, decorator: BaseSecurityDecorator | None) -> None:
        self.guard_decorator = decorator
        self._hand_decorator_to_the_contexts(decorator)
        self._publish_decorator_in_the_extension(decorator)

    def _hand_decorator_to_the_contexts(
        self, decorator: BaseSecurityDecorator | None
    ) -> None:
        initializer = self.handler_initializer
        if self.route_resolver:
            self.route_resolver.context.guard_decorator = decorator
        if self.behavioral_processor:
            behavioral = self.behavioral_processor.context
            behavioral.guard_decorator = decorator
            if initializer is not None:
                behavioral.behavior_tracker = initializer.behavior_tracker
        if self.response_factory:
            self.response_factory.context.guard_decorator = decorator

    def _publish_decorator_in_the_extension(
        self, decorator: BaseSecurityDecorator | None
    ) -> None:
        if self._app is None:
            return
        ext = self._app.extensions.get("flaskapi_guard")
        if isinstance(ext, dict):
            ext["guard_decorator"] = decorator
