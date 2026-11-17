import atexit
import logging
import threading
from collections.abc import Callable
from typing import TYPE_CHECKING

from guard_core.sync.protocols.agent_protocol import SyncAgentHandlerProtocol

if TYPE_CHECKING:
    from guard_agent import AgentConfig

# How long process exit waits for an agent to flush and stop: its own stop() retries
# a refused endpoint for 14 s and a black-holed one for over a minute.
_AGENT_EXIT_WAIT_SECONDS = 5.0
# Keyed by id() while the registry holds the handler, so an id is never reused while
# it is registered and any handler type (slotted, unhashable, equal to another) works.
_agent_exit_registered: dict[int, SyncAgentHandlerProtocol] = {}
# The hook registered for each handler, so a user stop() can unregister exactly its
# own callback (equal handlers make the registered arguments compare equal).
_agent_exit_hooks: dict[
    int, Callable[[SyncAgentHandlerProtocol, float, logging.Logger], None]
] = {}
_agent_exit_lock = threading.Lock()


def _agent_already_stopped(handler: SyncAgentHandlerProtocol) -> bool:
    """True when the handler's loop thread has ended or its loop is closed (the
    user stopped it): a second stop() would wait on a loop that never runs."""
    thread = getattr(handler, "_thread", None)
    loop = getattr(handler, "_loop", None)
    return (thread is not None and not thread.is_alive()) or (
        loop is not None and loop.is_closed()
    )


def _stop_agent_within(
    handler: SyncAgentHandlerProtocol, seconds: float, logger: logging.Logger
) -> None:
    if _agent_already_stopped(handler):
        return

    def stop() -> None:
        try:
            handler.stop()
        except Exception as error:
            logger.error("Guard Agent did not stop cleanly at exit: %s", error)

    worker = threading.Thread(target=stop, name="guard-agent-exit", daemon=True)
    worker.start()
    worker.join(seconds)
    if worker.is_alive():
        logger.warning(
            "Guard Agent did not finish flushing within %.1f s at exit: the events "
            "it still held are dropped",
            seconds,
        )


def _release_agent_at_exit(handler: SyncAgentHandlerProtocol) -> None:
    """Drop a stopped handler from the exit registry and unregister its hook, so
    stopping the agent releases the handler instead of holding it until exit."""
    with _agent_exit_lock:
        hook = _agent_exit_hooks.pop(id(handler), None)
        _agent_exit_registered.pop(id(handler), None)
    if hook is not None:
        atexit.unregister(hook)


def _release_when_the_user_stops(handler: SyncAgentHandlerProtocol) -> None:
    """Wrap the handler's own stop so a user stop releases it once it returned. A
    stop that raised keeps the registration, so exit still tries to stop the agent.
    A slotted handler cannot carry the override, so its entry stays and the exit
    hook's already-stopped skip keeps it cheap."""
    original_stop = handler.stop

    def stop() -> None:
        original_stop()
        _release_agent_at_exit(handler)

    try:
        object.__setattr__(handler, "stop", stop)
    except AttributeError:
        return


def _stop_agent_at_exit(
    handler: SyncAgentHandlerProtocol, logger: logging.Logger
) -> None:
    """Flush and stop the agent once at process exit, waiting at most
    `_AGENT_EXIT_WAIT_SECONDS`. Registered once per handler; a later user stop()
    releases the handler and its hook."""

    def hook(
        stopping: SyncAgentHandlerProtocol, seconds: float, hook_logger: logging.Logger
    ) -> None:
        _stop_agent_within(stopping, seconds, hook_logger)

    with _agent_exit_lock:
        if id(handler) in _agent_exit_registered:
            return
        _agent_exit_registered[id(handler)] = handler
        _agent_exit_hooks[id(handler)] = hook
    try:
        atexit.register(hook, handler, _AGENT_EXIT_WAIT_SECONDS, logger)
    except BaseException:
        _release_agent_at_exit(handler)
        raise
    _release_when_the_user_stops(handler)


def _load_agent_handler_class() -> Callable[["AgentConfig"], SyncAgentHandlerProtocol]:
    from guard_agent import SyncGuardAgentHandler

    return SyncGuardAgentHandler
