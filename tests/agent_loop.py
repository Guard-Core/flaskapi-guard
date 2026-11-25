from guard_agent import GuardAgentHandler, SyncGuardAgentHandler


def close_the_agent_event_loop() -> None:
    """Stop and close the loop of the sync agent handler singleton, and forget it
    and the async handler it wraps.

    The handler runs a loop thread that stop() ends without closing the loop; an
    unclosed loop fails whichever test the garbage collector finalizes it in under
    -W error. The async handler keeps the flush task it started on that loop, so a
    handler built after the loop closed would cancel a task on a closed loop."""
    handler = SyncGuardAgentHandler._instance
    if handler is not None:
        loop = handler._loop
        if loop.is_running():
            loop.call_soon_threadsafe(loop.stop)
            handler._thread.join(timeout=5)
            assert not handler._thread.is_alive(), handler._thread.name
        if not loop.is_running() and not loop.is_closed():
            loop.close()
        SyncGuardAgentHandler._instance = None
    GuardAgentHandler._instance = None
