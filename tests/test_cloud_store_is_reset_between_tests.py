from guard_core.sync.handlers.cloud_handler import cloud_handler
from guard_core.sync.handlers.cloud_ip_stores import InMemoryCloudIpStore


def test_the_shared_cloud_manager_starts_a_test_with_its_in_memory_store() -> None:
    assert isinstance(cloud_handler._store, InMemoryCloudIpStore)
