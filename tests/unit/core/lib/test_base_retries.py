import nettacker.core.lib.base as base_module
from nettacker.core.lib.base import BaseEngine


class _FakeLibrary:
    def ping(self, **kwargs):
        return ["pong"]


class _Engine(BaseEngine):
    def library(self):
        return _FakeLibrary()


def _sub_step():
    return {
        "method": "ping",
        "response": {"condition_type": "wordpress", "conditions": {}},
        "host": "127.0.0.1",
    }


def test_run_with_zero_retries_returns_no_response_instead_of_raising():
    """A zero-attempt configuration must not leave `response` unbound."""
    sub_step = _sub_step()

    _Engine().run(
        sub_step,
        "ping_module",
        "127.0.0.1",
        "scan-id",
        {"retries": 0},
        0,
        0,
        0,
        0,
        1,
    )

    assert sub_step["response"]["conditions_results"] == []


def test_run_with_one_retry_keeps_the_library_response(monkeypatch):
    monkeypatch.setattr(base_module, "submit_logs_to_db", lambda event: None)
    sub_step = _sub_step()

    _Engine().run(
        sub_step,
        "ping_module",
        "127.0.0.1",
        "scan-id",
        {"retries": 1},
        0,
        0,
        0,
        0,
        1,
    )

    assert sub_step["response"]["conditions_results"] == ["pong"]
