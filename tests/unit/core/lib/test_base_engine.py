from unittest.mock import patch

import nettacker.core.lib.base as base_module
from nettacker.core.lib.base import BaseEngine


def test_get_dependent_results_returns_immediately_when_event_found():
    engine = BaseEngine()
    found_event = '{"response": {"conditions_results": {"content": ["42"]}}}'

    with patch.object(base_module, "find_temp_events", return_value=found_event) as mock_find:
        with patch.object(base_module.time, "sleep") as mock_sleep:
            events = engine.get_dependent_results_from_database(
                "target", "module", "scan_id", "event_name", port=80
            )

    assert events == [{"content": ["42"]}]
    mock_find.assert_called_once_with("target", "module", "scan_id", "event_name", port=80)
    mock_sleep.assert_not_called()


def test_get_dependent_results_times_out_instead_of_hanging_forever():
    """Previously this loop was a bare `while True`, so a producer event that
    never arrives (a failed/timed-out request, for instance) left the
    dependent step's thread waiting forever. It must now give up after
    DEPENDENT_EVENT_WAIT_TIMEOUT and return an empty placeholder instead."""
    engine = BaseEngine()

    with patch.object(base_module, "find_temp_events", return_value=[]):
        with patch.object(base_module, "DEPENDENT_EVENT_WAIT_TIMEOUT", 0):
            with patch.object(base_module.time, "sleep"):
                events = engine.get_dependent_results_from_database(
                    "target", "module", "scan_id", "event_name"
                )

    assert events == [{}]


def test_get_dependent_results_passes_port_through_for_each_event_name():
    engine = BaseEngine()

    with patch.object(
        base_module,
        "find_temp_events",
        return_value='{"response": {"conditions_results": {}}}',
    ) as mock_find:
        with patch.object(base_module.time, "sleep"):
            engine.get_dependent_results_from_database(
                "target", "module", "scan_id", "event_a,event_b", port=8080
            )

    assert mock_find.call_count == 2
    for call in mock_find.call_args_list:
        assert call.kwargs["port"] == 8080
