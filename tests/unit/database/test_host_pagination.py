"""Regression tests for issue #1895: host pagination ordered by the newest event per target."""

import json
from datetime import datetime, timedelta
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from nettacker.database.db import last_host_logs, search_logs
from nettacker.database.models import Base, HostsLog

BASE_DATE = datetime(2026, 1, 1, 12, 0, 0)
SCAN_ID = "scan-1895"


def _add_event(session, target, minutes, port, event):
    session.add(
        HostsLog(
            target=target,
            date=BASE_DATE + timedelta(minutes=minutes),
            module_name="port_scan",
            scan_unique_id=SCAN_ID,
            port=json.dumps(port),
            event=json.dumps(event),
            json_event=json.dumps({"port": port, "event": event}),
        )
    )
    session.commit()


@pytest.fixture
def session():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    db_session = sessionmaker(bind=engine)()

    for i in range(12):
        _add_event(db_session, f"host-{i}", i, 80, {"status": "open", "port": 80})
    # A newer event for host-0, scanned again after every other target.
    _add_event(db_session, "host-0", 60, 443, {"status": "open", "port": 443})

    with patch("nettacker.database.db.create_connection", return_value=db_session):
        yield db_session

    db_session.close()
    engine.dispose()


def _targets(result):
    return [host["target"] for host in result]


EXPECTED_PAGE_1 = ["host-0"] + [f"host-{i}" for i in range(11, 2, -1)]
EXPECTED_PAGE_2 = ["host-2", "host-1"]


def test_last_host_logs_orders_targets_by_newest_event(session):
    assert _targets(last_host_logs(1)) == EXPECTED_PAGE_1
    assert _targets(last_host_logs(2)) == EXPECTED_PAGE_2


def test_last_host_logs_reports_newest_date_and_module_names(session):
    host_0 = last_host_logs(1)[0]

    assert host_0["target"] == "host-0"
    assert host_0["info"]["module_name"] == ["port_scan"]
    assert host_0["info"]["date"] == BASE_DATE + timedelta(minutes=60)


def test_search_logs_orders_targets_by_newest_matching_event(session):
    assert _targets(search_logs(1, "host")) == EXPECTED_PAGE_1
    assert _targets(search_logs(2, "host")) == EXPECTED_PAGE_2


def test_search_logs_matches_on_date(session):
    assert _targets(search_logs(1, "2026-01-01 13:00")) == ["host-0"]


def test_search_logs_returns_each_event_group_once_newest_first(session):
    # Same module, port, scan and event as the +60 event, so it falls in the same group.
    _add_event(session, "host-0", 61, 443, {"status": "open", "port": 443})

    host_0 = search_logs(1, "host-0")[0]

    assert host_0["target"] == "host-0"
    assert host_0["info"]["event"] == [
        {"status": "open", "port": 443},
        {"status": "open", "port": 80},
    ]
    assert host_0["info"]["port"] == [443, 80]
    assert host_0["info"]["date"] == [
        BASE_DATE + timedelta(minutes=61),
        BASE_DATE,
    ]
