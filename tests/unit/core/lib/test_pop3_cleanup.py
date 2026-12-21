import poplib
from unittest.mock import MagicMock, call, patch

import pytest

from nettacker.core.lib.pop3 import Pop3Library
from nettacker.core.lib.pop3s import Pop3sLibrary

HOST = "unused.invalid"
USERNAME = "test"
PASSWORD = "test"
TIMEOUT = 5

LIBRARIES = [
    (Pop3Library, 110),
    (Pop3sLibrary, 995),
]


@pytest.mark.parametrize("library,port", LIBRARIES)
@pytest.mark.parametrize("operation", ["user", "pass_", "quit"])
def test_connection_closed_on_exception(library, port, operation):
    connection = MagicMock(spec=library.client)
    original_error = poplib.error_proto("Operation failed")

    getattr(connection, operation).side_effect = original_error

    with patch.object(library, "client", return_value=connection):
        with pytest.raises(poplib.error_proto) as exc_info:
            library().brute_force(HOST, port, USERNAME, PASSWORD, TIMEOUT)

    assert exc_info.value is original_error
    connection.close.assert_called_once_with()


@pytest.mark.parametrize("library,port", LIBRARIES)
@pytest.mark.parametrize("operation", ["user", "pass_", "quit"])
def test_cleanup_failure_preserves_original_exception(library, port, operation):
    connection = MagicMock(spec=library.client)
    original_error = poplib.error_proto("Operation failed")

    getattr(connection, operation).side_effect = original_error
    connection.close.side_effect = OSError("Cleanup failed")

    with patch.object(library, "client", return_value=connection):
        with pytest.raises(poplib.error_proto) as exc_info:
            library().brute_force(HOST, port, USERNAME, PASSWORD, TIMEOUT)

    assert exc_info.value is original_error
    connection.close.assert_called_once_with()


@pytest.mark.parametrize("library,port", LIBRARIES)
def test_successful_authentication_behavior(library, port):
    connection = MagicMock(spec=library.client)

    with patch.object(library, "client", return_value=connection) as mock_client:
        result = library().brute_force(HOST, port, USERNAME, PASSWORD, TIMEOUT)

    mock_client.assert_called_once_with(HOST, port=port, timeout=TIMEOUT)

    assert result == {
        "host": HOST,
        "port": port,
        "username": USERNAME,
        "password": PASSWORD,
    }

    assert connection.method_calls == [
        call.user(USERNAME),
        call.pass_(PASSWORD),
        call.quit(),
    ]

    connection.close.assert_not_called()


@pytest.mark.parametrize("library,port", LIBRARIES)
def test_constructor_failure_preserves_original_exception(library, port):
    original_error = TimeoutError("Connection failed")

    with patch.object(library, "client", side_effect=original_error) as mock_client:
        with pytest.raises(TimeoutError) as exc_info:
            library().brute_force(HOST, port, USERNAME, PASSWORD, TIMEOUT)

    assert exc_info.value is original_error

    mock_client.assert_called_once_with(HOST, port=port, timeout=TIMEOUT)
