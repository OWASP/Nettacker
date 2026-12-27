import smtplib
from unittest.mock import MagicMock, call, patch

import pytest

from nettacker.core.lib.smtp import SmtpLibrary
from nettacker.core.lib.smtps import SmtpsLibrary

HOST = "unused.invalid"
USERNAME = "test"
PASSWORD = "test"
TIMEOUT = 5

LIBRARIES = [
    (SmtpLibrary, 25),
    (SmtpsLibrary, 465),
]

def operations_for(library):
    if library is SmtpsLibrary:
        return ["starttls", "login"]
    return ["login"]


@pytest.mark.parametrize("library,port", LIBRARIES)
def test_connection_closed_on_exception(library, port):
    original_error = smtplib.SMTPAuthenticationError(535, "Authentication failed")
    for operation in operations_for(library):
        connection = MagicMock(spec=library.client)
        getattr(connection, operation).side_effect = original_error

        with patch.object(library, "client", return_value=connection):
            with pytest.raises(smtplib.SMTPAuthenticationError) as exc_info:
                library().brute_force(HOST, port, USERNAME, PASSWORD, TIMEOUT)

        assert exc_info.value is original_error
        connection.close.assert_called_once_with()

@pytest.mark.parametrize("library,port", LIBRARIES)
def test_cleanup_failure_preserves_original_exception(library, port):
    original_error = smtplib.SMTPAuthenticationError(535, "Authentication failed")
    for operation in operations_for(library):
        connection = MagicMock(spec=library.client)
        getattr(connection, operation).side_effect = original_error
        connection.close.side_effect = OSError("Cleanup failed")

        with patch.object(library, "client", return_value=connection):
            with pytest.raises(smtplib.SMTPAuthenticationError) as exc_info:
                library().brute_force(HOST, port, USERNAME, PASSWORD, TIMEOUT)

        assert exc_info.value is original_error
        connection.close.assert_called_once_with()

@pytest.mark.parametrize("library,port", LIBRARIES)
def test_successful_authentication_behavior(library, port):
    connection = MagicMock(spec=library.client)

    with patch.object(library, "client", return_value=connection) as mock_client:
        result = library().brute_force(HOST, port, USERNAME, PASSWORD, TIMEOUT)

    mock_client.assert_called_once_with(HOST, port, timeout=TIMEOUT)

    assert result == {
        "host": HOST,
        "port": port,
        "username": USERNAME,
        "password": PASSWORD,
    }

    expected_calls = [call.starttls()] if library is SmtpsLibrary else []
    expected_calls += [call.login(USERNAME, PASSWORD), call.close()]
    assert connection.method_calls == expected_calls

@pytest.mark.parametrize("library,port", LIBRARIES)
def test_constructor_failure_preserves_original_exception(library, port):
    original_error = TimeoutError("Connection failed")

    with patch.object(library, "client", side_effect=original_error) as mock_client:
        with pytest.raises(TimeoutError) as exc_info:
            library().brute_force(HOST, port, USERNAME, PASSWORD, TIMEOUT)

    assert exc_info.value is original_error
    mock_client.assert_called_once_with(HOST, port, timeout=TIMEOUT)
