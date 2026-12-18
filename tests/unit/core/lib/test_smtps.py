import smtplib
from unittest.mock import patch

import pytest

from nettacker.core.lib.smtps import SmtpsLibrary


class TestSmtpsLibrary:
    def test_clients(self):
        assert SmtpsLibrary.client is smtplib.SMTP
        assert SmtpsLibrary.implicit_client is smtplib.SMTP_SSL

    @patch.object(SmtpsLibrary, "client")
    @patch.object(SmtpsLibrary, "implicit_client")
    def test_port_465_uses_implicit_tls(self, mock_ssl, mock_plain):
        result = SmtpsLibrary().brute_force("10.0.0.1", 465, "admin", "pw", timeout=3)

        mock_ssl.assert_called_once_with("10.0.0.1", 465, timeout=3)
        mock_ssl.return_value.starttls.assert_not_called()
        mock_ssl.return_value.login.assert_called_once_with("admin", "pw")
        mock_plain.assert_not_called()
        assert result == {"host": "10.0.0.1", "port": 465, "username": "admin", "password": "pw"}

    @pytest.mark.parametrize("port", [25, 587, 2525])
    @patch.object(SmtpsLibrary, "client")
    @patch.object(SmtpsLibrary, "implicit_client")
    def test_other_ports_use_starttls(self, mock_ssl, mock_plain, port):
        SmtpsLibrary().brute_force("10.0.0.1", port, "admin", "pw", timeout=3)

        mock_plain.assert_called_once_with("10.0.0.1", port, timeout=3)
        mock_plain.return_value.starttls.assert_called_once()
        mock_plain.return_value.login.assert_called_once_with("admin", "pw")
        mock_ssl.assert_not_called()

    @patch.object(SmtpsLibrary, "implicit_client")
    def test_connection_closed_when_login_fails(self, mock_ssl):
        mock_ssl.return_value.login.side_effect = smtplib.SMTPAuthenticationError(535, b"no")

        with pytest.raises(smtplib.SMTPAuthenticationError):
            SmtpsLibrary().brute_force("10.0.0.1", 465, "admin", "bad", timeout=3)

        mock_ssl.return_value.close.assert_called_once()
