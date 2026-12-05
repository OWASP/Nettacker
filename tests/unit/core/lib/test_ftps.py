import ftplib
from unittest.mock import MagicMock, patch

from nettacker.core.lib.ftp import FtpEngine, FtpLibrary
from nettacker.core.lib.ftps import FtpsEngine, FtpsLibrary, ImplicitFtpTls


class TestFtpsEngine:
    def test_engine_has_correct_library(self):
        assert FtpsEngine.library == FtpsLibrary

    def test_engine_subclasses_ftp_engine(self):
        assert issubclass(FtpsEngine, FtpEngine)


class TestFtpsLibrary:
    def test_library_subclasses_ftp_library(self):
        assert issubclass(FtpsLibrary, FtpLibrary)

    def test_client_is_ftp_tls(self):
        assert FtpsLibrary.client is ftplib.FTP_TLS

    @patch.object(FtpsLibrary, "client")
    def test_brute_force_uses_ftp_tls_client(self, mock_ftp_tls_class):
        mock_connection = MagicMock(spec=ftplib.FTP_TLS)
        mock_ftp_tls_class.return_value = mock_connection

        lib = FtpsLibrary()
        lib.brute_force("10.0.0.1", 21, "user", "pass", timeout=30)

        mock_ftp_tls_class.assert_called_once_with(timeout=30)


class TestFtpsImplicitTls:
    @patch.object(FtpsLibrary, "client")
    @patch.object(FtpsLibrary, "implicit_client")
    def test_port_990_uses_implicit_tls_client(self, mock_implicit, mock_explicit):
        lib = FtpsLibrary()
        lib.brute_force("10.0.0.1", 990, "user", "pass", timeout=3)

        mock_implicit.assert_called_once_with(timeout=3)
        mock_implicit.return_value.connect.assert_called_once_with("10.0.0.1", 990)
        mock_implicit.return_value.login.assert_called_once_with("user", "pass")
        mock_explicit.assert_not_called()

    @patch.object(FtpsLibrary, "client")
    @patch.object(FtpsLibrary, "implicit_client")
    def test_other_ports_use_explicit_tls_client(self, mock_implicit, mock_explicit):
        lib = FtpsLibrary()
        lib.brute_force("10.0.0.1", 21, "user", "pass", timeout=3)

        mock_explicit.assert_called_once_with(timeout=3)
        mock_implicit.assert_not_called()

    @patch.object(FtpsLibrary, "implicit_client")
    def test_connection_closed_when_login_fails(self, mock_implicit):
        mock_implicit.return_value.login.side_effect = ftplib.error_perm("530 Login incorrect")

        lib = FtpsLibrary()
        try:
            lib.brute_force("10.0.0.1", 990, "user", "wrong", timeout=3)
        except ftplib.error_perm:
            pass

        mock_implicit.return_value.close.assert_called_once()

    @patch("nettacker.core.lib.ftps.socket.create_connection")
    def test_implicit_client_wraps_socket_before_reading_greeting(self, mock_create_connection):
        raw_sock = MagicMock()
        mock_create_connection.return_value = raw_sock
        tls_sock = MagicMock()
        tls_sock.makefile.return_value.readline.return_value = "220 ready\r\n"

        client = ImplicitFtpTls(timeout=3)
        client.context = MagicMock()
        client.context.wrap_socket.return_value = tls_sock

        welcome = client.connect("10.0.0.1", 990)

        mock_create_connection.assert_called_once_with(("10.0.0.1", 990), 3, source_address=None)
        client.context.wrap_socket.assert_called_once_with(raw_sock, server_hostname="10.0.0.1")
        # The greeting must be read from the TLS socket, never from the raw TCP socket.
        tls_sock.makefile.assert_called_once()
        raw_sock.makefile.assert_not_called()
        assert client.sock is tls_sock
        assert welcome.startswith("220")
