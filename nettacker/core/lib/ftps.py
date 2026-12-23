import ftplib
import socket

from nettacker.core.lib.ftp import FtpEngine, FtpLibrary

# Ports where the server expects a TLS handshake right after the TCP connect
# (implicit FTPS). On every other port we use explicit FTPS (AUTH TLS).
IMPLICIT_FTPS_PORTS = {990}


class ImplicitFtpTls(ftplib.FTP_TLS):
    """FTP_TLS that wraps the control connection in TLS before reading the greeting.

    ftplib.FTP_TLS only supports explicit FTPS: it connects in plaintext and upgrades
    with AUTH TLS during login(). An implicit FTPS server (port 990) waits for a TLS
    ClientHello first, so the plaintext greeting read never succeeds.
    """

    def connect(self, host="", port=0, timeout=-999, source_address=None):
        if host != "":
            self.host = host
        if port > 0:
            self.port = port
        if timeout != -999:
            self.timeout = timeout
        if self.timeout is not None and not self.timeout:
            raise ValueError("Non-blocking socket (timeout=0) is not supported")
        if source_address is not None:
            self.source_address = source_address
        sock = socket.create_connection(
            (self.host, self.port), self.timeout, source_address=self.source_address
        )
        self.sock = self.context.wrap_socket(sock, server_hostname=self.host)
        self.af = self.sock.family
        self.file = self.sock.makefile("r", encoding=self.encoding)
        self.welcome = self.getresp()
        return self.welcome


class FtpsLibrary(FtpLibrary):
    client = ftplib.FTP_TLS
    implicit_client = ImplicitFtpTls

    def brute_force(self, host, port, username, password, timeout):
        client = self.implicit_client if port in IMPLICIT_FTPS_PORTS else self.client
        connection = client(timeout=timeout)
        try:
            connection.connect(host, port)
            connection.login(username, password)
        finally:
            connection.close()

        return {
            "host": host,
            "port": port,
            "username": username,
            "password": password,
        }


class FtpsEngine(FtpEngine):
    library = FtpsLibrary
