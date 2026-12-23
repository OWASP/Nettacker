import smtplib

from nettacker.core.lib.base import BaseEngine, BaseLibrary

# Ports where the server expects a TLS handshake right after the TCP connect
# (implicit TLS / SMTPS). On every other port we upgrade with STARTTLS.
IMPLICIT_SMTPS_PORTS = {465}


class SmtpsLibrary(BaseLibrary):
    client = smtplib.SMTP
    implicit_client = smtplib.SMTP_SSL

    def brute_force(self, host, port, username, password, timeout):
        if port in IMPLICIT_SMTPS_PORTS:
            connection = self.implicit_client(host, port, timeout=timeout)
        else:
            connection = self.client(host, port, timeout=timeout)
            connection.starttls()
        try:
            connection.login(username, password)
        finally:
            connection.close()
        return {
            "host": host,
            "port": port,
            "username": username,
            "password": password,
        }


class SmtpsEngine(BaseEngine):
    library = SmtpsLibrary
