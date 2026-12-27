import smtplib
from contextlib import suppress

from nettacker.core.lib.base import BaseEngine, BaseLibrary


class SmtpsLibrary(BaseLibrary):
    client = smtplib.SMTP

    def brute_force(self, host, port, username, password, timeout):
        connection = self.client(host, port, timeout=timeout)
        try:
            connection.starttls()
            connection.login(username, password)
        except Exception:
            with suppress(Exception):
                connection.close()
            raise
        connection.close()
        return {
            "host": host,
            "port": port,
            "username": username,
            "password": password,
        }


class SmtpsEngine(BaseEngine):
    library = SmtpsLibrary
