"""Regression test: IMAP STARTTLS must send the whole certificate chain.

The SMTP STARTTLS path loads the configured PEM with
``ssl.SSLContext.load_cert_chain``, which sends every certificate in the
file. The IMAP path used Twisted's ``DefaultOpenSSLContextFactory``, whose
context only calls ``Context.use_certificate_file``: it reads the first
certificate of the PEM and drops the intermediates. A client that does not
already trust the intermediate certificate then fails to verify the IMAP
connection (#1314).
"""
import os
import socket
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from OpenSSL import SSL, crypto

import imap_server
from config import settings


def _name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _certificate(subject, issuer_name, issuer_key, public_key, is_ca):
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    return builder.sign(issuer_key, hashes.SHA256())


class IMAPTLSChainTest(unittest.TestCase):
    """The IMAP TLS context must serve the intermediate from the PEM file."""

    def setUp(self):
        root_key = _key()
        self.root = _certificate(
            _name("root"), _name("root"), root_key, root_key.public_key(), True
        )
        intermediate_key = _key()
        intermediate = _certificate(
            _name("intermediate"),
            self.root.subject,
            root_key,
            intermediate_key.public_key(),
            True,
        )
        leaf_key = _key()
        leaf = _certificate(
            _name("localhost"),
            intermediate.subject,
            intermediate_key,
            leaf_key.public_key(),
            False,
        )

        directory = tempfile.mkdtemp()
        self.cert_path = os.path.join(directory, "fullchain.pem")
        self.key_path = os.path.join(directory, "privkey.pem")
        with open(self.cert_path, "wb") as cert_file:
            cert_file.write(leaf.public_bytes(serialization.Encoding.PEM))
            cert_file.write(intermediate.public_bytes(serialization.Encoding.PEM))
        with open(self.key_path, "wb") as key_file:
            key_file.write(
                leaf_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                )
            )

    def _client_context(self):
        context = SSL.Context(SSL.TLS_CLIENT_METHOD)
        context.get_cert_store().add_cert(crypto.X509.from_cryptography(self.root))
        context.set_verify(SSL.VERIFY_PEER, lambda *args: args[-1])
        return context

    def _handshake(self, server_context):
        """Run a TLS handshake over a socket pair.

        Return the client-side error, or None when the client verified the
        server certificate.
        """
        server_socket, client_socket = socket.socketpair()
        server_socket.setblocking(False)
        client_socket.setblocking(False)
        server = SSL.Connection(server_context, server_socket)
        server.set_accept_state()
        client = SSL.Connection(self._client_context(), client_socket)
        client.set_connect_state()
        client.set_tlsext_host_name(b"localhost")

        client_error = None
        for _ in range(20):
            for connection in (server, client):
                if b"finished" in connection.get_state_string():
                    continue
                try:
                    connection.do_handshake()
                except (SSL.WantReadError, SSL.WantWriteError):
                    pass
                except SSL.Error as error:
                    if connection is client:
                        client_error = error
            if client_error is not None:
                break
        server_socket.close()
        client_socket.close()
        return client_error

    def test_starttls_sends_intermediate_certificate(self):
        with mock.patch.object(settings, "imap_tls_cert", self.cert_path), \
                mock.patch.object(settings, "imap_tls_key", self.key_path), \
                mock.patch.object(imap_server.reactor, "listenTCP") as listen, \
                mock.patch.object(imap_server.reactor, "run"):
            imap_server.start_imap_server()

        factory = listen.call_args.args[1]
        error = self._handshake(factory._context_factory.getContext())
        self.assertIsNone(error, f"client rejected the IMAP TLS handshake: {error}")


if __name__ == "__main__":
    unittest.main()
