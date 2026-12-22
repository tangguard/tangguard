"""Private DNS and disposable certificates for the runner's network namespace."""

import socketserver
import ssl
import subprocess
import threading


class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        message, sock = self.request
        question = b"\x04tang\x04test\x00"
        if message[12:12 + len(question)] != question:
            return
        message = message[:16 + len(question)]
        answer = b""
        if message[-4:] == b"\x00\x01\x00\x01":
            answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04\x0a\x00\x02\x02"
            print("DNS A")
        sock.sendto(message[:2] + b"\x81\x80\x00\x01\x00" + bytes([bool(answer)]) +
                    bytes(4) + message[12:] + answer, self.client_address)


def dns():
    server = socketserver.UDPServer(("127.0.0.1", 53), DNS)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stderr=subprocess.DEVNULL)


def authority():
    openssl("req", "-new", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
            "-subj", "/CN=Disposable Fedora lab", "-addext", "basicConstraints=critical,CA:TRUE")


def certificate(hostname):
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", "leaf.key", "-out", "leaf.req", "-subj", "/CN=" + hostname,
            "-addext", "subjectAltName=DNS:" + hostname)
    openssl("x509", "-req", "-in", "leaf.req", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-copy_extensions", "copy", "-days", "1", "-out", "leaf.pem")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("leaf.pem", "leaf.key")
    return ctx
