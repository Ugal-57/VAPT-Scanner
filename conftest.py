"""Offline regression safety net. Local HTTP and TLS fixtures remain real."""

import ipaddress
import socket

import pytest


@pytest.fixture(autouse=True)
def loopback_only(monkeypatch):
    connect = socket.socket.connect
    connect_ex = socket.socket.connect_ex
    resolve = socket.getaddrinfo

    def check(host):
        if isinstance(host, bytes):
            host = host.decode("ascii")
        if host in ("localhost", None):
            return
        try:
            if ipaddress.ip_address(host).is_loopback:
                return
        except ValueError:
            pass
        pytest.fail("External network access attempted during an offline test")

    def guarded_connect(method):
        def guarded(sock, address):
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                check(address[0])
            return method(sock, address)
        return guarded

    def local_lookup(host, *args, **kwargs):
        check(host)
        return resolve(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", local_lookup)
    monkeypatch.setattr(socket.socket, "connect", guarded_connect(connect))
    monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect(connect_ex))
