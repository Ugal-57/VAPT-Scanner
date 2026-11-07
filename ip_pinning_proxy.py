#!/usr/bin/env python3
"""
ip_pinning_proxy.py — Job-scoped HTTP CONNECT proxy for hostname-aware directory scanning.

Design:
  - Binds exclusively to 127.0.0.1 on an OS-assigned ephemeral port.
  - Accepts only CONNECT requests whose Host matches the configured hostname:port.
  - For matching CONNECT requests, connects to the pinned IP:port instead of resolving DNS.
  - Rejects all other destinations → no SSRF, no arbitrary proxy.
  - For plain HTTP (non-CONNECT), passes through while preserving the Host header.
  - Closes automatically when stop() is called or the context manager exits.
  - Thread-safe; safe to run concurrent instances with different mappings.

FFUF usage:
  ffuf -x http://127.0.0.1:<proxy_port> -u https://hostname/FUZZ ...

When FFUF issues:
  CONNECT hostname:443 HTTP/1.1
the proxy connects to pinned_ip:443 and tunnels the TCP stream.
FFUF's TLS layer then does the handshake using "hostname" as SNI (from the URL),
and sets the HTTP Host header to "hostname" (from the URL).
No DNS resolution of "hostname" happens at any point.
"""

import socket
import ssl
import threading
import select
import logging
import errno

logger = logging.getLogger(__name__)

_RECV_BUFSIZE = 65536
_CONNECT_TIMEOUT = 10  # seconds for upstream TCP connect


class PinningProxyServer:
    """
    A minimal single-mapping HTTP CONNECT proxy.

    Parameters
    ----------
    pinned_hostname : str   e.g. "management.htb"
    pinned_ip       : str   e.g. "10.129.244.176"
    pinned_port     : int   e.g. 443
    """

    def __init__(self, pinned_hostname: str = None, pinned_ip: str = None,
                 pinned_port: int = None, mappings=None):
        if mappings is None:
            mappings = [{"hostname": pinned_hostname, "ip": pinned_ip, "port": pinned_port}]
        normalized = {}
        for mapping in mappings:
            hostname = str(mapping.get("hostname", "")).strip().lower().rstrip(".")
            ip = str(mapping.get("ip", "")).strip()
            try:
                port = int(mapping.get("port"))
            except (TypeError, ValueError):
                port = 0
            if not hostname or not ip or not (1 <= port <= 65535):
                raise ValueError("each virtual-host mapping requires hostname, ip, and port")
            normalized[(hostname, port)] = ip
        if not normalized:
            raise ValueError("pinned_hostname, pinned_ip, and pinned_port are required")
        self.mappings = normalized
        # Preserve the old public attributes for the directory scanner.
        self.pinned_hostname, self.pinned_port = next(iter(normalized))
        self.pinned_ip = normalized[(self.pinned_hostname, self.pinned_port)]

        self._server_sock = None
        self._thread = None
        self._stop_event = threading.Event()
        self.proxy_port = None  # set after bind

    # ------------------------------------------------------------------ #
    #  Public API                                                          #
    # ------------------------------------------------------------------ #

    def start(self):
        """Bind, listen and start the accept-loop thread. Returns self."""
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind(("127.0.0.1", 0))  # OS-assigned ephemeral port
        self._server_sock.listen(50)
        self._server_sock.settimeout(1.0)  # allows stop_event polling
        self.proxy_port = self._server_sock.getsockname()[1]
        logger.info(
            "[proxy] Started on 127.0.0.1:%d  mapping %s -> %s:%d",
            self.proxy_port, self.pinned_hostname, self.pinned_ip, self.pinned_port,
        )
        self._thread = threading.Thread(
            target=self._accept_loop, daemon=True, name=f"proxy-{self.proxy_port}"
        )
        self._thread.start()
        return self

    def stop(self):
        """Signal the proxy to stop and wait for the thread to exit."""
        self._stop_event.set()
        if self._server_sock:
            try:
                self._server_sock.close()
            except Exception:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5)
        logger.info("[proxy] Stopped (port %s)", self.proxy_port)

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()

    # ------------------------------------------------------------------ #
    #  Accept loop                                                         #
    # ------------------------------------------------------------------ #

    def _accept_loop(self):
        while not self._stop_event.is_set():
            try:
                client_sock, addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                if self._stop_event.is_set():
                    break
                if exc.errno in (errno.EBADF, errno.EINVAL):
                    break  # socket closed externally
                logger.warning("[proxy] accept error: %s", exc)
                continue
            t = threading.Thread(
                target=self._handle_client,
                args=(client_sock,),
                daemon=True,
                name=f"proxy-client-{addr[1]}",
            )
            t.start()

    # ------------------------------------------------------------------ #
    #  Per-client handler                                                  #
    # ------------------------------------------------------------------ #

    def _handle_client(self, client_sock: socket.socket):
        try:
            client_sock.settimeout(15)
            raw = self._recv_request_head(client_sock)
            if not raw:
                return

            head = raw.decode("utf-8", errors="replace")
            first_line = head.splitlines()[0] if head else ""

            parts = first_line.split()
            if len(parts) < 2:
                self._send_response(client_sock, 400, "Bad Request")
                return

            method = parts[0].upper()

            if method == "CONNECT":
                self._handle_connect(client_sock, parts[1])
            else:
                # Plain HTTP request — forward it to pinned IP while preserving Host
                self._handle_plain_http(client_sock, method, parts[1], head, raw)

        except Exception as exc:
            logger.debug("[proxy] client handler error: %s", exc)
        finally:
            try:
                client_sock.close()
            except Exception:
                pass

    def _recv_request_head(self, sock: socket.socket) -> bytes:
        """Read HTTP request headers (until double CRLF)."""
        buf = b""
        while b"\r\n\r\n" not in buf:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                return b""
            if not chunk:
                return buf
            buf += chunk
            if len(buf) > 65536:
                break
        return buf

    # ------------------------------------------------------------------ #
    #  CONNECT tunnel                                                      #
    # ------------------------------------------------------------------ #

    def _handle_connect(self, client_sock: socket.socket, authority: str):
        """Handle HTTP CONNECT tunnel request."""
        host, _, port_str = authority.rpartition(":")
        try:
            port = int(port_str) if port_str else 443
        except ValueError:
            self._send_response(client_sock, 400, "Bad Request")
            return

        mapping = self.mappings.get((host.lower().rstrip("."), port))
        if mapping is None:
            logger.warning(
                "[proxy] CONNECT to %s:%d rejected — not in configured mapping", host, port,
            )
            self._send_response(client_sock, 403, "Forbidden")
            return

        # Connect to the pinned IP instead of resolving DNS
        try:
            upstream = socket.create_connection(
                (mapping, port), timeout=_CONNECT_TIMEOUT
            )
        except (ConnectionRefusedError, socket.timeout, OSError) as exc:
            logger.warning("[proxy] upstream connect to %s:%d failed: %s",
                           self.pinned_ip, self.pinned_port, exc)
            self._send_response(client_sock, 502, "Bad Gateway")
            return

        # Tunnel established
        self._send_raw(client_sock, b"HTTP/1.1 200 Connection established\r\n\r\n")
        self._tunnel(client_sock, upstream)

    # ------------------------------------------------------------------ #
    #  Plain HTTP forwarding (non-CONNECT)                                 #
    # ------------------------------------------------------------------ #

    def _handle_plain_http(self, client_sock: socket.socket, method: str,
                           url: str, head: str, raw: bytes):
        """
        Forward a plain HTTP request to the pinned IP while keeping the
        original Host header intact.

        url may be absolute (http://hostname/path) or path-only (/path).
        We connect to pinned_ip:pinned_port regardless.
        """
        # Validate host
        # Extract host from the Host header in the request
        host_hdr = ""
        for line in head.splitlines():
            if line.lower().startswith("host:"):
                host_hdr = line[5:].strip()
                break

        from urllib.parse import urlparse
        parsed_url = urlparse(url) if url.startswith(("http://", "https://")) else None
        cmp_host = host_hdr.lower().split(":", 1)[0].rstrip(".")
        request_port = None
        if host_hdr.rsplit(":", 1)[-1].isdigit() and ":" in host_hdr:
            request_port = int(host_hdr.rsplit(":", 1)[-1])
        if request_port is None and parsed_url and parsed_url.port:
            request_port = parsed_url.port
        if request_port is None:
            request_port = 443 if (parsed_url and parsed_url.scheme == "https") else 80
        mapping = self.mappings.get((cmp_host, request_port))

        if mapping is None:
            logger.warning(
                "[proxy] plain HTTP Host %r rejected — not in configured mapping", host_hdr,
            )
            self._send_response(client_sock, 403, "Forbidden")
            return

        try:
            upstream = socket.create_connection(
                (mapping, request_port), timeout=_CONNECT_TIMEOUT
            )
        except Exception as exc:
            logger.warning("[proxy] upstream connect failed: %s", exc)
            self._send_response(client_sock, 502, "Bad Gateway")
            return

        try:
            # Convert absolute URL in request line to path-only for upstream
            if url.startswith("http://") or url.startswith("https://"):
                parsed = parsed_url or urlparse(url)
                path = parsed.path or "/"
                if parsed.query:
                    path += "?" + parsed.query
                # Rewrite first line
                lines = raw.split(b"\r\n", 1)
                first = f"{method} {path} HTTP/1.1".encode()
                raw = first + b"\r\n" + (lines[1] if len(lines) > 1 else b"")

            upstream.sendall(raw)
            self._tunnel(client_sock, upstream)
        finally:
            try:
                upstream.close()
            except Exception:
                pass

    # ------------------------------------------------------------------ #
    #  Bidirectional tunnel                                                #
    # ------------------------------------------------------------------ #

    def _tunnel(self, sock_a: socket.socket, sock_b: socket.socket):
        """Relay bytes between two sockets until either closes."""
        socks = [sock_a, sock_b]
        try:
            while True:
                readable, _, exceptional = select.select(socks, [], socks, 30)
                if exceptional:
                    break
                if not readable:
                    break
                for s in readable:
                    other = sock_b if s is sock_a else sock_a
                    try:
                        data = s.recv(_RECV_BUFSIZE)
                    except Exception:
                        return
                    if not data:
                        return
                    try:
                        other.sendall(data)
                    except Exception:
                        return
        finally:
            for s in socks:
                try:
                    s.close()
                except Exception:
                    pass

    # ------------------------------------------------------------------ #
    #  Response helpers                                                    #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _send_response(sock: socket.socket, code: int, msg: str):
        body = f"{code} {msg}\n".encode()
        response = (
            f"HTTP/1.1 {code} {msg}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode() + body
        try:
            sock.sendall(response)
        except Exception:
            pass

    @staticmethod
    def _send_raw(sock: socket.socket, data: bytes):
        try:
            sock.sendall(data)
        except Exception:
            pass

