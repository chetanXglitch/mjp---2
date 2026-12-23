import json
import logging
import os
import socket
import struct
import threading
import time
import traceback
import zlib

from proto.agent.handlers import command_dispatcher
from proto.pro.protocol import (
    COMPLEX_COMMANDS,
    DEFAULT_AGENT_HTTP_PORT,
    DEFAULT_AGENT_PORT,
    FLAG_COMPRESSED,
    FLAG_ERROR,
    HEADER_SIZE,
    JSON_COMMANDS,
    PROTOCOL_VERSION,
    ProtocolError,
    get_cmd_name,
    pack_header,
    recv_exact,
    unpack_header,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("zambot.agent")


def _send_all_chunked(conn, data, chunk_size=32768, timeout=300):
    """Send payload reliably in 32KB chunks with bounded retries and no artificial stalls."""
    conn.settimeout(timeout)
    total = len(data)
    sent = 0
    max_retries = 3
    report_step = max(65536, total // 10) if total > 0 else 65536
    last_reported = 0

    while sent < total:
        end_pos = min(sent + chunk_size, total)
        view = memoryview(data)[sent:end_pos]
        offset = 0
        retries = 0
        while offset < len(view):
            try:
                n = conn.send(view[offset:])
                if n == 0:
                    raise ConnectionResetError("Socket send returned 0 bytes (connection closed)")
                offset += n
                sent += n
                retries = 0
            except (socket.timeout, ConnectionResetError, OSError) as exc:
                is_fatal_win = getattr(exc, "winerror", None) in (10053, 10054, 10057, 10058)
                retries += 1
                if retries >= max_retries or is_fatal_win:
                    if is_fatal_win:
                        logger.error(
                            "Peer aborted/reset connection while sending response at %d/%d bytes: %s",
                            sent,
                            total,
                            exc,
                        )
                    raise
                logger.warning(
                    "Transient send error at %d/%d bytes, retry %d/%d: %s",
                    sent,
                    total,
                    retries,
                    max_retries,
                    exc,
                )
                time.sleep(0.5 * retries)

        if total > 131072 and sent - last_reported >= report_step:
            logger.info("Sent %d/%d bytes (%.1f%%)", sent, total, (sent / total) * 100.0)
            last_reported = sent


def handle_client(conn, addr):
    """Handle an incoming ZAMBOT TCP client connection reliably."""
    logger.info("Handling connection from %s", addr)
    cmd_code = None
    cmd_name = "UNKNOWN"
    try:
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "SIO_KEEPALIVE_VALS"):
            try:
                conn.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 10000, 5000))
            except OSError:
                pass

        # Read and validate exact request header
        conn.settimeout(60)
        header_bytes = recv_exact(conn, HEADER_SIZE, deadline=time.monotonic() + 60, chunk_size=HEADER_SIZE)
        magic, version, req_flags, req_id, cmd_code, payload_len, reserved = unpack_header(header_bytes)
        cmd_name = get_cmd_name(cmd_code)

        # Read exact request payload
        payload = b""
        if payload_len > 0:
            payload = recv_exact(
                conn,
                payload_len,
                deadline=time.monotonic() + 60,
                chunk_size=16384,
            )

        is_complex = cmd_code in COMPLEX_COMMANDS
        logger.info(
            "Received %s (0x%02X) from %s (payload=%d bytes, complex=%s)",
            cmd_name,
            cmd_code,
            addr,
            len(payload),
            is_complex,
        )

        # Execute command handler
        resp_flags = 0
        status = 0
        start_time = time.time()
        try:
            payload_str = payload.decode("utf-8", errors="replace").strip() if payload else ""
            response_data = command_dispatcher(cmd_code, ip=payload_str)
            if response_data is None:
                response_data = b""
            elif isinstance(response_data, str):
                response_data = response_data.encode("utf-8")
            elif not isinstance(response_data, (bytes, bytearray)):
                response_data = str(response_data).encode("utf-8")
            else:
                response_data = bytes(response_data)

            execution_time = time.time() - start_time
            logger.info("Command %s completed in %.2fs (%d bytes)", cmd_name, execution_time, len(response_data))
        except Exception as exc:
            tb = traceback.format_exc()
            logger.error("Handler error for %s from %s:\n%s", cmd_name, addr, tb)
            status = 1
            resp_flags |= FLAG_ERROR
            if cmd_code in JSON_COMMANDS:
                response_data = json.dumps(
                    {
                        "status": "failed",
                        "command": cmd_name,
                        "stage": "agent_handler",
                        "error": f"{type(exc).__name__}: {exc}",
                        "traceback": tb,
                    },
                    indent=2,
                ).encode("utf-8")
            else:
                response_data = f"Error executing {cmd_name}: {type(exc).__name__}: {exc}".encode("utf-8")

        # Compress large or HTML responses (> 10KB)
        is_html = response_data.lstrip().startswith((b"<!DOCTYPE html>", b"<!doctype html>", b"<html>"))
        should_compress = len(response_data) > 10240 or (is_html and len(response_data) > 1024)

        if should_compress:
            compressed_data = zlib.compress(response_data, level=6)
            if len(compressed_data) < len(response_data):
                ratio = (1.0 - (len(compressed_data) / max(1, len(response_data)))) * 100.0
                logger.info(
                    "Compressed %s response: %d -> %d bytes (%.1f%% reduction)",
                    cmd_name,
                    len(response_data),
                    len(compressed_data),
                    ratio,
                )
                response_payload = compressed_data
                resp_flags |= FLAG_COMPRESSED
            else:
                response_payload = response_data
        else:
            response_payload = response_data

        resp_header = pack_header(
            PROTOCOL_VERSION,
            resp_flags,
            req_id,
            status,
            len(response_payload),
            reserved,
        )

        # Send header + payload cleanly
        _send_all_chunked(conn, resp_header + response_payload, chunk_size=32768, timeout=300)
        logger.info("Sent %d bytes (%s, compressed=%s) to %s", len(response_payload), cmd_name, bool(resp_flags & FLAG_COMPRESSED), addr)

    except ProtocolError as exc:
        logger.warning("Protocol error with %s (%s): %s", addr, cmd_name, exc)
    except socket.timeout as exc:
        logger.warning("Socket timeout with %s (%s): %s", addr, cmd_name, exc)
    except (ConnectionResetError, BrokenPipeError, OSError) as exc:
        logger.warning("Network error with %s (%s): %s", addr, cmd_name, exc)
    except Exception:
        logger.exception("Unhandled error while serving %s (%s)", addr, cmd_name)
    finally:
        try:
            conn.close()
        except OSError:
            pass
        logger.info("Connection with %s closed", addr)


def start_server(host="0.0.0.0", port=DEFAULT_AGENT_PORT):
    """Start the ZAMBOT TCP agent server on the configured port."""
    server = None
    max_retries = 5
    for retry in range(max_retries):
        try:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.settimeout(1.0)
            server.bind((host, port))
            server.listen(20)
            logger.info("Agent TCP listener bound on %s:%d (protocol v%d)", host, port, PROTOCOL_VERSION)
            break
        except OSError as exc:
            if server is not None:
                try:
                    server.close()
                except OSError:
                    pass
                server = None
            logger.error("Error binding TCP listener to %s:%d (attempt %d/%d): %s", host, port, retry + 1, max_retries, exc)
            if retry < max_retries - 1:
                time.sleep(min(10, (retry + 1) * 2))
            else:
                logger.error("Failed to bind TCP listener on %s:%d after %d attempts.", host, port, max_retries)
                return

    if not server:
        return

    active_threads = []
    try:
        while True:
            try:
                active_threads = [t for t in active_threads if t.is_alive()]
                conn, addr = server.accept()
                client_thread = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
                client_thread.start()
                active_threads.append(client_thread)
                logger.info("Active connections: %d", len(active_threads))
            except socket.timeout:
                continue
            except KeyboardInterrupt:
                logger.info("Agent TCP server shutdown requested")
                break
            except Exception:
                logger.exception("Error accepting connection")
                time.sleep(1)
    finally:
        try:
            server.close()
        except OSError:
            pass
        logger.info("Agent TCP server socket closed")


if __name__ == "__main__":
    tcp_port = int(os.environ.get("ZAMBOT_AGENT_PORT", str(DEFAULT_AGENT_PORT)))
    http_port = int(os.environ.get("ZAMBOT_AGENT_HTTP_PORT", str(DEFAULT_AGENT_HTTP_PORT)))
    enable_http = os.environ.get("ZAMBOT_AGENT_ENABLE_HTTP", "true").lower() in ("1", "true", "yes")

    if enable_http:
        socket_thread = threading.Thread(target=start_server, kwargs={"port": tcp_port}, daemon=True)
        socket_thread.start()
        from proto.agent.http_handler import start_http_server
        start_http_server(port=http_port)
    else:
        start_server(port=tcp_port)
