#!/usr/bin/python3
"""Lightweight TLS 1.0 SUPL relay (port 7275) for legacy Symbian S60 devices.

Bridges older phones (such as Nokia C5-00) whose built-in root CAs or TLS
settings no longer work directly with supl.google.com:7275.

Requires CREDENTIALS_DIRECTORY containing server.crt and server.key
(provided automatically by systemd LoadCredential=).
"""
import asyncio
import logging
import os
import ssl

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)

UPSTREAM_HOST = os.environ.get("SUPL_UPSTREAM_HOST", "supl.google.com")
UPSTREAM_PORT = int(os.environ.get("SUPL_UPSTREAM_PORT", "7275"))
LISTEN_HOST = os.environ.get("SUPL_LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("SUPL_LISTEN_PORT", "7275"))


def server_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.maximum_version = ssl.TLSVersion.TLSv1
    cred_dir = os.environ["CREDENTIALS_DIRECTORY"]
    ctx.set_ciphers("AES128-SHA:@SECLEVEL=0")
    ctx.load_cert_chain(
        os.path.join(cred_dir, "server.crt"),
        os.path.join(cred_dir, "server.key"),
    )
    return ctx


def upstream_context():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.maximum_version = ssl.TLSVersion.TLSv1
    ctx.set_ciphers("AES128-SHA:@SECLEVEL=0")
    return ctx


async def pump(reader, writer):
    total = 0
    try:
        while True:
            data = await reader.read(16384)
            if not data:
                break
            total += len(data)
            writer.write(data)
            await writer.drain()
    except Exception as exc:
        logging.info("pump ended type=%s", type(exc).__name__)
    return total


async def close_writer(writer):
    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass


async def handle(client_reader, client_writer):
    peer = client_writer.get_extra_info("peername")
    cipher = client_writer.get_extra_info("cipher")
    logging.info("client tls connected peer=%s cipher=%s", peer, cipher)
    try:
        up_reader, up_writer = await asyncio.open_connection(
            UPSTREAM_HOST,
            UPSTREAM_PORT,
            ssl=upstream_context(),
            server_hostname=UPSTREAM_HOST,
            ssl_handshake_timeout=10,
        )
        up_peer = up_writer.get_extra_info("peername")
        up_cipher = up_writer.get_extra_info("cipher")
        logging.info(
            "upstream tls connected client=%s upstream=%s cipher=%s",
            peer,
            up_peer,
            up_cipher,
        )
        bytes_up, bytes_down = await asyncio.gather(
            pump(client_reader, up_writer),
            pump(up_reader, client_writer),
        )
        logging.info(
            "session closed peer=%s bytes_up=%s bytes_down=%s",
            peer,
            bytes_up,
            bytes_down,
        )
        await close_writer(up_writer)
    except Exception as exc:
        logging.warning(
            "bridge error peer=%s type=%s detail=%s",
            peer,
            type(exc).__name__,
            str(exc),
        )
    finally:
        await close_writer(client_writer)


async def main():
    server = await asyncio.start_server(
        handle,
        LISTEN_HOST,
        LISTEN_PORT,
        ssl=server_context(),
        ssl_handshake_timeout=10,
    )
    logging.info("TLS bridge listening port=%d upstream=%s:%d", LISTEN_PORT, UPSTREAM_HOST, UPSTREAM_PORT)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
