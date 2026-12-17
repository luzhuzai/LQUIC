"""Run independent QUIC v2 and HTTP/3 (v1 and v2) peers against LQUIC.

Install aioquic in a virtual environment first. The Python peer and the
LQUIC executable share only a temporary test certificate and loopback UDP.
"""

import asyncio
import inspect
import os
import re
import subprocess
import tempfile
from pathlib import Path

import aioquic
from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.h3.connection import H3Connection, Setting
from aioquic.h3.events import HeadersReceived, DataReceived, DatagramReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, DatagramFrameReceived, StreamDataReceived
from aioquic.quic.packet import QuicProtocolVersion

ROOT = Path(__file__).resolve().parents[1]
HOST = "127.0.0.1"
TIMEOUT = 10


class Peer(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.datagrams = asyncio.Queue()
        self.echoed = bytearray()
        self.finished = asyncio.Event()

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated) and event.error_code:
            print("Connection terminated", event)
        if isinstance(event, DatagramFrameReceived):
            if self._quic.configuration.is_client:
                self.datagrams.put_nowait(event.data)
            else:
                self._quic.send_datagram_frame(b"echo: " + event.data)
        elif isinstance(event, StreamDataReceived) and not self._quic.configuration.is_client:
            self.echoed.extend(event.data)
            self._quic.send_stream_data(event.stream_id, event.data, end_stream=event.end_stream)
            if event.end_stream:
                self.finished.set()
        else:
            super().quic_event_received(event)


def config(client):
    return QuicConfiguration(
        is_client=client,
        supported_versions=[QuicProtocolVersion.VERSION_2],
        alpn_protocols=["lquic"],
        max_datagram_frame_size=1200,
    )


async def native(work, *args):
    return await asyncio.create_subprocess_exec(
        str(work / "native"), "-timeout", "8s", *args, cwd=work, stderr=asyncio.subprocess.PIPE
    )


async def finish(p):
    if p.returncode is None:
        p.kill()
    await p.wait()


async def check_exit(p):
    _, output = await p.communicate()
    if p.returncode:
        raise RuntimeError(output.decode(errors="replace"))


async def check_server(work):
    p = await native(work, "-mode", "server", "-cert", "cert.pem", "-key", "key.pem",
                     "-addr", HOST + ":0")
    try:
        line = await p.stderr.readline()
        match = re.search(rb"127\.0\.0\.1:(\d+)", line)
        if not match:
            raise RuntimeError(line.decode(errors="replace"))
        cfg = config(True)
        cfg.server_name = "localhost"
        cfg.load_verify_locations(cafile=str(work / "cert.pem"))
        async with connect(HOST, int(match[1]), configuration=cfg, create_protocol=Peer) as peer:
            peer._quic.send_datagram_frame(b"telemetry")
            peer.transmit()
            if await peer.datagrams.get() != b"echo: telemetry":
                raise ValueError("DATAGRAM echo mismatch")
            reader, writer = await peer.create_stream()
            payload = b"external" * 16000
            writer.write(payload)
            writer.write_eof()
            if await reader.read() != payload:
                raise ValueError("128000-byte stream mismatch")
        await check_exit(p)
        print("PASS aioquic client -> LQUIC server, v2, DATAGRAM and 128000-byte stream")
    finally:
        await finish(p)


async def check_client(work, retry):
    cfg = config(False)
    cfg.load_cert_chain(work / "cert.pem", work / "key.pem")
    peers = []

    def factory(*args, **kwargs):
        peer = Peer(*args, **kwargs)
        peers.append(peer)
        return peer

    server = await serve(HOST, 0, configuration=cfg, create_protocol=factory, retry=retry)
    try:
        port = server._transport.get_extra_info("sockname")[1]
        p = await native(work, "-mode", "client", "-ca", "cert.pem", "-addr", f"{HOST}:{port}")
        try:
            await check_exit(p)
            if len(peers) != 1 or not peers[0].finished.is_set() or peers[0].echoed != b"reliable stream payload":
                raise ValueError("missing stream, FIN or echo")
            print(f"PASS LQUIC client -> aioquic server, v2, DATAGRAM and stream, Retry={retry}")
        finally:
            await finish(p)
    finally:
        server.close()


H3_PAYLOAD = b"h3-peer-" * 2048
H3_COUNT = 8


class HTTPPeer(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.streams = {}
        self.replies = asyncio.Queue()
        self.completed = set()

    def request(self, index, authority):
        sid = self._quic.get_next_available_stream_id()
        i = str(index).encode()
        self.http.send_headers(sid, [
            (b":method", b"POST"), (b":scheme", b"https"),
            (b":authority", authority), (b":path", b"/echo"),
            (b"content-length", str(len(H3_PAYLOAD)).encode()),
            (b"x-index", i), (b"x-shared", b"compression-test"), (b"trailer", b"x-check"),
        ])
        self.http.send_data(sid, H3_PAYLOAD, end_stream=False)
        self.http.send_headers(sid, [(b"x-check", i)], end_stream=True)
        self.transmit()

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated) and event.error_code not in (0, 0x100):
            self.replies.put_nowait(RuntimeError(str(event)))
        for part in self.http.handle_event(event):
            if not isinstance(part, (HeadersReceived, DataReceived)):
                continue
            sid = part.stream_id
            blocks, data = self.streams.setdefault(sid, ([], bytearray()))
            if isinstance(part, HeadersReceived):
                blocks.append(dict(part.headers))
            else:
                data.extend(part.data)
            if part.stream_ended:
                del self.streams[sid]
                if (len(blocks) != 2 or data != H3_PAYLOAD
                        or blocks[0].get(b"x-shared") != b"compression-test"):
                    self.replies.put_nowait(ValueError(f"invalid stream {sid}: {blocks}, {len(data)} bytes"))
                    self.close(error_code=0x10e)
                    return
                fields, trailers = blocks
                index = trailers.get(b"x-check")
                if self._quic.configuration.is_client:
                    if fields.get(b":status") != b"200" or index != str(sid // 4).encode():
                        self.replies.put_nowait(ValueError(f"invalid response {blocks}"))
                    else:
                        self.replies.put_nowait(index)
                else:
                    if (fields.get(b":method") != b"POST" or fields.get(b":path") != b"/echo"
                            or index != fields.get(b"x-index")):
                        self.close(error_code=0x10e)
                        return
                    self.http.send_headers(sid, [
                        (b":status", b"200"), (b"x-shared", b"compression-test"), (b"trailer", b"x-check"),
                    ])
                    self.http.send_data(sid, bytes(data), end_stream=False)
                    self.http.send_headers(sid, [(b"x-check", index)], end_stream=True)
                self.completed.add(index)


class DatagramPeer(QuicConnectionProtocol):
    """Exercise RFC 9297 independently of the WebTransport draft."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic, enable_datagrams=True)
        self.ready = asyncio.Event()
        self.received = asyncio.get_running_loop().create_future()
        self.data = bytearray()
        self.datagram = False
        self.client = self._quic.configuration.is_client

    async def exchange(self, port):
        await self.ready.wait()
        settings = self.http.received_settings
        if not settings or settings.get(Setting.ENABLE_CONNECT_PROTOCOL) != 1:
            raise ValueError("missing extended CONNECT")
        self.http.send_headers(0, [
            (b":method", b"CONNECT"), (b":scheme", b"https"),
            (b":authority", f"{HOST}:{port}".encode()),
            (b":path", b"/datagram"), (b":protocol", b"echo-dgram"),
        ])
        self.transmit()
        await self.received

    def quic_event_received(self, event):
        if isinstance(event, ConnectionTerminated) and not self.received.done():
            self.ready.set()
            self.received.set_exception(RuntimeError(str(event)))
            return
        try:
            for part in self.http.handle_event(event):
                if isinstance(part, HeadersReceived):
                    fields = dict(part.headers)
                    if part.stream_id != 0 or part.stream_ended:
                        raise ValueError("invalid tunnel")
                    if self.client:
                        if fields.get(b":status") != b"200":
                            raise ValueError(fields)
                        self.http.send_datagram(0, b"ping")
                    else:
                        if (fields.get(b":method") != b"CONNECT"
                                or fields.get(b":protocol") != b"echo-dgram"
                                or fields.get(b":path") != b"/datagram"):
                            raise ValueError(fields)
                        self.http.send_headers(0, [(b":status", b"200")])
                elif isinstance(part, DatagramReceived):
                    if part.stream_id != 0 or part.data != (b"pong" if self.client else b"ping"):
                        raise ValueError(part)
                    self.datagram = True
                    if self.client:
                        self.http.send_data(0, b"done", end_stream=True)
                    else:
                        self.http.send_datagram(0, b"pong")
                elif isinstance(part, DataReceived):
                    self.data.extend(part.data)
                    if part.stream_ended:
                        if (part.stream_id != 0 or not self.datagram
                                or self.data != (b"ack" if self.client else b"done")):
                            raise ValueError("missing datagram or tunnel acknowledgment")
                        if not self.client:
                            self.http.send_data(0, b"ack", end_stream=True)
                        self.received.set_result(True)
            if self.http.received_settings is not None:
                if self.http.received_settings.get(Setting.H3_DATAGRAM) != 1:
                    raise ValueError("missing H3_DATAGRAM")
                self.ready.set()
        except Exception as error:
            if not self.received.done():
                self.received.set_exception(error)
            self.ready.set()
            self.close(error_code=0x33)


async def native_h3(work, role, version, address="", datagrams=False):
    test_name = "TestAioquicHTTPDatagramPeer" if datagrams else "TestAioquicH3Peer"
    env = dict(os.environ, LQUIC_H3_TEST_ROLE=role, LQUIC_H3_TEST_VERSION=str(version),
               LQUIC_H3_TEST_ADDR=address)
    return await asyncio.create_subprocess_exec(
        str(work / "h3.test"), f"-test.run=^{test_name}$", "-test.timeout=20s",
        cwd=work, env=env, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )


async def check_h3_exit(p):
    output, _ = await p.communicate()
    if p.returncode or b"PASS" not in output:
        raise RuntimeError(output.decode(errors="replace"))


async def check_h3(work, version, native_server, datagrams=False):
    peer_type = DatagramPeer if datagrams else HTTPPeer
    cfg = QuicConfiguration(
        is_client=native_server, alpn_protocols=["h3"],
        supported_versions=[QuicProtocolVersion.VERSION_1 if version == 1 else QuicProtocolVersion.VERSION_2],
    )
    if datagrams:
        cfg.max_datagram_frame_size = 1200
    expected = {str(i).encode() for i in range(H3_COUNT)}
    if native_server:
        cfg.server_name = "localhost"
        cfg.load_verify_locations(cafile=str(work / "cert.pem"))
        p = await native_h3(work, "server", version, datagrams=datagrams)
        try:
            line = await p.stdout.readline()
            match = re.fullmatch(rb"LISTEN 127\.0\.0\.1:(\d+)\s*", line)
            if not match:
                raise RuntimeError(line.decode(errors="replace"))
            port = int(match[1])
            async with connect(HOST, port, configuration=cfg, create_protocol=peer_type) as peer:
                if datagrams:
                    await peer.exchange(port)
                else:
                    for i in range(H3_COUNT):
                        peer.request(i, f"{HOST}:{port}".encode())
                        if i == 0:
                            reply = await peer.replies.get()
                            if isinstance(reply, Exception):
                                raise reply
                    for _ in range(1, H3_COUNT):
                        reply = await peer.replies.get()
                        if isinstance(reply, Exception):
                            raise reply
                    if peer.completed != expected:
                        raise ValueError("missing response trailers")
            await check_h3_exit(p)
        finally:
            await finish(p)
    else:
        cfg.load_cert_chain(work / "cert.pem", work / "key.pem")
        peers = []

        def factory(*args, **kwargs):
            peer = peer_type(*args, **kwargs)
            peers.append(peer)
            return peer

        server = await serve(HOST, 0, configuration=cfg, create_protocol=factory)
        try:
            port = server._transport.get_extra_info("sockname")[1]
            p = await native_h3(work, "client", version, f"{HOST}:{port}", datagrams)
            try:
                await check_h3_exit(p)
                if len(peers) != 1:
                    raise ValueError(f"expected one H3 connection, got {len(peers)}")
                if datagrams:
                    await peers[0].received
                elif peers[0].completed != expected:
                    raise ValueError("expected 8 distinct exchanges on one connection")
            finally:
                await finish(p)
        finally:
            server.close()
    detail = ("extended CONNECT and HTTP Datagrams" if datagrams else
              f"{H3_COUNT} exchanges, multiplexed POST, QPACK, body and trailers")
    print(f"PASS HTTP/3 v{version} LQUIC {'server' if native_server else 'client'}: {detail}")


async def main():
    print("aioquic", aioquic.__version__)
    with tempfile.TemporaryDirectory() as path:
        work = Path(path)
        subprocess.run(["go", "build", "-mod=readonly", "-o", str(work / "native"),
                        "./examples/extensions"], cwd=ROOT, check=True)
        (work / "cert.cnf").write_text(
            "[req]\ndistinguished_name=dn\nx509_extensions=local\nprompt=no\n"
            "[dn]\nCN=localhost\n[local]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n"
            "extendedKeyUsage=serverAuth\n", encoding="ascii"
        )
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-days", "1", "-config", "cert.cnf", "-keyout", "key.pem",
                        "-out", "cert.pem"], cwd=work, check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
        subprocess.run(["go", "test", "-c", "-mod=readonly", "-o", str(work / "h3.test"),
                        "./http3"], cwd=ROOT, check=True)
        await asyncio.wait_for(check_server(work), TIMEOUT)
        for version in (1, 2):
            for native_server in (False, True):
                await asyncio.wait_for(check_h3(work, version, native_server), 25)
                if "enable_datagrams" in inspect.signature(H3Connection).parameters:
                    await asyncio.wait_for(check_h3(work, version, native_server, datagrams=True), 25)
                elif version == 1 and not native_server:
                    print("SKIP HTTP Datagrams: aioquic lacks independent datagram support")
        for retry in (False, True):
            await asyncio.wait_for(check_client(work, retry), TIMEOUT)


if __name__ == "__main__":
    asyncio.run(main())
