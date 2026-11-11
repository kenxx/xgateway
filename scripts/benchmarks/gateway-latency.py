#!/usr/bin/env python3
"""Local echo workload: one message per fresh TCP connection and a persistent stream."""
import argparse
import asyncio
import json
import socket
import time

p = argparse.ArgumentParser()
p.add_argument('role', choices=['server', 'client'])
p.add_argument('--count', type=int, default=500)
a = p.parse_args()
MESSAGE = bytes(range(64))


async def echo(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.CancelledError):
        pass
    finally:
        writer.close()


async def serve():
    server = await asyncio.start_server(echo, '10.99.0.2', 5202)
    async with server:
        await server.serve_forever()


def exchange(sock):
    sock.sendall(MESSAGE)
    reply = bytearray()
    while len(reply) < len(MESSAGE):
        data = sock.recv(len(MESSAGE) - len(reply))
        if not data:
            raise RuntimeError('truncated echo')
        reply.extend(data)
    if reply != MESSAGE:
        raise RuntimeError('echo payload mismatch')


def distribution(values):
    values = sorted(values)
    return {f'p{n}_ms': values[min(len(values) - 1, (len(values) * n + 99) // 100 - 1)] for n in [50, 95, 99]}


def client():
    result = {}
    for workload in ['fresh', 'persistent']:
        values = []
        sock = None
        started = time.perf_counter()
        try:
            if workload == 'persistent':
                sock = socket.create_connection(('10.99.0.2', 5202), timeout=5)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                for _ in range(20):
                    exchange(sock)
            for _ in range(a.count):
                t = time.perf_counter()
                if workload == 'fresh':
                    sock = socket.create_connection(('10.99.0.2', 5202), timeout=5)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                exchange(sock)
                if workload == 'fresh':
                    sock.close()
                    sock = None
                values.append((time.perf_counter() - t) * 1000)
        finally:
            if sock:
                sock.close()
        elapsed = time.perf_counter() - started
        result[workload] = {'count': len(values), 'elapsed_seconds': elapsed, 'requests_per_second': len(values) / elapsed, **distribution(values)}
    print(json.dumps(result))


if __name__ == '__main__':
    if a.role == 'server':
        asyncio.run(serve())
    else:
        client()
