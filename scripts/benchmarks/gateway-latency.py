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
p.add_argument('--samples', action='store_true')
a = p.parse_args()
MESSAGE = bytes(range(64))
TARGET = ("10.99.0.2", 5202)
MAX_WORKLOAD_SECONDS = 60


class EchoClosed(ConnectionError):
    pass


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
            raise EchoClosed('truncated echo')
        reply.extend(data)
    if reply != MESSAGE:
        raise RuntimeError('echo payload mismatch')


def distribution(values):
    values = sorted(values)
    if not values:
        return {**{f'p{n}_ms': None for n in [50, 95, 99]}, 'mean_ms': None, 'max_ms': None}
    return {**{f'p{n}_ms': values[min(len(values) - 1, (len(values) * n + 99) // 100 - 1)] for n in [50, 95, 99]}, 'mean_ms': sum(values)/len(values), 'max_ms': values[-1]}


def client():
    result = {}
    for workload in ['fresh', 'persistent']:
        values, errors, setup_errors = [], {}, {}
        sock = None
        stages = {'connect': [], 'exchange': [], 'close': []}
        attempts = 0
        started = time.perf_counter()
        deadline = started + MAX_WORKLOAD_SECONDS
        setup_ok = True
        try:
            if workload == 'persistent':
                try:
                    sock = socket.create_connection(TARGET, timeout=5)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    for _ in range(20):
                        exchange(sock)
                except OSError as error:
                    setup_errors[type(error).__name__] = 1
                    setup_ok = False
            if setup_ok:
                for _ in range(a.count):
                    if time.perf_counter() >= deadline:
                        break
                    attempts += 1
                    t = time.perf_counter()
                    successful = False
                    try:
                        if workload == 'fresh':
                            sock = socket.create_connection(TARGET, timeout=5)
                            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        connected = time.perf_counter()
                        exchange(sock)
                    except OSError as error:
                        name = type(error).__name__
                        errors[name] = errors.get(name, 0) + 1
                        if workload == 'persistent':
                            break  # Preserve one persistent connection; never silently reconnect.
                    else:
                        replied = time.perf_counter()
                        values.append((replied - t) * 1000)
                        stages['connect'].append((connected - t) * 1000)
                        stages['exchange'].append((replied - connected) * 1000)
                        successful = True
                    finally:
                        if workload == 'fresh' and sock:
                            closing = time.perf_counter()
                            sock.close()
                            sock = None
                            if successful:
                                stages['close'].append((time.perf_counter() - closing) * 1000)
        finally:
            if sock:
                sock.close()
        elapsed = time.perf_counter() - started
        result[workload] = {'count': len(values), 'target_count': a.count,
            'attempts': attempts, 'failures': sum(errors.values()), 'errors': errors,
            'setup_errors': setup_errors, 'skipped': a.count - attempts,
            'success_fraction': len(values) / a.count if a.count else 0,
            'elapsed_seconds': elapsed, 'requests_per_second': len(values) / elapsed,
            'stages': {name: distribution(times) for name, times in stages.items()},
            **distribution(values)}
        if a.samples:
            result[workload]['samples_ms'] = values
    print(json.dumps(result))


if __name__ == '__main__':
    if a.role == 'server':
        asyncio.run(serve())
    else:
        client()
