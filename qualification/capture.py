"""Bounded guest observations for the isolated lab. No top-level effects."""

import os
import select
import socket
import subprocess
import time


_NFT = '/run/current-system/sw/bin/nft'
_LIMIT = 512 * 1024


def clock_ns() -> list[int]:
    return [time.clock_gettime_ns(c) for c in (time.CLOCK_BOOTTIME, time.CLOCK_MONOTONIC)]


def clock() -> list[int]:
    return [tick // 1_000_000 for tick in clock_ns()]


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError('nft deadline exceeded')
    return left


def _pipe(stream, data, deadline):
    reading = data is None
    output = bytearray()
    fd = stream.fileno()
    os.set_blocking(fd, False)
    poller = select.poll()
    poller.register(fd, select.POLLIN if reading else select.POLLOUT)
    while reading or data:
        if not poller.poll(1000 * _remaining(deadline)):
            raise TimeoutError('nft pipe timeout')
        _remaining(deadline)
        try:
            if reading:
                chunk = os.read(fd, min(65536, _LIMIT + 1 - len(output)))
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > _LIMIT:
                    raise ValueError('oversized nft listing')
            else:
                data = data[os.write(fd, data):]
        except BlockingIOError:
            continue
    return output


class Nft:
    def __init__(self, fence=None):
        self.fence = fence
        self.busy = False
        self.finish_bracket()

    def begin_bracket(self, mutation):
        start = time.monotonic()
        self.through = start + 0.600
        self.reads = None if mutation else start + 0.450

    def finish_bracket(self):
        self.through = self.reads = None

    def _run(self, args, data=None, success=True):
        if self.busy:
            raise RuntimeError('unconfirmed previous helper')
        reading = data is None
        start = time.monotonic()
        deadline = start + 0.150
        if self.through is not None:
            deadline = min(deadline, self.through)
            if reading:
                if self.reads is None:
                    self.reads = start + 0.450
                deadline = min(deadline, self.reads)
        _remaining(deadline)
        # Never let the parent's exit release the lock on a pending writer.
        proc = subprocess.Popen([_NFT, *args], bufsize=0,
                                pass_fds=(self.fence.fileno(),) if self.fence else (),
                                stdin=subprocess.DEVNULL if reading else subprocess.PIPE,
                                stdout=subprocess.PIPE if reading else subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        self.busy = True
        try:
            with proc.stdout if reading else proc.stdin as stream:
                output = _pipe(stream, data, deadline)
            code = proc.wait(timeout=_remaining(deadline))
        except BaseException:
            reap = time.monotonic()
            try:
                proc.kill()
            finally:
                proc.wait(timeout=max(0, 0.150 - (time.monotonic() - reap)))
                _remaining(reap + 0.150)
                self.busy = False
            raise
        self.busy = False
        _remaining(deadline)
        if code < 0 or (code == 0) != success:
            raise RuntimeError('unexpected nft exit status')
        if not output.isascii():
            raise ValueError('non-ASCII nft listing')
        return output.decode('ascii')

    def listing(self, text: bool) -> str:
        flags = ['-a'] if text else ['-a', '-j']
        return self._run([*flags, '-n', 'list', 'table', 'inet', 'vpn_guard'])

    def batch(self, source: str, success=True) -> None:
        if self.fence is None:
            raise RuntimeError('read-only observation')
        if len(source) > _LIMIT or not source.isascii():
            raise ValueError('invalid nft input')
        self._run(['-f', '-'], memoryview(source.encode('ascii')), success)


def identity(expected: int, stale: bool) -> list:
    actual = socket.if_nametoindex('tailscale0')
    for index in (expected, actual):
        if type(index) is not int or not 1 < index < 2**31:
            raise ValueError('invalid interface index')
    reverse = socket.if_indextoname(actual)
    if reverse != 'tailscale0':
        raise RuntimeError('interface reverse lookup mismatch')
    if stale:
        names = dict(socket.if_nameindex())
        if expected in names or actual == expected or names.get(actual) != reverse:
            raise RuntimeError('invalid stale interface state')
    elif actual != expected:
        raise RuntimeError('interface index changed')
    return [actual, reverse, expected if stale else 0]


def links() -> socket.socket:
    monitor = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    try:
        monitor.bind((0, 1))  # RTMGRP_LINK
        monitor.setblocking(False)
    except BaseException:
        monitor.close()
        raise
    return monitor


def quiet(monitor) -> bool:
    try:
        monitor.recv(1, socket.MSG_PEEK)
    except BlockingIOError:
        return True
    except OSError:
        return False
    return False
