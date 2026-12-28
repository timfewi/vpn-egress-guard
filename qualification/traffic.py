"""Synthetic echo endpoints. Run only on a private qualification VLAN."""

import selectors
import socket
import sys


def endpoint(address, protocol):
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM if protocol == 'tcp' else socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    return sock


def serve(ports, addresses):
    poll = selectors.DefaultSelector()
    # Bind each alias separately: UDP wildcard replies may use a different
    # source address, making a reachable path look like a filter drop.
    for address in addresses:
        for protocol in ('tcp', 'udp'):
            for port in ports:
                sock = endpoint(address, protocol)
                sock.bind((address, port))
                if protocol == 'tcp':
                    sock.listen(32)
                poll.register(sock, selectors.EVENT_READ, protocol)
    print('echo ready', flush=True)
    while True:
        for event, _ in poll.select():
            sock = event.fileobj
            if event.data == 'tcp':
                stream, _ = sock.accept()
                poll.register(stream, selectors.EVENT_READ, 'connected')
            elif event.data == 'udp':
                data, peer = sock.recvfrom(1024)
                sock.sendto(data, peer)
            else:
                try:
                    data = sock.recv(1024)
                    if data:
                        sock.sendall(data)
                        continue
                except ConnectionError:
                    pass
                poll.unregister(sock)
                sock.close()


def probe(address, protocol, port, source):
    with endpoint(address, protocol) as sock:
        sock.settimeout(0.65)
        sock.bind(('::' if ':' in address else '0.0.0.0', int(source)))
        token = f'lab:{source}'.encode()
        try:
            sock.connect((address, int(port)))
            sock.sendall(token)
            if sock.recv(128) != token:
                raise RuntimeError('invalid echo')
        except (TimeoutError, PermissionError):
            print('blocked')
        else:
            print('received')


if __name__ == '__main__':
    if sys.argv[1] == 'serve':
        addresses = ['0.0.0.0', '::']
        if sys.argv[2] == 'peer':
            from wire import APP, BOOT, DNS, LAN, OTHER, TRANSPORT

            addresses = APP + BOOT + DNS + LAN + OTHER + TRANSPORT
        serve([int(p) for p in sys.argv[3:]], addresses)
    else:
        probe(*sys.argv[1:])
