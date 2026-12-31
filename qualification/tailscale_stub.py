"""Stand in for tailscaled in the setup lab. It opens a tunnel device with the
addresses, rules and routes of a selected exit and answers the local API.
Nothing reads the tunnel, so no packet leaves it and no exit can be verified.
"""

import fcntl
import json
import os
import socketserver
import struct
import subprocess
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

SOCKET = Path('/run/tailscale/tailscaled.sock')
TUNNEL = 'tailscale0'
EXIT = 'fixture7'
TUNSETIFF = 0x400454CA
IFF_TUN, IFF_NO_PI = 0x0001, 0x1000
FAMILIES = {
    '-4': ('100.64.0.9/32', '100.100.100.100/32'),
    '-6': ('fd7a:115c:a1e0::9/128', 'fd7a:115c:a1e0::53/128'),
}
MARK = ['fwmark', '0x80000/0xff0000']
RULES = [
    ['priority', '5210', *MARK, 'lookup', 'main'],
    ['priority', '5230', *MARK, 'lookup', 'default'],
    ['priority', '5250', *MARK, 'unreachable'],
    ['priority', '5270', 'lookup', '52'],
]

prefs = {
    'CorpDNS': True,
    'ExitNodeAllowLANAccess': False,
    'ExitNodeIP': '',
    'ExitNodeID': '',
}


def status(version):
    peer = {
        'ID': EXIT,
        'DNSName': 'lake-9.mullvad.ts.net.',
        'Online': True,
        'ExitNodeOption': True,
    }
    selected = {'ExitNodeStatus': {'ID': EXIT, 'Online': True}} if prefs['ExitNodeID'] else {}
    return {
        'Version': version,
        'BackendState': 'Running',
        'Peer': {'nodekey:fixture': peer},
        **selected,
    }


def ip(*args):
    subprocess.run([sys.argv[2], *args], check=True)


def tunnel():
    device = os.open('/dev/net/tun', os.O_RDWR)
    request = struct.pack('16sH22x', TUNNEL.encode(), IFF_TUN | IFF_NO_PI)
    fcntl.ioctl(device, TUNSETIFF, request)
    ip('link', 'set', TUNNEL, 'mtu', '1280', 'up')
    for family, (address, resolver) in FAMILIES.items():
        ip(family, 'address', 'add', address, 'dev', TUNNEL)
        for route in (resolver, 'default'):
            ip(family, 'route', 'add', route, 'dev', TUNNEL, 'table', '52')
        for rule in RULES:
            subprocess.run([sys.argv[2], family, 'rule', 'del', *rule], capture_output=True)
            ip(family, 'rule', 'add', *rule)
    return device


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def reply(self, value):
        body = json.dumps(value).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        known = {'/localapi/v0/status': status(sys.argv[1]), '/localapi/v0/prefs': prefs}
        self.reply(known[self.path])

    def do_PATCH(self):
        change = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        automatic = change['AutoExitNode'] == 'any'
        prefs['ExitNodeID'] = EXIT if automatic else change['ExitNodeID']
        prefs['AutoExitNode'] = change['AutoExitNode']
        self.reply(prefs)

    def address_string(self):
        return 'local'


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


if __name__ == '__main__':
    held = tunnel()
    SOCKET.unlink(missing_ok=True)
    with Server(str(SOCKET), Handler) as server:
        SOCKET.chmod(0o666)
        server.serve_forever()
