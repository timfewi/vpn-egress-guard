"""Private VDE links for the lab only. No default or Internet route."""

from pathlib import Path
import socket
import subprocess
import sys


APP = ['9.9.9.10', '2606:4700:4700::1112']
DNS = ['100.100.100.100', 'fd7a:115c:a1e0::53']
BOOT = ['9.9.9.9', '2606:4700:4700::1111']
TRANSPORT = ['8.8.4.4', '2606:4700::4']
LAN = ['192.0.2.1', '2001:db8:1::1']
SSH = ['100.64.1.2', 'fd7a:115c:a1e0::2']
OTHER = ['100.64.1.3', 'fd7a:115c:a1e0::3']
HOST = ['100.64.1.1', 'fd7a:115c:a1e0::1']
INJECT = ['198.51.100.2', '2001:db8:3::2']
GATE = ['198.51.100.1', '2001:db8:3::1']


def run(cmd):
    subprocess.run(cmd.split(), check=True, timeout=4)


def addresses(link, targets, masks=(32, 128), prefix=''):
    for i, addr in enumerate(targets):
        run(f'{prefix}ip addr replace {addr}/{masks[i]} dev {link}' + (' nodad' if i else ''))


def routes(link, targets, gateways, prefix=''):
    for addr, gateway in zip(targets, gateways, strict=True):
        run(f'{prefix}ip route replace {addr} via {gateway} dev {link}')


def mesh(peer, remote_mac):
    # Tagged Ethernet stand-in for the output name and numeric ifindex, not
    # the supported TUN topology. The closed policy allows ND only on uplink0.
    run('ip link add link labwire0 name tailscale0 type vlan id 52')
    run('ip link set tailscale0 up')
    addresses('tailscale0', SSH if peer else HOST, (24, 64))
    for addr in HOST if peer else SSH:
        run(f'ip neigh replace {addr} lladdr {remote_mac} nud permanent dev tailscale0')
    if peer:
        for targets in (OTHER, APP, DNS):
            addresses('tailscale0', targets)
        routes('tailscale0', INJECT, HOST)
    else:
        for targets in (APP, DNS, OTHER):
            routes('tailscale0', targets, SSH)


def setup(role, remote_mac):
    if role == 'recreate':
        old = socket.if_nametoindex('tailscale0')
        run('ip link del tailscale0')
        mesh(False, remote_mac)
        assert old != socket.if_nametoindex('tailscale0')
        return
    if role == 'remap':
        for addr in HOST:
            run(f'ip neigh replace {addr} lladdr {remote_mac} nud permanent dev tailscale0')
        run('ip neigh flush dev uplink0')
        run('ip -n injector neigh flush dev injector0')
        return
    assert {name for _, name in socket.if_nameindex()} == {'lo', 'uplink0', 'labwire0', 'injector0'}
    for family in ('-4', '-6'):
        assert not subprocess.check_output(['ip', family, 'route', 'show', 'default'])
    for link in ('uplink0', 'labwire0', 'injector0'):
        run(f'ip link set {link} up')
    if role == 'peer':
        addresses('uplink0', LAN, (24, 64))
        for targets in (BOOT, TRANSPORT):
            addresses('uplink0', targets)
        # Only the peer has an additional namespace. A third, separate wire
        # sends traffic through the subject toward the monitored echo server.
        run('ip netns add injector')
        run('ip link set injector0 netns injector')
        run('ip -n injector link set injector0 up')
        run('ip -n injector link set lo up')
        prefix = 'ip netns exec injector '
        addresses('injector0', INJECT, (24, 64), prefix)
        routes('injector0', APP, GATE, prefix)
    else:
        if role == 'control':
            addresses('uplink0', ['192.0.2.2', '2001:db8:1::2'], (24, 64))
        for targets in (BOOT, TRANSPORT):
            routes('uplink0', targets, LAN)
        addresses('injector0', GATE, (24, 64))
        run('sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1')
    mesh(role == 'peer', remote_mac)
    Path('/run/lab-wire').write_text(remote_mac)


if __name__ == '__main__':
    assert Path('/etc/lab/wire.py').is_file() and Path('/run/current-system').is_dir()
    setup(*sys.argv[1:])
