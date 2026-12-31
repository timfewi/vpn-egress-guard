# Runs in the NixOS test driver, which provides the three machines.
import re

PAGE = "timeout 3 bash -c 'exec 3<>/dev/tcp/192.168.1.1/80'"
GLOBAL6 = 'ip -6 -o address show dev wlan0 scope global | grep -q 2001:db8:5:'
STATUS = 'NO_COLOR=1 vpnctl status --human | tee /run/status-view'
HIDDEN = 'nsenter -t $(systemctl show -P MainPID tailscaled) -m cat /etc/resolv.conf'
FILES = '/etc/resolv.conf /etc/vpn-egress-guard/*'


def started(unit):
    text = device.succeed(f'systemctl show -P ActiveEnterTimestampMonotonic {unit}')
    assert int(text) > 0, unit
    return int(text)


def retries(unit):
    return int(device.succeed(f'systemctl show -P NRestarts {unit}'))


def denied():
    for account in ('root', 'nobody', 'vpnegress'):
        device.fail(f'runuser -u {account} -- {PAGE}')


def closed_with_working_path():
    # Only a complete path and an accepted exit start the checks in the tunnel.
    tunnel = 'Reason +(IPv4|IPv6|DNS) check failed'
    device.wait_until_succeeds(f"{STATUS} | grep -Eq '{tunnel}'", timeout=40)
    status = device.succeed('cat /run/status-view')
    assert 'lake-9 (automatic)' in status and 'Blocked' in status, status
    assert re.search('Exit +OK', status), status
    denied()


start_all()
for unit in ('dnsmasq', 'radvd', 'page'):
    router.wait_for_unit(unit)
unguarded.wait_until_succeeds(PAGE, timeout=60)
