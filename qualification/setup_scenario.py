with subtest('The network offers an IPv6 address without the guard'):
    unguarded.wait_until_succeeds(GLOBAL6, timeout=60)

with subtest('The documented options boot closed with a complete network path'):
    for unit in ('NetworkManager', 'vpn-egress-guard-worker', 'vpn-egress-guard'):
        device.wait_for_unit(unit)
    device.wait_until_succeeds('ip -4 -o address show dev wlan0 | grep -q 192.168.1.', timeout=60)
    closed_with_working_path()
    for unit in ('vpn-egress-guard-base', 'vpn-egress-guard-init'):
        assert retries(unit) == 0, unit
        assert started(unit) < started('NetworkManager')

with subtest('Router advertisements reach the device but set no address'):
    before = int(device.succeed('nstat -az Ip6InReceives | awk "END {print \\$2}"'))
    device.sleep(9)
    after = int(device.succeed('nstat -az Ip6InReceives | awk "END {print \\$2}"'))
    assert after > before, (before, after)
    device.fail(GLOBAL6)

with subtest('A repeated activation keeps unchanged files and mounts'):
    inodes = device.succeed(f'stat -c "%n %i" {FILES}')
    daemon = device.succeed('systemctl show -P MainPID tailscaled')
    device.succeed('/run/current-system/activate')
    assert daemon == device.succeed('systemctl show -P MainPID tailscaled')
    assert inodes == device.succeed(f'stat -c "%n %i" {FILES}')
    assert device.succeed(HIDDEN).strip() == 'nameserver 9.9.9.9'

with subtest('An activation by hand repairs the resolver after an identical replacement'):
    device.succeed('cp -p /etc/resolv.conf /etc/copy && mv -Tf /etc/copy /etc/resolv.conf')
    assert device.execute(HIDDEN)[1].strip() != 'nameserver 9.9.9.9'
    device.succeed('/run/current-system/activate')
    assert device.succeed(HIDDEN).strip() == 'nameserver 9.9.9.9'
    closed_with_working_path()

with subtest('A switch repairs changed files and the resolver of a running daemon'):
    device.succeed('ln -sfn /dev/null /etc/resolv.conf')
    device.succeed('echo " " >> /etc/vpn-egress-guard/links.json')
    assert device.execute(HIDDEN)[1].strip() != 'nameserver 9.9.9.9'
    device.succeed('/run/current-system/bin/switch-to-configuration test')
    assert device.succeed(HIDDEN).strip() == 'nameserver 9.9.9.9'
    assert device.succeed('stat -c "%F %a %U" /etc/resolv.conf').strip() == 'regular file 644 root'
    assert device.succeed('cat /etc/resolv.conf') == 'nameserver 100.100.100.100\n'
    closed_with_working_path()
    device.succeed('systemctl restart vpn-egress-guard-worker')
    device.wait_for_unit('vpn-egress-guard')
    closed_with_working_path()
