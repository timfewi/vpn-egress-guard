DROP_IN = '/run/systemd/system/vpn-egress-guard-base.service.d'
SLOW = '[Unit]\\nRefuseManualStop=no\\n[Service]\\nExecStart=\\nExecStart=/run/current-system/sw/bin/sleep 60\\n'
NEEDS_GUARD = ('NetworkManager', 'tailscaled', 'vpn-egress-guard-worker', 'vpn-egress-guard')

with subtest('Slow failures end after five attempts and the network stays off'):
    closed_with_working_path()
    device.succeed(f"mkdir -p {DROP_IN} && printf '{SLOW}' > {DROP_IN}/slow.conf")
    device.succeed('systemctl daemon-reload && systemctl stop vpn-egress-guard-base')
    device.succeed('systemctl reset-failed vpn-egress-guard-base')
    device.succeed('systemctl start --no-block NetworkManager tailscaled')
    device.wait_until_succeeds(
        'systemctl show -P Result vpn-egress-guard-base | grep -qx start-limit-hit', timeout=120
    )
    journal = device.succeed('journalctl -b -o cat -u vpn-egress-guard-base')
    assert journal.count('start operation timed out') == 5, journal
    assert 'NetworkManager' not in device.succeed('systemctl list-jobs')
    for unit in NEEDS_GUARD:
        device.fail(f'systemctl is-active {unit}')
    device.succeed('nft list table inet vpn_guard')
    denied()
