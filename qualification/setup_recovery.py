with subtest('A failed first attempt is repeated before networking starts'):
    closed_with_working_path()
    assert retries('vpn-egress-guard-base') > 0
    assert started('vpn-egress-guard-base') < started('NetworkManager')

with subtest('Changed wiring keeps the worker and the network off'):
    device.succeed('echo " " >> /etc/vpn-egress-guard/links.json')
    device.succeed('systemctl restart --no-block vpn-egress-guard-worker')
    device.wait_until_succeeds('test $(systemctl show -P NRestarts vpn-egress-guard-worker) -gt 1')
    device.fail('systemctl is-active vpn-egress-guard-worker')
    device.fail('systemctl is-active vpn-egress-guard')
    denied()

with subtest('A cold boot repairs the wiring and closes again'):
    device.shutdown()
    device.start()
    closed_with_working_path()
