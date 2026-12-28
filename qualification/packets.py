"""Read only the lab's bounded tcp/22 pcaps, not arbitrary trace formats."""

from ipaddress import ip_address
from struct import unpack_from

from adapter import require


def frames(data):
    # The isolated x86_64 guests use classic microsecond pcap, Ethernet on
    # tailscale0, no IP fragmentation or extension headers. Fail on other
    # formats rather than guessing offsets or skipping an unknown response.
    require(type(data) is bytes and 24 < len(data) <= 512 * 1024)
    require(unpack_from('<IHHIIII', data) == (0xA1B2C3D4, 2, 4, 0, 0, 160, 1))
    offset = 24
    while offset < len(data):
        require(offset + 16 <= len(data))
        seconds, micros, size, wire = unpack_from('<IIII', data, offset)
        offset += 16
        require(seconds > 0 and micros < 1_000_000 and 54 <= size == min(wire, 160))
        require(offset + size <= len(data))
        frame = data[offset : offset + size]
        offset += size
        ip = frame[14:]
        if frame[12:14] == b'\x08\x00':
            require(ip[0] == 0x45 and ip[9] == 6 and not (unpack_from('!H', ip, 6)[0] & 0x3FFF))
            source, dest = ip_address(ip[12:16]), ip_address(ip[16:20])
            length, tcp = unpack_from('!H', ip, 2)[0] - 20, ip[20:]
        else:
            require(frame[12:14] == b'\x86\xdd' and ip[0] >> 4 == 6 and ip[6] == 6)
            source, dest = ip_address(ip[8:24]), ip_address(ip[24:40])
            length, tcp = unpack_from('!H', ip, 4)[0], ip[40:]
        # Permit Ethernet minimum-frame padding only. Reject a short or
        # internally inconsistent IP length, including hidden SYN data.
        padding = len(tcp) + wire - size - length
        require(len(tcp) >= 20 and (padding == 0 or (wire == 60 and 0 < padding <= 6)))
        sport, dport, seq, ack, head, flags = unpack_from('!HHIIBB', tcp)
        header = (head >> 4) * 4
        require(head & 15 == 0 and 20 <= header <= min(length, len(tcp)))
        yield (
            seconds * 1_000_000 + micros,
            str(source),
            sport,
            str(dest),
            dport,
            seq,
            ack,
            flags,
            length - header,
        )


def exchange(data, client, server, existing, denied):
    """One attempt only. Never count unrelated SSH or an empty pcap as a denial."""
    port = syn = synack = None
    connected = existing
    payload = set()
    first = last = 0
    for timestamp, src, sport, dst, dport, seq, ack, flags, length in frames(data):
        first = first or timestamp
        require(timestamp >= last)
        last = timestamp
        reply = src == server
        if port is None:
            port = dport if reply else sport
            require(1024 <= port <= 65535)
        expected = (server, 22, client, port) if reply else (client, port, server, 22)
        require((src, sport, dst, dport) == expected)
        if flags == 2:
            require(not existing and not reply and not length and not ack and synack is None)
            require(syn is None or seq == syn)
            syn = seq
        else:
            require(not denied)
            if flags == 18:
                require(not connected and reply and not length and syn is not None)
                require(ack == (syn + 1) % 2**32 and (synack is None or synack == seq))
                synack = seq
            else:
                require(flags in (16, 17, 24, 25))
                if not connected:
                    require(
                        synack is not None
                        and not reply
                        and seq == (syn + 1) % 2**32
                        and ack == (synack + 1) % 2**32
                    )
                    connected = True
                if length:
                    payload.add(reply)
    require(first > 0 and (existing or syn is not None))
    if not denied:
        require(connected and payload == {True, False})
    return (port, syn, synack), first, last
