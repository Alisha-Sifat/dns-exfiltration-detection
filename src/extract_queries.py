"""
extract_queries.py
------------------
Reads raw packet captures (.pcap) and writes one row per DNS *query* to a CSV.

Why we wrote our own extractor
    The CIC-Bell-DNS-EXF-2021 captures were recorded with a 96-byte limit per
    packet (snaplen = 96). Normal DNS queries are short and survive intact, but
    the exfiltration queries are long (up to ~250 bytes), so only their first
    96 bytes were saved. Standard DNS parsers reject these cut-off packets, which
    is why the dataset's own CSV files contain almost no exfiltration traffic.

    This extractor reads the DNS question section byte by byte and stops
    cleanly when the packet runs out. It also recovers the TRUE length of the
    query name from the UDP length field, which is stored in the header and is
    never truncated.

Usage
    python src/extract_queries.py <label> <output.csv> <file1.pcap> [file2.pcap ...]
    label: "benign" or "attack" (the capture's session type)
"""

import csv
import math
import socket
import sys
from collections import Counter

import dpkt

UDP_HEADER = 8
DNS_HEADER = 12
QTYPE_QCLASS = 4
ATTACKER_DOMAIN = "cicresearch.ca"


def ip_to_str(raw):
    family = socket.AF_INET if len(raw) == 4 else socket.AF_INET6
    return socket.inet_ntop(family, raw)


def read_labels(payload):
    """Read the query name label by label from the DNS payload.

    Returns (labels, complete, qtype).
    complete is False when the packet was cut off in the middle of the name.
    """
    labels, pos = [], DNS_HEADER
    while pos < len(payload):
        length = payload[pos]
        if length == 0:  # end of name
            qtype = None
            if pos + 3 <= len(payload):
                qtype = int.from_bytes(payload[pos + 1:pos + 3], "big")
            return labels, True, qtype
        if length > 63:  # compression pointer or garbage: not a normal query
            return labels, False, None
        text = payload[pos + 1:pos + 1 + length].decode("ascii", "replace")
        labels.append(text)
        if pos + 1 + length > len(payload):  # label was cut off
            return labels, False, None
        pos += 1 + length
    return labels, False, None


def entropy(text):
    """Shannon entropy in bits per character (how random a string looks)."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def is_exfil(labels, complete):
    """Ground-truth rule for DNSExfiltrator traffic.

    Its queries look like  <chunk number>.<base64url data>.cicresearch.ca
    (or 'init.<data>...' for the first query). When the packet is complete we
    simply check the domain; when it is truncated we check that pattern.
    """
    name = ".".join(labels).lower()
    if complete:
        return name.endswith(ATTACKER_DOMAIN)
    if len(labels) >= 1 and (labels[0].isdigit() or labels[0] == "init"):
        return len(labels) == 1 or len(labels[1]) >= 10
    return False


def open_capture(fh):
    """Open a .pcap or .pcapng file (Wireshark saves either)."""
    try:
        return dpkt.pcap.Reader(fh)
    except ValueError:
        fh.seek(0)
        return dpkt.pcapng.Reader(fh)


def ip_layer(buf, linktype):
    """Return the IP packet inside a captured frame, for common link types."""
    if linktype == dpkt.pcap.DLT_EN10MB:                 # Ethernet / most Wi-Fi captures
        return dpkt.ethernet.Ethernet(buf).data
    if linktype == dpkt.pcap.DLT_LINUX_SLL:              # Linux "any" interface
        return dpkt.sll.SLL(buf).data
    if linktype == 276:                                   # Linux "any", newer format
        return dpkt.sll2.SLL2(buf).data
    if linktype == dpkt.pcap.DLT_NULL:                   # loopback
        return dpkt.loopback.Loopback(buf).data
    if linktype in (dpkt.pcap.DLT_RAW, 12, 101, 228, 229):  # raw IP (e.g. VPN adapters)
        return dpkt.ip.IP(buf) if buf[0] >> 4 == 4 else dpkt.ip6.IP6(buf)
    return None


def iter_queries(path):
    with open(path, "rb") as fh:
        reader = open_capture(fh)
        linktype = reader.datalink()
        for ts, buf in reader:
            try:
                ip = ip_layer(buf, linktype)
            except Exception:
                continue
            if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)):
                continue
            # Read the UDP header ourselves: dpkt refuses truncated packets.
            raw_udp = bytes(ip.data) if not isinstance(ip.data, bytes) else ip.data
            if isinstance(ip.data, dpkt.udp.UDP):
                sport, dport, ulen = ip.data.sport, ip.data.dport, ip.data.ulen
                payload = bytes(ip.data.data)
            else:
                proto = ip.p if isinstance(ip, dpkt.ip.IP) else ip.nxt
                if proto != 17 or len(raw_udp) < UDP_HEADER:
                    continue
                sport = int.from_bytes(raw_udp[0:2], "big")
                dport = int.from_bytes(raw_udp[2:4], "big")
                ulen = int.from_bytes(raw_udp[4:6], "big")
                payload = raw_udp[UDP_HEADER:]
            if dport != 53 or len(payload) < DNS_HEADER:
                continue
            flags = int.from_bytes(payload[2:4], "big")
            if flags & 0x8000:  # QR bit set: this is a response, skip it
                continue
            labels, complete, qtype = read_labels(payload)
            if not labels:
                continue
            yield ts, ip, sport, ulen, labels, complete, qtype


def main():
    label, out_path, pcaps = sys.argv[1], sys.argv[2], sys.argv[3:]
    fields = ["timestamp", "src_ip", "dst_ip", "src_port", "capture_file",
              "session", "is_exfil", "truncated", "qname_len", "visible_name",
              "n_labels_visible", "first_label", "first_label_len",
              "longest_label_len", "entropy", "digits", "uppercase", "lowercase",
              "special", "qtype"]
    rows = 0
    with open(out_path, "w", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=fields)
        writer.writeheader()
        for path in pcaps:
            for ts, ip, sport, ulen, labels, complete, qtype in iter_queries(path):
                name = ".".join(labels)
                if complete:
                    qname_len = len(name)
                else:
                    # True length from the UDP header (no EDNS in these queries)
                    qname_len = ulen - UDP_HEADER - DNS_HEADER - QTYPE_QCLASS - 2
                # Character statistics use the subdomain part we can see.
                # Complete name: drop the last two labels (e.g. google.com).
                # Truncated name: the domain was cut off, so use every visible label.
                if complete:
                    sub = ".".join(labels[:-2]) if len(labels) > 2 else ""
                else:
                    sub = ".".join(labels)
                writer.writerow({
                    "timestamp": f"{ts:.6f}",
                    "src_ip": ip_to_str(ip.src),
                    "dst_ip": ip_to_str(ip.dst),
                    "src_port": sport,
                    "capture_file": path.split("/")[-1],
                    "session": label,
                    "is_exfil": int(label == "attack" and is_exfil(labels, complete)),
                    "truncated": int(not complete),
                    "qname_len": qname_len,
                    "visible_name": name[:120],
                    "n_labels_visible": len(labels),
                    "first_label": labels[0][:63],
                    "first_label_len": len(labels[0]),
                    "longest_label_len": max(len(x) for x in labels),
                    "entropy": round(entropy(sub.replace(".", "")), 4),
                    "digits": sum(ch.isdigit() for ch in sub),
                    "uppercase": sum(ch.isupper() for ch in sub),
                    "lowercase": sum(ch.islower() for ch in sub),
                    "special": sum(not ch.isalnum() and ch != "." for ch in sub),
                    "qtype": qtype if qtype is not None else "",
                })
                rows += 1
    print(f"wrote {rows} queries to {out_path}")


if __name__ == "__main__":
    main()
