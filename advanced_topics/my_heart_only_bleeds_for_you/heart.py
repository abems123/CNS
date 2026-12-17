import socket


def build_client_hello(server_name: str | None = None) -> bytes:
    """Build a TLS 1.2 ClientHello advertising heartbeat (0x000f)."""
    version = b"\x03\x03"  # TLS 1.2
    random_bytes = b"\x01" * 32
    session_id = b"\x00"

    # ECDHE-RSA / ECDSA AES-256-GCM-SHA384 + RSA fallback suites
    cipher_list = b"\xc0\x30\xc0\x2c\x00\x9d\x00\x2f\x00\x35"
    cipher_suites = len(cipher_list).to_bytes(2, "big") + cipher_list
    compression = b"\x01\x00"

    ext_sni = b""
    if server_name:
        name_b = server_name.encode("ascii")
        entry = b"\x00" + len(name_b).to_bytes(2, "big") + name_b
        sni_list = len(entry).to_bytes(2, "big") + entry
        ext_sni = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list

    ext_heartbeat = b"\x00\x0f\x00\x01\x01"  # heartbeat, peer allowed to send
    ext_groups = b"\x00\x0a\x00\x08\x00\x06\x00\x17\x00\x18\x00\x19"
    ext_sig_algs = (
        b"\x00\x0d\x00\x14\x00\x12"
        b"\x04\x03\x05\x03\x06\x03\x08\x04\x08\x05\x08\x06\x04\x01\x05\x01\x06\x01"
    )
    ext_reneg = b"\xff\x01\x00\x01\x00"

    exts_body = ext_sni + ext_heartbeat + ext_groups + ext_sig_algs + ext_reneg
    extensions = len(exts_body).to_bytes(2, "big") + exts_body

    ch_body = version + random_bytes + session_id + cipher_suites + compression + extensions
    hs_msg = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
    return b"\x16\x03\x01" + len(hs_msg).to_bytes(2, "big") + hs_msg


def build_heartbeat_message(payload: bytes, claimed_length: int | None = None, pad_len: int = 16) -> bytes:
    """Build an RFC 6520 HeartbeatRequest inner message (type=0x01)."""
    hb_type = b"\x01"
    length_field = (len(payload) if claimed_length is None else claimed_length).to_bytes(2, "big")
    padding = b"\x00" * pad_len
    return hb_type + length_field + payload + padding


def wrap_tls_record(content_type: int, payload: bytes, version: bytes = b"\x03\x03") -> bytes:
    """Wrap payload bytes in a 5-byte TLS record header."""
    return bytes([content_type]) + version + len(payload).to_bytes(2, "big") + payload


def recv_tls_record(sock: socket.socket) -> tuple[int, int, bytes] | None:
    """Read one full TLS record (5-byte header + payload)."""
    hdr = b""
    while len(hdr) < 5:
        chunk = sock.recv(5 - len(hdr))
        if not chunk:
            return None
        hdr += chunk

    ctype = hdr[0]
    ver = int.from_bytes(hdr[1:3], "big")
    length = int.from_bytes(hdr[3:5], "big")

    body = bytearray()
    while len(body) < length:
        chunk = sock.recv(length - len(body))
        if not chunk:
            break
        body.extend(chunk)
    return ctype, ver, bytes(body)


def read_server_flight(host: str, port: int, timeout: float = 3.0) -> list[tuple[int, int, bytes]]:
    """Send ClientHello and collect the server's initial handshake flight."""
    flight: list[tuple[int, int, bytes]] = []
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(build_client_hello(server_name=host))
        while True:
            sock.settimeout(timeout)
            try:
                rec = recv_tls_record(sock)
            except TimeoutError:
                break
            if rec is None:
                break
            flight.append(rec)
            ctype, _, payload = rec
            if ctype == 0x15:  # Alert
                break
            # ServerHelloDone handshake message has type 0x0e and length 0
            if ctype == 0x16 and b"\x0e\x00\x00\x00" in payload:
                break
    return flight


if __name__ == "__main__":
    records = read_server_flight("cns-test.idlab.uantwerpen.be", 50021)
    for i, (ctype, ver, payload) in enumerate(records):
        print(f"Record {i}: content_type=0x{ctype:02x}, version=0x{ver:04x}, len={len(payload)}")

    hb_inner = build_heartbeat_message(b"PING")
    hb_record = wrap_tls_record(0x18, hb_inner)
    print("Heartbeat record hex:", hb_record.hex())
