"""
WPA2 4-way handshake crack + CCMP data decryption for the cns-lab capture.

Fixes applied vs. the original script:
  1. The wordlist search now tracks an explicit `found` flag and raises if no
     passphrase matches, instead of silently falling through with a bogus TK
     taken from whatever candidate the loop happened to end on.
  2. CCMP data-frame decryption is generalized to any packet (TA and PN are
     parsed from that packet's own header) instead of being hardcoded to one
     frame.
  3. The nonce's PN bytes are kept in header order (PN0 PN1 PN2 PN3 PN4 PN5),
     not reversed into "big-endian" order -- that reversal was the bug that
     made every decrypted packet come out as noise.
"""

import hashlib
import hmac
from Crypto.Cipher import AES

# ---------------------------------------------------------------------------
# Handshake material (from packets 1/2/13/15 of the capture)
# ---------------------------------------------------------------------------
SSID = "cns-lab"
AA   = bytes.fromhex("02dd8fdbecc7")   # AP MAC
SPA  = bytes.fromhex("027382da9630")   # STA MAC
ANONCE = bytes.fromhex("2fcd8379a19dcb2f18724d241789cfe3b1a20a98fb65f673a7bd9da6289f03d4")
SNONCE = bytes.fromhex("87100f0930e13d9907c776537097d732843ba34b7f01a91575a74768ff8dfeee")

# Full Msg2 EAPOL-Key frame (packet 15), MIC field zeroed in-place for verification
RAW_EAPOL_MSG2_HEX = (
    "0203005f02010a0000000000000000000187100f0930e13d9907c776537097d7"
    "32843ba34b7f01a91575a74768ff8dfeee0000000000000000000000000000000"
    "0000000000000000000000000000000004a117b73a8d28fbe26374c2674122665"
    "0000"
)
EXPECTED_MSG2_MIC = "4a117b73a8d28fbe26374c2674122665"

WORDLIST_PATH = "advanced_topics/handshake/wordlist.txt"

# ---------------------------------------------------------------------------
# WPA2 key derivation
# ---------------------------------------------------------------------------

def prf_384(key: bytes, label: bytes, data: bytes) -> bytes:
    """WPA2 PRF-384 using HMAC-SHA1 (returns 48 bytes = 384 bits)."""
    out = bytearray()
    for i in range(3):
        out.extend(hmac.new(key, label + b"\x00" + data + bytes([i]), hashlib.sha1).digest())
    return bytes(out[:48])


def derive_ptk(pmk: bytes, aa: bytes, spa: bytes, anonce: bytes, snonce: bytes) -> dict:
    mac_pair = sorted([aa, spa])
    nonce_pair = sorted([anonce, snonce])
    b_data = mac_pair[0] + mac_pair[1] + nonce_pair[0] + nonce_pair[1]
    ptk = prf_384(pmk, b"Pairwise key expansion", b_data)
    return {"ptk": ptk, "kck": ptk[0:16], "kek": ptk[16:32], "tk": ptk[32:48]}


def verify_msg2_mic(kck: bytes) -> bool:
    frame = bytearray.fromhex(RAW_EAPOL_MSG2_HEX)
    frame[81:97] = b"\x00" * 16
    computed = hmac.new(kck, bytes(frame), hashlib.sha1).digest()[:16]
    return hmac.compare_digest(computed.hex(), EXPECTED_MSG2_MIC)


def crack_passphrase() -> bytes:
    """Brute force the wordlist. Returns the TK, or raises if nothing matches."""
    with open(WORDLIST_PATH, "rb") as f:
        wordlist = f.read().splitlines()

    for candidate in wordlist:
        pmk = hashlib.pbkdf2_hmac("sha1", candidate, SSID.encode("utf-8"), 4096, 32)
        keys = derive_ptk(pmk, AA, SPA, ANONCE, SNONCE)
        if verify_msg2_mic(keys["kck"]):
            print(f"Passphrase found: {candidate!r}")
            print(f"TK: {keys['tk'].hex()}")
            return keys["tk"]

    raise SystemExit(
        "No matching passphrase found in wordlist -- "
        "check wordlist.txt / SSID / MAC addresses before trusting any decrypted output."
    )


# ---------------------------------------------------------------------------
# CCMP data-frame decryption
# ---------------------------------------------------------------------------
RADIOTAP_LEN = 15   # fixed in this capture (confirmed against the 25-byte ACK frames)
DOT11_HDR_LEN = 24  # non-QoS Data: FC(2)+Dur(2)+Addr1(6)+Addr2(6)+Addr3(6)+SeqCtrl(2)


def decrypt_ccmp_frame(tk: bytes, frame_hex: str) -> bytes:
    raw = bytes.fromhex(frame_hex)
    off = RADIOTAP_LEN
    ta = raw[off + 10: off + 16]                 # Addr2 = Transmitter Address -> nonce

    ccmp_off = off + DOT11_HDR_LEN
    hdr = raw[ccmp_off: ccmp_off + 8]             # PN0 PN1 Rsvd KeyID PN2 PN3 PN4 PN5
    pn = hdr[0:2] + hdr[4:8]                      # keep header order -- do NOT reverse

    body = raw[ccmp_off + 8:]
    ciphertext, mic = body[:-8], body[-8:]

    nonce = b"\x00" + ta + pn                     # priority(0) || TA(6) || PN(6)
    cipher = AES.new(tk, AES.MODE_ECB)

    plaintext = bytearray()
    for i in range(0, len(ciphertext), 16):
        ctr = i // 16 + 1                         # counter starts at 1
        keystream = cipher.encrypt(b"\x01" + nonce + ctr.to_bytes(2, "big"))
        chunk = ciphertext[i:i + 16]
        plaintext.extend(c ^ k for c, k in zip(chunk, keystream))
    return bytes(plaintext)


def to_ascii(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


# ---------------------------------------------------------------------------
# Protected data frames from the capture (packet_number -> full frame hex)
# ---------------------------------------------------------------------------
PROTECTED_FRAMES = {
    21: "00000f002e000000000c8509a000c00841000002dd8fdbecc7027382da963002dd8fdbecc7e00001000020000000008b5d72bb43b792e1bedaa3b8df3ba87a8940d9b93cb3490a96695dd6ab2543571361ffcf5d616c4b3daae719a06a59aa203f315547d76f38a1e1e28012d101c25f6c1e66ff1316650a46768c",
    23: "00000f002e000000000c8509a000c008420000027382da963002dd8fdbecc702dd8fdbecc7f0000100002000000000459c30d62675b41fc56471ff762b55262afdaf6cc727423a42090d05e59d7f892ea70ca68a5710d3cb978dfd27e2843e7f3693e7bd7ecdd63850bbe8c470224d7866538b61c45949ae6880c9",
    25: "00000f002e000000000c8509a000c00841000002dd8fdbecc7027382da963002dd8fdbecc7f00002000020000000000df6a11df772fad1ae5e95fb7ac2d44cb7042e9ac8a8882b6f9a2f1c5d26ab283f990547b9d25232c061d87a246d487b052b77d36a93ee91",
    27: "00000f002e000000000c8509a000c00841000002dd8fdbecc7027382da963002dd8fdbecc700010300002000000000d46daa6ed3a2f126ac77c03a3c69b0f760ec52e5fe2b60d9e0840a73d8b00df7d482776d87721ebb3c9c27d352460e65339da7c72b317b216ff3844410ef6443bbf13021f2fb49b2fbbfc32572cd96e51db2f649214ad3d2583d4597338f2e49458b6d406b2a0b151cc87ccc116f360b6bebb1b012d49ac9ab6514a1cdaf9acf524de73424021cad7694518b887f151f4b01b106035733309426ce62338e143b4c5ab04f63da179ce0ad1c3510",
    29: "00000f002e000000000c8509a000c008420000027382da963002dd8fdbecc702dd8fdbecc7000102000020000000003d6093d341972fce66a891a5b2083d76b9edf8cca3f6cb31e38795e693ed13f7f406843931a6fe8f0115579cf77c7bd55620d138ff200dacb00c8b71a359d686651a5afee405f6f558f4660648e31af08fd39c7e7f2456d63c2e166841c9d6c1edd3d921d8ee8cca315a39989d781e09b5b07ceb1df609b6f905f1ea36a2563300622c551cb6fa8ec17c4e7cf4de2ac210b56ad4a2fd56ae0aceb04f04505103268e1aeaa5f7446f27176427c66a67a5889bf8a38d354b596cbd89bbd6",
}


def main() -> None:
    tk = crack_passphrase()

    print()
    print("--- Decrypting captured data frames ---")
    for num, frame_hex in sorted(PROTECTED_FRAMES.items()):
        plaintext = decrypt_ccmp_frame(tk, frame_hex)
        print(f"Packet {num}: {to_ascii(plaintext)}")


if __name__ == "__main__":
    main()