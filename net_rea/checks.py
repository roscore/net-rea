"""Fixed non-cryptographic application trailers over all preceding bytes."""
import binascii
from functools import reduce
from operator import xor


def _smbus(data):
    crc = 0
    for octet in data:
        crc ^= octet
        for _ in range(8):
            crc = ((crc << 1) ^ (7 if crc & 128 else 0)) & 255
    return crc


def _arc(data):
    crc = 0
    for octet in data:
        crc ^= octet
        for _ in range(8):
            crc = (crc >> 1) ^ (0xa001 if crc & 1 else 0)
    return crc


def checks():
    return {
        "SUM8": lambda b: bytes([sum(b) % 256]),
        "XOR8": lambda b: bytes([reduce(xor, b, 0)]),
        "CRC-8/SMBUS": lambda b: bytes([_smbus(b)]),
        "CRC-16/ARC LE": lambda b: _arc(b).to_bytes(2, "little"),
        "CRC-16/ARC BE": lambda b: _arc(b).to_bytes(2, "big"),
        "CRC-16/IBM-3740 LE": lambda b: binascii.crc_hqx(b, 65535).to_bytes(2, "little"),
        "CRC-16/IBM-3740 BE": lambda b: binascii.crc_hqx(b, 65535).to_bytes(2, "big"),
    }
