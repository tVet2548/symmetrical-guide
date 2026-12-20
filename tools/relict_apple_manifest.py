"""Retrieve the 15G77 System digest from Apple's HTTPS restore archive.

This authenticates the transport and pins the manifest bytes. It does not
establish an Apple code signature or grant process privileges.
"""
from hashlib import sha256
from http.client import HTTPSConnection
import plistlib
import ssl
from urllib.parse import urlsplit
import zlib

from prepare_ipsw import (IPSW_OFFICIAL_URL, TARGET_BOARD_CONFIG, TARGET_BUILD_VERSION,
                          TARGET_IOS_VERSION, TARGET_PRODUCT_TYPE)

SYSTEM_DMG = "048-19711-075.dmg"
# Pin the first ZIP local record including name, header and raw DEFLATE stream.
# This fixes the payload offset and size before any untrusted input is decoded.
_RECORD_SIZE = 34096
_RECORD_SHA256 = "0c985d97315c138a8d9589e6e18e4323ac56f7469ac2dac64f4154f5e7129e9f"


def _system_digest(manifest):
    if (manifest["ProductBuildVersion"] != TARGET_BUILD_VERSION or
            manifest["ProductVersion"] != TARGET_IOS_VERSION or
            TARGET_PRODUCT_TYPE not in manifest["SupportedProductTypes"]):
        raise ValueError("unexpected restore archive target")
    digests = {}
    for identity in manifest["BuildIdentities"]:
        if identity["Info"]["DeviceClass"] != TARGET_BOARD_CONFIG.lower():
            continue
        behavior = identity["Info"]["RestoreBehavior"]
        component = identity["Manifest"]["OS"]
        digest = component["Digest"]
        if (identity["ApBoardID"] != "0x08" or identity["ApChipID"] != "0x8010" or
                behavior in digests or component["Info"]["Path"] != SYSTEM_DMG or
                component["Info"]["HashMethod"] != "sha2-384" or
                not isinstance(digest, bytes) or len(digest) != 48):
            raise ValueError("unexpected D10AP System identity")
        digests[behavior] = digest
    if set(digests) != {"Erase", "Update"} or digests["Erase"] != digests["Update"]:
        raise ValueError("missing or conflicting D10AP System digests")
    return digests["Erase"]


def fetch_system_digest() -> bytes:
    """Return the common SHA-384 System digest; never fall back to a local plist."""
    url = urlsplit(IPSW_OFFICIAL_URL)
    if url.scheme != "https" or url.netloc != "updates.cdn-apple.com":
        raise ValueError("unexpected Apple restore origin")
    # HTTPSConnection sends one request and never follows redirects.
    connection = HTTPSConnection(url.netloc, timeout=15, context=ssl.create_default_context())
    try:
        connection.request("GET", url.path, headers={"Range": f"bytes=0-{_RECORD_SIZE - 1}"})
        with connection.getresponse() as response:
            if (response.status != 206 or
                    response.getheader("Content-Range") != f"bytes 0-{_RECORD_SIZE - 1}/2916747897" or
                    response.getheader("Content-Length") != str(_RECORD_SIZE) or
                    response.getheader("Transfer-Encoding") or response.getheader("Content-Encoding")):
                raise ValueError("unexpected Apple manifest range response")
            record = response.read(_RECORD_SIZE)
    finally:
        connection.close()
    if len(record) != _RECORD_SIZE or sha256(record).hexdigest() != _RECORD_SHA256:
        raise ValueError("Apple manifest record mismatch")
    decoder = zlib.decompressobj(-zlib.MAX_WBITS)
    data = decoder.decompress(record[49:], 527093)
    if len(data) != 527092 or not decoder.eof or decoder.unused_data:
        raise ValueError("invalid BuildManifest.plist compression")
    return _system_digest(plistlib.loads(data))


if __name__ == "__main__":
    print(f"Apple HTTPS {TARGET_BOARD_CONFIG} {SYSTEM_DMG} SHA-384: {fetch_system_digest().hex()}")
