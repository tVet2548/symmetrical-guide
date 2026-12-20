"""Offline checks for the 15G77 HTTPS manifest reader."""
import unittest
from unittest.mock import patch

from relict_apple_manifest import _system_digest, fetch_system_digest


def identity(behavior):
    return {"Info": {"DeviceClass": "d10ap", "RestoreBehavior": behavior},
            "ApBoardID": "0x08", "ApChipID": "0x8010",
            "Manifest": {"OS": {"Digest": bytes(range(48)),
                                "Info": {"Path": "048-19711-075.dmg", "HashMethod": "sha2-384"}}}}


class ManifestTests(unittest.TestCase):
    def test_both_restore_identities_required(self):
        manifest = {"ProductBuildVersion": "15G77", "ProductVersion": "11.4.1",
                    "SupportedProductTypes": ["iPhone9,1"],
                    "BuildIdentities": [identity("Erase"), identity("Update")]}
        self.assertEqual(_system_digest(manifest), bytes(range(48)))
        for key, value in (("ProductBuildVersion", "wrong"), ("ProductVersion", "12"),
                           ("SupportedProductTypes", ["iPhone9,3"]),
                           ("BuildIdentities", [identity("Erase")]),
                           ("BuildIdentities", manifest["BuildIdentities"] + [identity("Update")])):
            with self.subTest(key=key), self.assertRaises(ValueError):
                _system_digest({**manifest, key: value})
        update = manifest["BuildIdentities"][1]
        os = update["Manifest"]["OS"]
        for field, key, value in ((os, "Digest", bytes(48)), (os, "Digest", bytes(32)),
                                  (os["Info"], "Path", "other.dmg"), (os["Info"], "HashMethod", "sha1"),
                                  (update, "ApBoardID", "0x09"), (update, "ApChipID", "0x8011"),
                                  (update["Info"], "DeviceClass", "d11ap")):
            with self.subTest(key=key), patch.dict(field, {key: value}), self.assertRaises(ValueError):
                _system_digest(manifest)

    @patch("relict_apple_manifest.HTTPSConnection")
    def test_reject_wrong_transport_envelope_and_changed_record(self, connect):
        connection = connect.return_value
        response = connection.getresponse.return_value.__enter__.return_value
        headers = {"Content-Range": "bytes 0-34095/2916747897", "Content-Length": "34096"}
        for status, override in ((302, {}), (200, {}), (206, {"Content-Length": "34095"}),
                                 (206, {"Content-Range": "bytes 1-34096/2916747897"}),
                                 (206, {"Transfer-Encoding": "chunked"})):
            response.status = status
            response.getheader.side_effect = {**headers, **override}.get
            with self.subTest(status=status, override=override), self.assertRaisesRegex(ValueError, "range"):
                fetch_system_digest()
            response.read.assert_not_called()
        response.getheader.side_effect = headers.get
        for size in (34095, 34096):
            response.read.return_value = bytes(size)
            with self.assertRaisesRegex(ValueError, "record mismatch"):
                fetch_system_digest()
        self.assertEqual(connection.close.call_count, 7)
        self.assertEqual(connection.request.call_count, 7)


if __name__ == "__main__":
    unittest.main()
