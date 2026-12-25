from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "source"))

from patcher.agy import patcher as agy
from patcher.utils.atomic import apply_patches_to_data


HELPER = bytes.fromhex(
    "48 85 c0 0f 84 bb 01 00 00 80 78 08 00"
    " 0f 1f 40 00 0f 85 ad 01 00 00 48 8b 48 50"
)
CALLER = bytes.fromhex(
    "48 85 c0 0f 85 62 03 00 00 48 85 c9 0f 84 c7 01 00 00"
    " 80 79 08 00 0f 85 bd 01 00 00 48 89 c8 e8 fa 6b fa ff"
)
AUTH = bytes.fromhex(
    "80 78 08 00 74 47 48 8b 94 24 98 00 00 00 48 89 50 60"
    " 48 8b 94 24 a0 00 00 00 48 89 50 68"
)
CASES = (
    (agy.CLI_GATE_X64_PADDED, HELPER, 9),
    (agy.CLI_GATE_X64_RCX, CALLER, 18),
)


def pending_patches(data):
    return [
        (offset, gate)
        for state, offsets, gate in agy.CLI_GATE.resolve_all(data)
        if state in ("unpatched", "partial")
        for offset in offsets
    ]


def pending_all_patches(data):
    return [
        (offset, gate)
        for gate_obj, _label in agy.ALL_GATES
        for state, offsets, gate in gate_obj.resolve_all(data)
        if state in ("unpatched", "partial")
        for offset in offsets
    ]


class X64GateTests(unittest.TestCase):
    def test_real_fragments_patch_only_the_flag_check(self):
        for gate, fragment, offset in CASES:
            with self.subTest(gate=gate.desc):
                original = b"prefix" + fragment + b"suffix"
                write_offset = 6 + offset
                self.assertEqual(gate.find(original), ("unpatched", [write_offset]))
                patched = bytes(apply_patches_to_data(
                    bytearray(original), [(write_offset, gate)]))
                self.assertEqual(len(patched), len(original))
                self.assertEqual(patched[:write_offset], original[:write_offset])
                self.assertEqual(patched[write_offset:write_offset + 4], gate.fix)
                self.assertEqual(patched[write_offset + 4:], original[write_offset + 4:])
                self.assertEqual(gate.find(patched), ("patched", [write_offset]))
                self.assertEqual(pending_patches(patched), [])

    def test_combined_patch_and_restore_status(self):
        original = HELPER + b"\xcc" * 16 + CALLER + b"\xcc" * 16 + AUTH
        patches = pending_all_patches(original)
        self.assertEqual(len(patches), 3)
        patched = apply_patches_to_data(bytearray(original), patches)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "agy"
            for data, status in ((original, "unpatched"), (patched, "patched"),
                                 (original, "unpatched")):
                path.write_bytes(data)
                self.assertEqual(agy.get_status(str(path))[0], status)
            self.assertEqual(path.read_bytes(), original)

    def test_one_patched_site_does_not_hide_the_other(self):
        original = HELPER + b"\xcc" * 16 + CALLER + b"\xcc" * 16 + AUTH
        patches = pending_all_patches(original)
        for patched_index in range(len(patches)):
            with self.subTest(patched_index=patched_index):
                partial = apply_patches_to_data(bytearray(original), [patches[patched_index]])
                remaining = pending_all_patches(partial)
                self.assertEqual(
                    remaining,
                    [patch for index, patch in enumerate(patches) if index != patched_index],
                )
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "agy"
                    path.write_bytes(partial)
                    self.assertEqual(agy.get_status(str(path))[0], "unpatched")
                    complete = apply_patches_to_data(partial, remaining)
                    path.write_bytes(complete)
                    self.assertEqual(agy.get_status(str(path))[0], "patched")

    def test_partial_patch_preserves_pristine_backup(self):
        original = HELPER + b"\xcc" * 16 + CALLER + b"\xcc" * 16 + AUTH
        patches = pending_all_patches(original)
        partial = apply_patches_to_data(bytearray(original), [patches[0]])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "agy"
            backup = Path(str(path) + agy.BAK_EXT)
            path.write_bytes(partial)
            backup.write_bytes(original)
            agy._make_backup(str(path), refresh_allowed=False)
            self.assertEqual(backup.read_bytes(), original)

    def test_do_patch_partial_preserves_backup_and_forwards_flag(self):
        original = HELPER + b"\xcc" * 16 + CALLER + b"\xcc" * 16 + AUTH
        patches = pending_all_patches(original)
        partial = apply_patches_to_data(bytearray(original), [patches[0]])
        cli = types.ModuleType("patcher.cli")
        cli.confirmed = lambda *_args, **_kwargs: True
        captcha = types.ModuleType("patcher.utils.captcha")
        captcha.confirm_with_captcha = lambda *_args, **_kwargs: True
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "agy"
            backup_path = Path(str(path) + agy.BAK_EXT)
            path.write_bytes(partial)
            backup_path.write_bytes(original)
            with mock.patch.dict(sys.modules, {
                "patcher.cli": cli,
                "patcher.utils.captcha": captcha,
            }), mock.patch.object(
                agy, "_make_backup", wraps=agy._make_backup,
            ) as backup, mock.patch.object(
                agy, "ensure_macos_writable",
            ), mock.patch.object(
                agy, "resign_macos_bundle",
            ), mock.patch.object(
                agy, "resign_macos_binary",
            ), mock.patch.object(agy, "_copy_to_user_bin"):
                agy.do_patch_agy(str(path))
            self.assertFalse(backup.call_args.kwargs["refresh_allowed"])
            self.assertEqual(backup_path.read_bytes(), original)
            self.assertEqual(agy.get_status(str(path))[0], "patched")
            with mock.patch.dict(sys.modules, {
                "patcher.cli": cli,
                "patcher.utils.captcha": captcha,
            }), mock.patch.object(
                agy, "resign_macos_bundle",
            ), mock.patch.object(
                agy, "resign_macos_binary",
            ), mock.patch.object(agy, "_copy_to_user_bin"):
                agy.do_restore_agy(str(path))
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(agy.get_status(str(path))[0], "unpatched")

    def test_do_patch_mixed_duplicate_auth_preserves_backup(self):
        original = (
            HELPER + b"\xcc" * 16 + CALLER + b"\xcc" * 16
            + AUTH + b"\xcc" * 8 + AUTH
        )
        patches = pending_all_patches(original)
        first_auth = next(
            (offset, gate) for offset, gate in patches
            if gate is agy.CLI_AUTH_GATE_X64
        )
        partial = apply_patches_to_data(bytearray(original), [first_auth])
        cli = types.ModuleType("patcher.cli")
        cli.confirmed = lambda *_args, **_kwargs: True
        captcha = types.ModuleType("patcher.utils.captcha")
        captcha.confirm_with_captcha = lambda *_args, **_kwargs: True
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "agy"
            backup_path = Path(str(path) + agy.BAK_EXT)
            path.write_bytes(partial)
            backup_path.write_bytes(original)
            with mock.patch.dict(sys.modules, {
                "patcher.cli": cli,
                "patcher.utils.captcha": captcha,
            }), mock.patch.object(
                agy, "_make_backup", wraps=agy._make_backup,
            ) as backup, mock.patch.object(
                agy, "ensure_macos_writable",
            ), mock.patch.object(
                agy, "resign_macos_bundle",
            ), mock.patch.object(
                agy, "resign_macos_binary",
            ), mock.patch.object(agy, "_copy_to_user_bin"):
                agy.do_patch_agy(str(path))
            self.assertFalse(backup.call_args.kwargs["refresh_allowed"])
            self.assertEqual(backup_path.read_bytes(), original)
            self.assertEqual(agy.get_status(str(path))[0], "patched")

    def test_partial_patch_without_backup_is_refused(self):
        original = HELPER + b"\xcc" * 16 + CALLER + b"\xcc" * 16 + AUTH
        patches = pending_all_patches(original)
        partial = apply_patches_to_data(bytearray(original), [patches[0]])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "agy"
            backup = Path(str(path) + agy.BAK_EXT)
            path.write_bytes(partial)
            with self.assertRaisesRegex(ValueError, "pristine backup"):
                agy._make_backup(str(path), refresh_allowed=False)
            self.assertFalse(backup.exists())

    def test_newline_bytes_in_branch_displacements(self):
        for gate, fragment, offset in CASES:
            fields = (5, 19) if gate is agy.CLI_GATE_X64_PADDED else (5, 14, 24)
            for field in fields:
                with self.subTest(gate=gate.desc, field=field):
                    data = bytearray(fragment)
                    data[field:field + 4] = b"\x0a" * 4
                    self.assertEqual(gate.find(data), ("unpatched", [offset]))
                    patched = apply_patches_to_data(data, [(offset, gate)])
                    self.assertEqual(gate.find(patched), ("patched", [offset]))

    def test_rejects_wrong_register_padding_and_tail(self):
        mutations = (
            (agy.CLI_GATE_X64_PADDED, HELPER, 10, 0x79),
            (agy.CLI_GATE_X64_PADDED, HELPER, 15, 0x44),
            (agy.CLI_GATE_X64_PADDED, HELPER, 26, 0x58),
            (agy.CLI_GATE_X64_RCX, CALLER, 19, 0x78),
            (agy.CLI_GATE_X64_RCX, CALLER, 31, 0xe9),
            (agy.CLI_GATE_X64_RCX, CALLER, 4, 0x84),
        )
        for gate, fragment, position, value in mutations:
            with self.subTest(gate=gate.desc, position=position):
                data = bytearray(fragment)
                data[position] = value
                with self.assertRaises(LookupError):
                    gate.find(data)

    def test_forms_are_distinct(self):
        for gate, fragment in ((agy.CLI_GATE_X64_PADDED, CALLER),
                               (agy.CLI_GATE_X64_RCX, HELPER)):
            with self.subTest(gate=gate.desc):
                with self.assertRaises(LookupError):
                    gate.find(fragment)


if __name__ == "__main__":
    unittest.main()
