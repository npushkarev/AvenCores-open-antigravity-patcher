#!/usr/bin/env python3
"""Регрессионные тесты отдельного hasValidAuth-гейта в CLI 1.6.x.

Фрагменты сняты с официальных agy 1.6.1 (Windows x64/arm64). Они проверяют,
что общий ALL_GATES не оставляет hasValidAuth непропатченным после успешного
снятия eligibility screen. Запуск из корня репозитория:
    python -m unittest discover -s test-agy -p 'test_*gates.py' -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "source"))

from patcher.agy import patcher as agy
from patcher.utils.atomic import apply_patches_to_data


# agy 1.6.1 windows_x64, hasValidAuth @ file offset 0x35708a2:
# cmp byte[rax+8],0 ; je ; mov rdx,[rsp+0x98] ; mov [rax+0x60],rdx
# mov rdx,[rsp+0xa0] ; mov [rax+0x68],rdx
X64_AUTH_SITE = bytes.fromhex(
    "807808007447488b94249800000048895060488b9424a000000048895068"
)

# agy 1.6.1 windows_arm64, hasValidAuth @ file offset 0x2e57904:
# ldrb w4,[x3,#8] ; tbz w4,#0,skip ; ldp ... ; stp ...,[x3,#0x60]
ARM64_AUTH_SITE = bytes.fromhex("64204039a4010036e4974aa9641406a9")

# Старый ARM64 layout: ldrb w3,[x0,#8] ; tbz w3,#0 ; setup ; token copy.
ARM64_AUTH_W3_SITE = bytes.fromhex("0320403903000036e00301a9031006a9")

# Тот же eligibility-screen site, что и в test_161_gates.py. Он нужен, чтобы
# смешанный фрагмент проверял оба независимых логических гейта сразу.
X64_RCX_CALLER_SITE = bytes.fromhex(
    "4885c00f85720300004885c90f84d0010000807908000f85c6010000"
    "4889c8e89a47f9ff"
)


def pending_patches(data):
    return [
        (offset, gate)
        for gate_obj, _label in agy.ALL_GATES
        for kind, offsets, gate in gate_obj.resolve_all(data)
        if kind in ("unpatched", "partial")
        for offset in offsets
    ]


class AuthGateTests(unittest.TestCase):
    def test_x64_auth_unpatched_and_patched(self):
        gate = agy.CLI_AUTH_GATE_X64
        self.assertEqual(gate.find(X64_AUTH_SITE), ("unpatched", [0]))
        patched = apply_patches_to_data(bytearray(X64_AUTH_SITE), [(0, gate)])
        self.assertEqual(len(patched), len(X64_AUTH_SITE))
        self.assertEqual(gate.find(patched), ("patched", [0]))
        self.assertEqual(bytes(patched[:len(gate.fix)]), gate.fix)

    def test_mixed_duplicate_auth_sites_report_remaining_unpatched(self):
        gate = agy.CLI_AUTH_GATE_X64
        blob = X64_AUTH_SITE + b"\xcc" * 8 + X64_AUTH_SITE
        second_offset = len(X64_AUTH_SITE) + 8
        self.assertEqual(gate.find(blob), ("unpatched", [0, second_offset]))
        partial = apply_patches_to_data(bytearray(blob), [(0, gate)])
        self.assertEqual(gate.find(partial), ("partial", [second_offset]))
        patched = apply_patches_to_data(partial, [(second_offset, gate)])
        self.assertEqual(gate.find(patched), ("patched", [0, second_offset]))

    def test_arm64_auth_unpatched_and_patched(self):
        gate = agy.CLI_AUTH_GATE_ARM64_W4
        self.assertEqual(gate.find(ARM64_AUTH_SITE), ("unpatched", [0]))
        patched = apply_patches_to_data(bytearray(ARM64_AUTH_SITE), [(0, gate)])
        self.assertEqual(len(patched), len(ARM64_AUTH_SITE))
        self.assertEqual(gate.find(patched), ("patched", [0]))
        self.assertEqual(bytes(patched[:8]), gate.fix)

    def test_arm64_auth_rejects_nonzero_tbz_bit(self):
        for gate, site in (
            (agy.CLI_AUTH_GATE_ARM64, ARM64_AUTH_W3_SITE),
            (agy.CLI_AUTH_GATE_ARM64_W4, ARM64_AUTH_SITE),
        ):
            with self.subTest(gate=gate.desc):
                self.assertEqual(gate.find(site), ("unpatched", [0]))
                wrong_bit = bytearray(site)
                wrong_bit[6] = 0x08  # tbz/tbnz bit #1 вместо обязательного bit #0.
                with self.assertRaises(LookupError):
                    gate.find(wrong_bit)

    def test_auth_is_not_eligibility_screen_gate(self):
        with self.assertRaises(LookupError):
            agy.CLI_GATE.resolve_all(X64_AUTH_SITE)
        with self.assertRaises(LookupError):
            agy.CLI_GATE.resolve_all(ARM64_AUTH_SITE)

    def test_all_gates_patches_auth_and_eligibility_together(self):
        blob = X64_RCX_CALLER_SITE + b"\xcc" * 8 + X64_AUTH_SITE
        patches = pending_patches(blob)
        self.assertEqual(len(patches), 2)
        self.assertEqual(
            {gate.desc for _offset, gate in patches},
            {
                "eligibility screen off (x64, rcx)",
                "hasValidAuth=true (x64)",
            },
        )
        patched = apply_patches_to_data(bytearray(blob), patches)
        self.assertEqual(len(patched), len(blob))
        self.assertEqual(pending_patches(patched), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
