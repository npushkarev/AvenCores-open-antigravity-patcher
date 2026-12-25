"""Регрессионные тесты manager-гейтов для Antigravity 2.42.0–2.43.x.

Синтетические фрагменты сняты с официальных language_server 2.42.0/2.43.x
(macOS arm64 и Windows x64). Проверяется цикл unpatched -> patched:
сигнатуры новых форм не должны пересекаться со старыми ARM64/W4 и x64.

Запуск из каталога source:
    python -m unittest test_manager_242_gates -v
"""
import unittest

from patcher.manager import patcher as mp
from patcher.utils.atomic import apply_patches_to_data


# 2.42.0 macOS arm64: ldrb w4,[x3,#8] ; tbz w4,#0,skip ; ldp ... ; stp ...,[x3,#0x60]
ARM64_W4_SITE = bytes.fromhex("64204039a4010036e49749a9641406a9")

# 2.43.x macOS arm64: та же W4-проверка, другая инструкция подготовки токена.
ARM64_W4_243_SITE = bytes.fromhex("64204039a4010036e4974aa9641406a9")

# Старый ARM64 layout с флагом W3 (синтетический валидный fragment).
ARM64_W3_SITE = bytes.fromhex("0320403903000036e00301a9031006a9")

# 2.42.0 Windows x64: cmp byte[rax+8],0 ; je ; mov rdx,[rsp+0x88] ; mov [rax+0x60],rdx
X64_DISP32_SITE = bytes.fromhex("807808007447488b94248800000048895060")

# 2.43.x Windows x64: mov rdx,[rsp+0x98] ; ... ; mov rdx,[rsp+0xa0].
X64_DISP32_243_SITE = bytes.fromhex(
    "807808007447488b94249800000048895060488b9424a000000048895068"
)


class Manager242GateTests(unittest.TestCase):
    def test_arm64_w4_unpatched_and_patched(self):
        gate = mp.MANAGER_GATE_ARM64_W4
        for site in (ARM64_W4_SITE, ARM64_W4_243_SITE):
            with self.subTest(site=site.hex()):
                self.assertEqual(gate.find(site), ("unpatched", 0))
                patched = apply_patches_to_data(bytearray(site), [(0, gate)])
                self.assertEqual(len(patched), len(site))
                self.assertEqual(gate.find(patched), ("patched", 0))

    def test_arm64_w4_is_not_old_arm64_gate(self):
        for site in (ARM64_W4_SITE, ARM64_W4_243_SITE):
            with self.subTest(site=site.hex()), self.assertRaises(LookupError):
                mp.MANAGER_GATE_ARM64.find(site)

    def test_arm64_auth_rejects_nonzero_tbz_bit(self):
        for gate, site in (
            (mp.MANAGER_GATE_ARM64, ARM64_W3_SITE),
            (mp.MANAGER_GATE_ARM64_W4, ARM64_W4_243_SITE),
        ):
            with self.subTest(gate=gate.desc):
                self.assertEqual(gate.find(site), ("unpatched", 0))
                wrong_bit = bytearray(site)
                wrong_bit[6] = 0x08
                with self.assertRaises(LookupError):
                    gate.find(wrong_bit)

    def test_x64_disp32_unpatched_and_patched(self):
        gate = mp.MANAGER_GATE_X64
        self.assertEqual(gate.find(X64_DISP32_SITE), ("unpatched", 0))
        patched = apply_patches_to_data(bytearray(X64_DISP32_SITE), [(0, gate)])
        self.assertEqual(len(patched), len(X64_DISP32_SITE))
        self.assertEqual(gate.find(patched), ("patched", 0))

    def test_x64_disp32_243_unpatched_and_patched(self):
        gate = mp.MANAGER_GATE_X64
        self.assertEqual(gate.find(X64_DISP32_243_SITE), ("unpatched", 0))
        patched = apply_patches_to_data(bytearray(X64_DISP32_243_SITE), [(0, gate)])
        self.assertEqual(len(patched), len(X64_DISP32_243_SITE))
        self.assertEqual(gate.find(patched), ("patched", 0))

    def test_multigate_resolves_new_form(self):
        # ARM64 W4 и x64 disp32 не должны матчиться одновременно: формы взаимоисключающие.
        self.assertEqual(mp.MANAGER_GATE.resolve(ARM64_W4_SITE)[0], "unpatched")
        self.assertEqual(mp.MANAGER_GATE.resolve(ARM64_W4_243_SITE)[0], "unpatched")
        self.assertEqual(mp.MANAGER_GATE.resolve(X64_DISP32_SITE)[0], "unpatched")
        self.assertEqual(mp.MANAGER_GATE.resolve(X64_DISP32_243_SITE)[0], "unpatched")


if __name__ == "__main__":
    unittest.main(verbosity=2)
