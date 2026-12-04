# -*- coding: utf-8 -*-
"""Автотесты ядра «Каскад». Запуск:  python3 tests/test_core.py
(или `python3 -m pytest tests` — тоже работает)."""

import collections
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import kaskad_core as core

fails = []


def check(name, cond, extra=""):
    if not cond:
        fails.append(name)
        print("FAIL:", name, extra)
    else:
        print("ok:", name)


TEXTS = ["КРИПТОГРАФИЯ", "ПРИВЕТ МИР", "А", "ЯЯЯ",
         "ТЕКСТ С  ЗНАКАМИ, 123!", "СЪЕЗЖАЮЩИЙ ПОЕЗД", ""]

# 1. Круговая проверка каждого шифра
for t in TEXTS:
    p = core.pad_for_transpose(t, ["цезарь"], ["3"])
    check("caesar rt " + repr(t),
          core.decrypt_one(core.encrypt_one(p, "цезарь", "3"), "цезарь", "3") == p)
    check("atbash rt " + repr(t),
          core.decrypt_one(core.encrypt_one(t, "атбаш", ""), "атбаш", "") == t)
    p = core.pad_for_transpose(t, ["виженер"], ["КОД"])
    check("vigenere rt " + repr(t),
          core.decrypt_one(core.encrypt_one(p, "виженер", "КОД"), "виженер", "КОД") == p)
    p = core.pad_for_transpose(t, ["аффинный"], ["3 7"])
    check("affine rt " + repr(t),
          core.decrypt_one(core.encrypt_one(p, "аффинный", "3 7"), "аффинный", "3 7") == p)
    p = core.pad_for_transpose(t, ["перестановка"], ["ШИФР"])
    dec = core.decrypt_one(core.encrypt_one(p, "перестановка", "ШИФР"), "перестановка", "ШИФР")
    check("transpose rt " + repr(t), dec == p)

# 2. Готовый пример
data = core.run_example()
check("example round-trip", data["ok"] and data["decoded"] == "КРИПТОГРАФИЯ",
      "enc=" + data["encoded"])

# 3. Полный каскад из всех пяти шифров
names = ["цезарь", "атбаш", "виженер", "аффинный", "перестановка"]
keys = ["5", "", "КОД", "3 7", "ШИФР"]
for t in TEXTS:
    p = core.pad_for_transpose(t, names, keys)
    enc, _ = core.encrypt_chain(p, names, keys)
    dec, _ = core.decrypt_chain(enc, names, keys)
    check("full cascade " + repr(t), dec == p, "dec=" + dec)

# 4. Ключи перестановки с повторяющимися буквами
for k in ["БАНАН", "АГАТ", "ШИФР"]:
    p = core.pad_for_transpose("СЛОВО", ["перестановка"], [k])
    dec = core.decrypt_one(core.encrypt_one(p, "перестановка", k), "перестановка", k)
    check("transpose duplicate-key " + k, dec == p)

# 5. Перестановка не теряет буквы (биекция)
for k in ["ШИФР", "БАНАН", "АБ"]:
    t = core.pad_for_transpose("ПРИВЕТМИР", ["перестановка"], [k])
    enc = core.encrypt_one(t, "перестановка", k)
    check("transpose bijection " + k,
          len(enc) == len(t) and collections.Counter(enc) == collections.Counter(t))

# 6. Аффинный шифр: все нечётные a и все b
bad = []
for a in range(1, core.N, 2):
    for b in range(core.N):
        p = "ТЕСТОВЫЙТЕКСТ"
        dec = core.affine_decrypt(core.affine_encrypt(p, a, b), a, b)
        if dec != p:
            bad.append((a, b))
check("affine all (odd a, b) round-trip", not bad, str(bad[:5]))

# 7. Обратный элемент существует для всех нечётных a
bad = [a for a in range(1, core.N) if core.inverse(a) == 0 and a % 2 == 1]
check("inverse covers all odd a", not bad, str(bad))

# 8. Перестановка как средний шаг цепочки
names = ["цезарь", "перестановка", "атбаш"]
keys = ["3", "БАНАН", ""]
t = core.pad_for_transpose("ПРИВЕТ МИР", names, keys)
dec, _ = core.decrypt_chain(core.encrypt_chain(t, names, keys)[0], names, keys)
check("transpose mid-chain round-trip", dec == t)

# 9. Валидация ключей
def expect_error(name, key, tag):
    try:
        core.normalize_key(name, key)
        check("key rejected " + tag, False, "ошибки не было")
    except core.CipherError:
        check("key rejected " + tag, True)

expect_error("аффинный", "4 7", "affine even a")
expect_error("аффинный", "3", "affine one number")
expect_error("аффинный", "abc 7", "affine non-number")
expect_error("виженер", "К", "vigenere too short")
expect_error("виженер", "KOD", "vigenere latin")
expect_error("перестановка", "Ш ФР", "transpose with space")
expect_error("цезарь", "три", "caesar non-number")

check("key ok caesar", core.normalize_key("цезарь", " 3 ") == "3")
check("key ok vigenere lower", core.normalize_key("виженер", "код") == "КОД")
check("key ok vigenere yo", core.normalize_key("виженер", "ёлка") == "ЕЛКА")
check("key ok atbash", core.normalize_key("атбаш", "") == "")
check("key ok affine spaces", core.normalize_key("аффинный", "3, 7") == "3 7")

# 10. Ошибка длины криптограммы — теперь исключение, а не тихий сбой
try:
    core.decrypt_one("КРИПТ", "перестановка", "ШИФР")
    check("transpose length error", False, "ошибки не было")
except core.CipherError:
    check("transpose length error", True)

# 11. Нормализация текста
check("normalize lower", core.normalize_text("привет, ёлка!") == "ПРИВЕТ, ЕЛКА!")
check("normalize keeps edges", core.normalize_text(" А ") == " А ")

print()
if fails:
    print("ИТОГО: провалено", len(fails), ":", fails)
    sys.exit(1)
print("ИТОГО: все проверки пройдены")
