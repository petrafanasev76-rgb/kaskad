# -*- coding: utf-8 -*-
"""Ядро программы «Каскад» — каскадное шифрование текста.

Шифрует текст несколькими шифрами подряд, а расшифровывает их
в обратном порядке. Этот файл не зависит от интерфейса: его используют
и оконная версия (kaskad_gui.py), и консольная (kaskad_console.py).
"""

ALPHABET = "АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ"
N = 32                                   # букв в алфавите

# Какие шифры есть и какие ключи им нужны (порядок важен для меню)
CIPHERS = [
    ("цезарь", "число, например 3"),
    ("атбаш", "ключа нет"),
    ("виженер", "слово, например КОД"),
    ("аффинный", "два числа, например 3 и 7"),
    ("перестановка", "слово, например ШИФР"),
]
CIPHER_NAMES = [name for name, _ in CIPHERS]
KEY_HINTS = dict(CIPHERS)


class CipherError(Exception):
    """Ошибка ключа или криптограммы с понятным сообщением."""


def num(ch):
    """Номер буквы (0..31). Если это не буква — вернёт -1."""
    return ALPHABET.find(ch)


def letter(i):
    """Буква по номеру. % N зацикливает алфавит: после «Я» идёт «А»."""
    return ALPHABET[i % N]


def normalize_text(text):
    """ВЕРХНИЙ регистр и «Ё» -> «Е», остальное не трогаем.

    Крайние пробелы НЕ обрезаем: пробел на конце может быть
    частью шифровки.
    """
    return text.upper().replace("Ё", "Е")


# ---------- Проверка и нормализация ключей ----------

def normalize_key(name, key):
    """Проверяет ключ шифра и приводит его к стандартному виду.

    Бросает CipherError с понятным сообщением, если ключ не годится.
    """
    name = name.strip().lower()
    if name not in CIPHER_NAMES:
        raise CipherError("Нет такого шифра: " + str(name))

    if name == "атбаш":
        return ""

    if name == "цезарь":
        try:
            k = int(str(key).strip())
        except ValueError:
            raise CipherError("Ключ Цезаря — целое число, например 3.")
        return str(k)

    if name == "аффинный":
        parts = str(key).replace(";", " ").replace(",", " ").split()
        if len(parts) != 2:
            raise CipherError("Ключ аффинного шифра — два числа, например: 3 7")
        try:
            a, b = int(parts[0]), int(parts[1])
        except ValueError:
            raise CipherError("Ключ аффинного шифра — два ЦЕЛЫХ числа, например: 3 7")
        if a % 2 == 0:
            raise CipherError("Число a должно быть НЕЧЁТНЫМ (иначе шифр не расшифровывается).")
        return str(a) + " " + str(b)

    # виженер и перестановка — ключевое слово
    word = str(key).strip().upper().replace("Ё", "Е")
    if len(word) < 2:
        raise CipherError("Ключ шифра «" + name + "» — слово минимум из 2 русских букв.")
    for ch in word:
        if num(ch) == -1:
            raise CipherError("Ключ шифра «" + name + "» должен быть одним словом из русских букв (например КОД).")
    return word


# ---------- 1. Шифр Цезаря: c = (i + k) mod 32 ----------

def caesar_encrypt(text, k):
    result = []
    for ch in text:
        i = num(ch)
        if i == -1:
            result.append(ch)             # не буква — не меняем
        else:
            result.append(letter(i + k))
    return "".join(result)


def caesar_decrypt(text, k):
    return caesar_encrypt(text, -k)       # расшифровка — сдвиг назад


# ---------- 2. Атбаш: c = 31 - i (расшифровка такая же) ----------

def atbash(text):
    result = []
    for ch in text:
        i = num(ch)
        if i == -1:
            result.append(ch)
        else:
            result.append(ALPHABET[N - 1 - i])
    return "".join(result)


# ---------- 3. Виженер: сдвиги — буквы ключа по очереди ----------

def vigenere(text, key, sign):
    # sign = 1 — шифруем, sign = -1 — расшифровываем
    result = []
    pos = 0                               # какая по счёту буква ключа
    for ch in text:
        i = num(ch)
        if i == -1:
            result.append(ch)
        else:
            k = num(key[pos % len(key)])
            result.append(letter(i + sign * k))
            pos = pos + 1
    return "".join(result)


def vigenere_encrypt(text, key):
    return vigenere(text, key, 1)


def vigenere_decrypt(text, key):
    return vigenere(text, key, -1)


# ---------- 4. Аффинный шифр: c = (a*i + b) mod 32 ----------

def inverse(a):
    """Обратное число: ищем x, чтобы (a*x) mod 32 = 1.

    Возвращает 0, если обратного нет (a чётное) — но до этого
    ключ проверяется в normalize_key, так что до нуля дело не доходит.
    """
    for x in range(1, N):
        if (a * x) % N == 1:
            return x
    return 0


def affine_encrypt(text, a, b):
    result = []
    for ch in text:
        i = num(ch)
        if i == -1:
            result.append(ch)
        else:
            result.append(letter(a * i + b))
    return "".join(result)


def affine_decrypt(text, a, b):
    a_inv = inverse(a)                    # обратное к a по модулю 32
    result = []
    for ch in text:
        i = num(ch)
        if i == -1:
            result.append(ch)
        else:
            result.append(letter(a_inv * (i - b)))
    return "".join(result)


# ---------- 5. Перестановка по столбцам ----------

def column_order(key):
    """Номера столбцов в алфавитном порядке букв ключа."""
    order = []
    for i in range(N):                    # идём по алфавиту от А до Я
        for j in range(len(key)):         # ищем, где стоит эта буква
            if num(key[j]) == i:
                order.append(j)
    return order


def transpose_encrypt(text, key):
    k = len(key)
    while len(text) % k != 0:             # дополняем «Ъ» до целого блока
        text = text + "Ъ"
    rows = len(text) // k
    result = []
    for j in column_order(key):           # столбцы в порядке букв ключа
        for r in range(rows):
            result.append(text[r * k + j])
    return "".join(result)


def transpose_decrypt(text, key):
    k = len(key)
    if len(text) % k != 0:
        raise CipherError(
            "Перестановка не выполнена: длина криптограммы (" + str(len(text)) +
            " символов) не делится на длину ключа (" + str(k) + ").\n" +
            "Проверьте, что криптограмма скопирована целиком и ключ правильный.")
    rows = len(text) // k
    cells = [""] * len(text)              # заготовка из пустых клеток
    p = 0
    for j in column_order(key):
        for r in range(rows):
            cells[r * k + j] = text[p]
            p = p + 1
    return "".join(cells)


# ---------- Один шаг цепочки по названию шифра ----------

def encrypt_one(text, name, key):
    if name == "цезарь":
        return caesar_encrypt(text, int(key))
    if name == "атбаш":
        return atbash(text)
    if name == "виженер":
        return vigenere_encrypt(text, key)
    if name == "аффинный":
        parts = key.split()
        return affine_encrypt(text, int(parts[0]), int(parts[1]))
    if name == "перестановка":
        return transpose_encrypt(text, key)
    return text


def decrypt_one(text, name, key):
    if name == "цезарь":
        return caesar_decrypt(text, int(key))
    if name == "атбаш":
        return atbash(text)               # атбаш одинаков в обе стороны
    if name == "виженер":
        return vigenere_decrypt(text, key)
    if name == "аффинный":
        parts = key.split()
        return affine_decrypt(text, int(parts[0]), int(parts[1]))
    if name == "перестановка":
        return transpose_decrypt(text, key)
    return text


# ---------- Вся цепочка ----------

def encrypt_chain(text, names, keys):
    """Шифрует цепочкой. Возвращает (криптограмма, список шагов).

    Каждый шаг — строка вида «шаг 1 - цезарь: БЫЛО -> СТАЛО».
    """
    steps = []
    for s in range(len(names)):
        old = text
        text = encrypt_one(text, names[s], keys[s])
        steps.append("шаг " + str(s + 1) + " - " + names[s] + ": " + old + " -> " + text)
    return text, steps


def decrypt_chain(text, names, keys):
    """Расшифровывает цепочку С КОНЦА к началу.

    Возвращает (текст, список шагов). Ошибка ключа или длины
    прерывает расшифровку с понятным сообщением (CipherError),
    а не тихо портит результат.
    """
    steps = []
    for s in range(len(names) - 1, -1, -1):
        old = text
        text = decrypt_one(text, names[s], keys[s])
        steps.append("шаг " + str(len(names) - s) + " - " + names[s] + ": " + old + " -> " + text)
    return text, steps


# ---------- Заполнение «Ъ» для перестановки ----------

def pad_for_transpose(text, names, keys):
    """Дополняет текст «Ъ» ДО начала всей цепочки — так, чтобы длина
    делилась на длину ключа КАЖДОЙ перестановки в цепочке. Тогда
    заполнитель проходит через все шифры одинаково при шифровании
    и расшифровке."""
    if not names:
        return text
    while True:
        good = True
        for s in range(len(names)):
            if names[s] == "перестановка":
                if len(text) % len(keys[s]) != 0:
                    good = False
        if good:
            break
        text = text + "Ъ"                 # добавляем по одной букве
    return text


def clean_padding(text, names):
    """Убирает служебные «Ъ» в конце, если в цепочке была перестановка.

    Примечание: если само сообщение заканчивалось на «Ъ», эта буква
    тоже будет убрана — поэтому в заданиях лучше не заканчивать
    текст буквой «Ъ».
    """
    if "перестановка" in names:
        text = text.rstrip("Ъ")
    return text


# ---------- Подготовка цепочки от пользователя ----------

def build_chain(raw_names, raw_keys):
    """Проверяет пары (название, ключ) и возвращает готовые списки."""
    if not raw_names:
        raise CipherError("Цепочка пуста — добавьте хотя бы один шифр.")
    names, keys = [], []
    for name, key in zip(raw_names, raw_keys):
        k = normalize_key(name, key)
        names.append(name.strip().lower())
        keys.append(k)
    return names, keys


def run_example():
    """Готовый пример из проекта (глава 2.3).

    Возвращает словарь с шагами шифрования и расшифровки.
    """
    text = "КРИПТОГРАФИЯ"
    names = ["атбаш", "цезарь", "виженер"]
    keys = ["", "3", "КОД"]
    encoded, enc_steps = encrypt_chain(text, names, keys)
    decoded, dec_steps = decrypt_chain(encoded, names, keys)
    return {
        "text": text,
        "names": names,
        "keys": keys,
        "encoded": encoded,
        "decoded": decoded,
        "enc_steps": enc_steps,
        "dec_steps": dec_steps,
        "ok": decoded == text,
    }
