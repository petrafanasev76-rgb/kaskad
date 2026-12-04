# -*- coding: utf-8 -*-
"""Программа «Каскад» — консольная версия.

Режимы: 1 — зашифровать, 2 — расшифровать,
        3 — демонстрация по шагам, 4 — готовый пример, 0 — выход.
"""

import kaskad_core as core


def ask_int(prompt):
    """Спрашивает целое число, пока не введут нормальное."""
    while True:
        answer = input(prompt).strip()
        try:
            return int(answer)
        except ValueError:
            print("  Нужно целое число, попробуйте ещё раз.")


def ask_key(name):
    """Спрашивает ключ для выбранного шифра, пока не примется."""
    while True:
        if name == "атбаш":
            return ""
        hint = core.KEY_HINTS.get(name, "")
        raw = input("Ключ (" + hint + "): ")
        try:
            return core.normalize_key(name, raw)
        except core.CipherError as err:
            print("  " + str(err))


def read_chain():
    print()
    print("Какие шифры можно использовать:")
    for name, hint in core.CIPHERS:
        print("   ", name, "- ключ:", hint)
    print()
    while True:
        count = ask_int("Сколько шифров в цепочке? ")
        if count >= 1:
            break
        print("  Число должно быть 1 или больше.")
    names = []
    keys = []
    for i in range(count):
        while True:
            name = input("Название шифра № " + str(i + 1) + ": ").strip().lower()
            if name in core.CIPHER_NAMES:
                break
            print("  Нет такого шифра! Выберите название из списка выше.")
        names.append(name)
        keys.append(ask_key(name))
    return names, keys


def print_steps(steps):
    for s in steps:
        print("  " + s)


def example():
    data = core.run_example()
    print()
    print("Готовый пример (глава 2.3 проекта).")
    print("Текст:", data["text"])
    print("Цепочка: атбаш -> цезарь 3 -> виженер КОД")
    print()
    print("Шифруем по шагам:")
    print_steps(data["enc_steps"])
    print()
    print("  Криптограмма:", data["encoded"])
    print()
    print("Расшифровываем в обратном порядке:")
    print_steps(data["dec_steps"])
    print()
    print("  Расшифровка:", data["decoded"])
    if data["ok"]:
        print("  Проверка: СОВПАДАЕТ — каскад работает верно")
    else:
        print("  Проверка: ОШИБКА")


def main():
    print("========================================")
    print("  КАСКАД — каскадное шифрование текста")
    print("========================================")
    while True:
        print()
        print("Режимы работы:")
        print("  1 - зашифровать текст")
        print("  2 - расшифровать текст")
        print("  3 - демонстрация по шагам")
        print("  4 - готовый пример (без ввода)")
        print("  0 - выход")
        mode = input("Выберите режим: ").strip()
        if mode == "0":
            print("Выход.")
            break
        if mode == "4":
            example()
            continue
        if mode != "1" and mode != "2" and mode != "3":
            print("Нет такого режима.")
            continue

        # ВАЖНО: текст НЕ обрезаем по краям —
        # пробел на конце может быть частью шифровки!
        text = input("Введите текст: ")
        if text == "":
            print("  Текст не введён — беру пример: КРИПТОГРАФИЯ")
            text = "КРИПТОГРАФИЯ"
        text = core.normalize_text(text)
        names, keys = read_chain()

        try:
            if mode == "1":
                text = core.pad_for_transpose(text, names, keys)
                encoded, _ = core.encrypt_chain(text, names, keys)
                print()
                print("  Криптограмма:", encoded)
                if "перестановка" in names:
                    print("  Лишние буквы в конце — это служебный заполнитель.")
                    print("  Копируйте криптограмму целиком: при расшифровке")
                    print("  эти буквы исчезнут сами.")

            elif mode == "2":
                decoded, _ = core.decrypt_chain(text, names, keys)
                print()
                print("  Расшифровка:", core.clean_padding(decoded, names))

            else:
                text = core.pad_for_transpose(text, names, keys)
                print()
                print("Шифруем по шагам:")
                encoded, enc_steps = core.encrypt_chain(text, names, keys)
                print_steps(enc_steps)
                print()
                print("  Криптограмма:", encoded)
                print()
                print("Расшифровываем в обратном порядке:")
                decoded, dec_steps = core.decrypt_chain(encoded, names, keys)
                print_steps(dec_steps)
                print()
                print("  Расшифровка:", core.clean_padding(decoded, names))
                if decoded == text:
                    print("  Проверка: СОВПАДАЕТ — каскад работает верно")
                else:
                    print("  Проверка: ОШИБКА — расшифровка не совпала с текстом")
        except core.CipherError as err:
            print()
            print("  ОШИБКА:", err)
            print("  Проверьте ключи и криптограмму и попробуйте ещё раз.")


# Запуск программы. Если пользователь прервёт ввод
# (Ctrl+C или Ctrl+D) — выходим спокойно, без страшных ошибок.
if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print()
        print("Выход.")
