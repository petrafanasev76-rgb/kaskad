# -*- coding: utf-8 -*-
"""Программа «Каскад» — оконная версия.

Простое окно: слева текст и цепочка шифров, справа результат.
Запускается двойным щелчком (из exe — тем более).
"""

import sys
import tkinter as tk
from tkinter import messagebox, ttk

import kaskad_core as core


class KaskadApp:
    def __init__(self, root):
        self.root = root
        root.title("КАСКАД — каскадное шифрование текста")
        root.minsize(860, 560)

        self.steps = []          # цепочка: список [название, ключ]

        main = ttk.Frame(root, padding=8)
        main.pack(fill=tk.BOTH, expand=True)

        # ----- левая колонка: текст и цепочка -----
        left = ttk.Frame(main)
        left.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        ttk.Label(left, text="Текст (для шифрования):").pack(anchor=tk.W)
        self.text_input = tk.Text(left, height=4, wrap=tk.WORD, font=("Consolas", 11))
        self.text_input.pack(fill=tk.X, pady=(2, 4))

        crypto_bar = ttk.Frame(left)
        crypto_bar.pack(fill=tk.X, pady=(4, 0))
        ttk.Label(crypto_bar,
                  text="Криптограмма (вставьте сюда — для расшифровки):").pack(side=tk.LEFT)
        ttk.Button(crypto_bar, text="↓ Перенести результат",
                   command=self.result_to_crypto).pack(side=tk.RIGHT)
        self.crypto_input = tk.Text(left, height=4, wrap=tk.WORD, font=("Consolas", 11),
                                    background="#FFFBEF")
        self.crypto_input.pack(fill=tk.X, pady=(2, 8))

        ttk.Label(left, text="Цепочка шифров (применяется сверху вниз):").pack(anchor=tk.W)

        chain_box = ttk.Frame(left)
        chain_box.pack(fill=tk.BOTH, expand=True, pady=(2, 4))

        columns = ("num", "cipher", "key")
        self.chain_tree = ttk.Treeview(chain_box, columns=columns, show="headings", height=6)
        self.chain_tree.heading("num", text="№")
        self.chain_tree.heading("cipher", text="Шифр")
        self.chain_tree.heading("key", text="Ключ")
        self.chain_tree.column("num", width=36, anchor=tk.CENTER)
        self.chain_tree.column("cipher", width=110)
        self.chain_tree.column("key", width=130)
        self.chain_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        buttons = ttk.Frame(chain_box)
        buttons.pack(side=tk.LEFT, fill=tk.Y, padx=(6, 0))
        ttk.Button(buttons, text="↑ Выше", command=self.move_up).pack(fill=tk.X, pady=1)
        ttk.Button(buttons, text="↓ Ниже", command=self.move_down).pack(fill=tk.X, pady=1)
        ttk.Button(buttons, text="✖ Удалить", command=self.remove_step).pack(fill=tk.X, pady=1)
        ttk.Button(buttons, text="Очистить", command=self.clear_chain).pack(fill=tk.X, pady=1)

        add_box = ttk.Frame(left)
        add_box.pack(fill=tk.X, pady=(2, 8))
        self.cipher_var = tk.StringVar(value=core.CIPHER_NAMES[0])
        combo = ttk.Combobox(add_box, textvariable=self.cipher_var,
                             values=core.CIPHER_NAMES, state="readonly", width=14)
        combo.pack(side=tk.LEFT)
        combo.bind("<<ComboboxSelected>>", lambda e: self.update_key_hint())
        self.key_var = tk.StringVar()
        self.key_entry = ttk.Entry(add_box, textvariable=self.key_var, width=18)
        self.key_entry.pack(side=tk.LEFT, padx=6)
        self.key_hint = ttk.Label(add_box, text="", foreground="#666666")
        self.key_hint.pack(side=tk.LEFT, padx=4)
        ttk.Button(add_box, text="+ Добавить шифр", command=self.add_step).pack(side=tk.LEFT, padx=6)

        # ----- кнопки действий -----
        actions = ttk.Frame(left)
        actions.pack(fill=tk.X)
        ttk.Button(actions, text="1. Зашифровать", command=self.do_encrypt).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(actions, text="2. Расшифровать", command=self.do_decrypt).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(actions, text="3. Демонстрация по шагам", command=self.do_demo).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(actions, text="4. Готовый пример", command=self.do_example).pack(side=tk.LEFT)

        # ----- правая колонка: результат -----
        right = ttk.Frame(main)
        right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(10, 0))

        result_bar = ttk.Frame(right)
        result_bar.pack(fill=tk.X)
        ttk.Label(result_bar, text="Результат:").pack(side=tk.LEFT)
        ttk.Button(result_bar, text="Копировать результат", command=self.copy_result).pack(side=tk.RIGHT)

        self.text_output = tk.Text(right, height=14, wrap=tk.WORD, font=("Consolas", 11),
                                   background="#F7F7F7")
        self.text_output.pack(fill=tk.BOTH, expand=True, pady=(2, 8))

        ttk.Label(right, text="Подробности (шаги и сообщения):").pack(anchor=tk.W)
        self.log_view = tk.Text(right, height=10, wrap=tk.WORD, font=("Consolas", 10),
                                background="#F7F7F7")
        self.log_view.pack(fill=tk.BOTH, expand=True)

        self.update_key_hint()
        self.add_context_menu(self.text_input)
        self.add_context_menu(self.crypto_input)
        self.add_context_menu(self.text_output)
        self.log("Добро пожаловать! Введите текст, соберите цепочку шифров и выберите режим.\n"
                 "Шифруем текст из верхнего поля, расшифровываем криптограмму из нижнего.\n"
                 "В любое поле можно вставить текст: Ctrl+V или правой кнопкой мыши.\n"
                 "«Демонстрация» показывает каждый шаг, «Готовый пример» — пример из проекта.")

    # ----- вставка и копирование -----
    def add_context_menu(self, widget):
        """Правая кнопка мыши: Вставить / Копировать / Вырезать / Выделить всё."""
        menu = tk.Menu(widget, tearoff=0)
        menu.add_command(label="Вставить",
                         command=lambda: self.paste_into(widget))
        menu.add_command(label="Копировать",
                         command=lambda: self.copy_selection(widget))
        menu.add_command(label="Вырезать",
                         command=lambda: self.cut_selection(widget))
        menu.add_separator()
        menu.add_command(label="Выделить всё",
                         command=lambda: widget.tag_add("sel", "1.0", "end"))

        def popup(event):
            widget.focus_set()
            menu.tk_popup(event.x_root, event.y_root)

        widget.bind("<Button-3>", popup)
        widget.bind("<Button-2>", popup)

    def paste_into(self, widget):
        try:
            widget.insert(tk.INSERT, widget.clipboard_get())
        except tk.TclError:
            pass

    def copy_selection(self, widget):
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(widget.get(tk.SEL_FIRST, tk.LAST))
        except tk.TclError:
            pass

    def cut_selection(self, widget):
        self.copy_selection(widget)
        try:
            widget.delete(tk.SEL_FIRST, tk.LAST)
        except tk.TclError:
            pass

    # ----- служебные -----
    def update_key_hint(self):
        name = self.cipher_var.get()
        self.key_hint.config(text="ключ: " + core.KEY_HINTS.get(name, ""))

    def get_input_text(self):
        return self.text_input.get("1.0", tk.END).rstrip("\n")

    def log(self, message):
        self.log_view.config(state=tk.NORMAL)
        self.log_view.delete("1.0", tk.END)
        self.log_view.insert("1.0", message)
        self.log_view.config(state=tk.DISABLED)

    def show_result(self, text):
        self.text_output.delete("1.0", tk.END)
        self.text_output.insert("1.0", text)

    def copy_result(self):
        result = self.text_output.get("1.0", tk.END).rstrip("\n")
        if not result:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(result)
        self.log("Результат скопирован в буфер обмена.")

    def result_to_crypto(self):
        """Переносит результат в поле криптограммы — сразу можно расшифровать."""
        result = self.text_output.get("1.0", tk.END).rstrip("\n")
        if not result:
            return
        self.crypto_input.delete("1.0", tk.END)
        self.crypto_input.insert("1.0", result)
        self.log("Результат перенесён в поле криптограммы — жмите «2. Расшифровать».")

    def show_error(self, err):
        messagebox.showerror("Ошибка", str(err), parent=self.root)
        self.log("ОШИБКА: " + str(err))

    # ----- работа с цепочкой -----
    def add_step(self):
        name = self.cipher_var.get()
        raw_key = self.key_var.get()
        try:
            key = core.normalize_key(name, raw_key)
        except core.CipherError as err:
            messagebox.showwarning("Ключ не подходит", str(err), parent=self.root)
            return
        self.steps.append([name, key])
        self.key_var.set("")
        self.refresh_chain()

    def refresh_chain(self):
        self.chain_tree.delete(*self.chain_tree.get_children())
        for i, (name, key) in enumerate(self.steps, start=1):
            shown_key = key if key else "—"
            self.chain_tree.insert("", tk.END, values=(i, name, shown_key))

    def selected_index(self):
        sel = self.chain_tree.selection()
        if not sel:
            messagebox.showinfo("Выберите шифр", "Сначала выберите строку в цепочке.",
                                parent=self.root)
            return None
        return self.chain_tree.index(sel[0])

    def move_up(self):
        i = self.selected_index()
        if i is None or i == 0:
            return
        self.steps[i - 1], self.steps[i] = self.steps[i], self.steps[i - 1]
        self.refresh_chain()
        children = self.chain_tree.get_children()
        self.chain_tree.selection_set(children[i - 1])

    def move_down(self):
        i = self.selected_index()
        if i is None or i + 1 >= len(self.steps):
            return
        self.steps[i + 1], self.steps[i] = self.steps[i], self.steps[i + 1]
        self.refresh_chain()
        children = self.chain_tree.get_children()
        self.chain_tree.selection_set(children[i + 1])

    def remove_step(self):
        i = self.selected_index()
        if i is None:
            return
        del self.steps[i]
        self.refresh_chain()

    def clear_chain(self):
        self.steps = []
        self.refresh_chain()

    def prepare(self, widget=None, fallback="КРИПТОГРАФИЯ"):
        """Берёт текст из поля и цепочку, проверяет ключи.

        Возвращает (текст, имена, ключи) или None, если поле пусто
        и запасного текста нет.
        """
        widget = widget or self.text_input
        text = core.normalize_text(widget.get("1.0", tk.END).rstrip("\n"))
        if not text:
            if not fallback:
                return None
            text = core.normalize_text(fallback)
            self.log("Поле пусто — беру пример: КРИПТОГРАФИЯ")
        names, keys = core.build_chain([n for n, _ in self.steps], [k for _, k in self.steps])
        return text, names, keys

    # ----- режимы -----
    def do_encrypt(self):
        try:
            text, names, keys = self.prepare()
            text = core.pad_for_transpose(text, names, keys)
            encoded, steps = core.encrypt_chain(text, names, keys)
            self.show_result(encoded)
            report = "\n".join(steps)
            if "перестановка" in names:
                report += ("\n\nЛишние буквы в конце — служебный заполнитель «Ъ».\n"
                           "Копируйте криптограмму целиком: при расшифровке\n"
                           "эти буквы исчезнут сами.")
            self.log(report)
        except core.CipherError as err:
            self.show_error(err)

    def do_decrypt(self):
        prepared = self.prepare(self.crypto_input, fallback=None)
        if prepared is None:
            messagebox.showinfo(
                "Пусто",
                "Вставьте криптограмму в нижнее поле\n"
                "(Ctrl+V или правой кнопкой мыши),\n"
                "соберите ту же цепочку шифров и ключи —\n"
                "и нажмите «2. Расшифровать».",
                parent=self.root)
            self.log("Поле «Криптограмма» пусто — вставьте туда криптограмму.")
            return
        try:
            text, names, keys = prepared
            decoded, steps = core.decrypt_chain(text, names, keys)
            self.show_result(core.clean_padding(decoded, names))
            self.log("\n".join(steps))
        except core.CipherError as err:
            self.show_error(err)

    def do_demo(self):
        try:
            text, names, keys = self.prepare()
            text = core.pad_for_transpose(text, names, keys)
            encoded, enc_steps = core.encrypt_chain(text, names, keys)
            decoded, dec_steps = core.decrypt_chain(encoded, names, keys)
            self.show_result(encoded)
            report = "ШИФРУЕМ ПО ШАГАМ:\n" + "\n".join(enc_steps)
            report += "\n\nКриптограмма: " + encoded
            report += "\n\nРАСШИФРОВЫВАЕМ В ОБРАТНОМ ПОРЯДКЕ:\n" + "\n".join(dec_steps)
            if decoded == text:
                report += "\n\nПроверка: СОВПАДАЕТ — каскад работает верно."
            else:
                report += "\n\nПроверка: ОШИБКА — расшифровка не совпала с текстом."
            self.log(report)
        except core.CipherError as err:
            self.show_error(err)

    def do_example(self):
        data = core.run_example()
        self.text_input.delete("1.0", tk.END)
        self.text_input.insert("1.0", data["text"])
        self.crypto_input.delete("1.0", tk.END)
        self.crypto_input.insert("1.0", data["encoded"])
        self.steps = [[n, k] for n, k in zip(data["names"], data["keys"])]
        self.refresh_chain()
        self.show_result(data["encoded"])
        report = "Готовый пример (глава 2.3 проекта).\n"
        report += "Текст: " + data["text"] + "\n"
        report += "Цепочка: " + " -> ".join(
            n + (" " + k if k else "") for n, k in zip(data["names"], data["keys"])) + "\n\n"
        report += "ШИФРУЕМ ПО ШАГАМ:\n" + "\n".join(data["enc_steps"])
        report += "\n\nКриптограмма: " + data["encoded"]
        report += "\n\nРАСШИФРОВЫВАЕМ В ОБРАТНОМ ПОРЯДКЕ:\n" + "\n".join(data["dec_steps"])
        report += "\n\nРасшифровка: " + data["decoded"]
        report += "\nПроверка: " + ("СОВПАДАЕТ — каскад работает верно." if data["ok"] else "ОШИБКА.")
        self.log(report)


def main():
    root = tk.Tk()
    try:
        # красивый стандартный вид, где доступно
        ttk.Style().theme_use("vista")
    except tk.TclError:
        pass
    KaskadApp(root)
    root.mainloop()


if __name__ == "__main__":
    if getattr(sys, "frozen", False):
        pass  # запущено из exe — просто открываем окно
    main()
