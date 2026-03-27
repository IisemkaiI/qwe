import tkinter as tk
from tkinter import ttk, messagebox
import sqlite3
import os
import secrets
import string
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64

DB_NAME = "secretik.db"
ITERATIONS = 100000
CLIPBOARD_TIMEOUT = 40000


class CryptoManager:

    @staticmethod
    def derive_key(password: str, salt: bytes) -> bytes:
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=ITERATIONS,
        )
        return base64.urlsafe_b64encode(kdf.derive(password.encode()))

    @staticmethod
    def encrypt(data: str, key: bytes) -> str:
        return Fernet(key).encrypt(data.encode()).decode()

    @staticmethod
    def decrypt(token: str, key: bytes) -> str:
        return Fernet(key).decrypt(token.encode()).decode()


class DatabaseManager:

    def __init__(self, db_name=DB_NAME):
        self.db_name = db_name
        self._init_db()

    def _get_conn(self):
        return sqlite3.connect(self.db_name)

    def _init_db(self):
        with self._get_conn() as conn:
            conn.execute('''CREATE TABLE IF NOT EXISTS config 
                            (id INTEGER PRIMARY KEY, salt BLOB, verify_token TEXT)''')
            conn.execute('''CREATE TABLE IF NOT EXISTS entries 
                            (id INTEGER PRIMARY KEY, service TEXT, username TEXT, 
                             password TEXT, notes TEXT)''')

    def is_initialized(self) -> bool:
        with self._get_conn() as conn:
            return conn.execute("SELECT count(*) FROM config").fetchone()[0] > 0

    def setup_vault(self, salt: bytes, verify_token: str):
        with self._get_conn() as conn:
            conn.execute("INSERT INTO config (id, salt, verify_token) VALUES (1, ?, ?)", (salt, verify_token))

    def get_salt_and_token(self):
        with self._get_conn() as conn:
            return conn.execute("SELECT salt, verify_token FROM config WHERE id=1").fetchone()

    def save_entry(self, service, username, password, notes, entry_id=None):
        with self._get_conn() as conn:
            if entry_id:
                conn.execute("UPDATE entries SET service=?, username=?, password=?, notes=? WHERE id=?",
                             (service, username, password, notes, entry_id))
            else:
                conn.execute("INSERT INTO entries (service, username, password, notes) VALUES (?,?,?,?)",
                             (service, username, password, notes))

    def delete_entry(self, entry_id):
        with self._get_conn() as conn:
            conn.execute("DELETE FROM entries WHERE id=?", (entry_id,))

    def get_all_entries(self):
        with self._get_conn() as conn:
            return conn.execute("SELECT id, service, username, password, notes FROM entries").fetchall()


class App:
    def __init__(self, root):
        self.root = root
        self.root.title("Secure Vault")
        self.root.geometry("900x600")

        self.db = DatabaseManager()
        self.key = None
        self.clipboard_job_id = None

        self.style = ttk.Style()
        self.style.theme_use('clam')

        self.container = ttk.Frame(root)
        self.container.pack(fill="both", expand=True)

        self.show_login()

    def copy_to_clipboard(self, text):
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.root.update()

        if self.clipboard_job_id:
            self.root.after_cancel(self.clipboard_job_id)
        self.clipboard_job_id = self.root.after(CLIPBOARD_TIMEOUT, self.clear_clipboard)
        messagebox.showinfo("Успех", "Скопировано, буфер очистится через 40 сек.")

    def clear_clipboard(self):
        self.root.clipboard_clear()
        self.clipboard_job_id = None

    def show_login(self):
        self.clear_container()
        frame = ttk.Frame(self.container, padding="40")
        frame.place(relx=0.5, rely=0.5, anchor="center")

        is_init = self.db.is_initialized()
        title = "Создание Хранилища" if not is_init else "Вход в Хранилище"

        ttk.Label(frame, text=title, font=("Arial", 16, "bold")).pack(pady=20)
        ttk.Label(frame, text="Мастер-пароль:").pack()

        self.pwd_ent = ttk.Entry(frame, show="*", width=30)
        self.pwd_ent.pack(pady=10)
        self.pwd_ent.focus()
        self.pwd_ent.bind("<Return>", lambda e: self.process_auth(is_init))

        ttk.Button(frame, text="Продолжить", command=lambda: self.process_auth(is_init)).pack(pady=20)

    def process_auth(self, is_init):
        password = self.pwd_ent.get()
        if not password:
            messagebox.showwarning("Внимание", "Введите пароль")
            return

        if not is_init:
            salt = os.urandom(16)
            key = CryptoManager.derive_key(password, salt)
            verify_token = CryptoManager.encrypt("OK", key)
            self.db.setup_vault(salt, verify_token)
            self.key = key
            self.show_main()
        else:
            res = self.db.get_salt_and_token()
            if not res:
                messagebox.showerror("Ошибка", "БД повреждена")
                return

            salt, verify_token = res
            try:
                key = CryptoManager.derive_key(password, salt)
                CryptoManager.decrypt(verify_token, key)
                self.key = key
                self.show_main()
            except Exception:
                messagebox.showerror("Ошибка", "Неверный пароль")
                self.pwd_ent.delete(0, tk.END)

    def show_main(self):
        self.clear_container()

        top = ttk.Frame(self.container, padding=10)
        top.pack(fill="x")

        btn_style = {"padding": 5}
        ttk.Button(top, text="Добавить", command=self.open_entry_dialog, **btn_style).pack(side="left")
        ttk.Button(top, text="Редактировать", command=self.edit_entry, **btn_style).pack(side="left")
        ttk.Button(top, text="Удалить", command=self.delete_entry, **btn_style).pack(side="left")
        ttk.Button(top, text="Генератор", command=self.generate_password, **btn_style).pack(side="left")
        ttk.Button(top, text="Выход", command=self.logout, **btn_style).pack(side="right")

        search_frame = ttk.Frame(top)
        search_frame.pack(side="right", padx=20)
        ttk.Label(search_frame, text="Поиск:").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *a: self.refresh_table())
        ttk.Entry(search_frame, textvariable=self.search_var, width=20).pack(side="left", padx=5)

        cols = ("ID", "Сервис", "Логин", "Заметки")
        self.tree = ttk.Treeview(self.container, columns=cols, show="headings")
        for col in cols:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=100)
        self.tree.column("ID", width=50)
        self.tree.column("Заметки", width=200)

        self.tree.pack(fill="both", expand=True, padx=10, pady=10)
        self.tree.bind("<Double-1>", lambda e: self.copy_selected_password())

        self.menu = tk.Menu(self.root, tearoff=0)
        self.menu.add_command(label="Копировать пароль", command=self.copy_selected_password)
        self.tree.bind("<Button-3>", lambda e: self.menu.post(e.x_root, e.y_root))

        self.refresh_table()

    def refresh_table(self):
        self.tree.delete(*self.tree.get_children())
        search_term = self.search_var.get().lower()

        try:
            raw_rows = self.db.get_all_entries()
        except Exception:
            return

        for row in raw_rows:
            r_id, s_enc, u_enc, p_enc, n_enc = row
            try:
                s = CryptoManager.decrypt(s_enc, self.key)
                u = CryptoManager.decrypt(u_enc, self.key)
                n = CryptoManager.decrypt(n_enc, self.key)
            except Exception:
                continue

            if search_term in s.lower() or search_term in u.lower():
                self.tree.insert("", "end", values=(r_id, s, u, n))

    def open_entry_dialog(self, entry_data=None):
        win = tk.Toplevel(self.root)
        win.title("Редактор" if entry_data else "Новая запись")
        win.geometry("350x350")
        win.resizable(False, False)
        win.transient(self.root)

        labels = ["Сервис", "Логин", "Пароль", "Заметки"]
        ents = {}
        vals = entry_data if entry_data else ["", "", "", ""]

        for i, l in enumerate(labels):
            ttk.Label(win, text=l).pack(pady=(10, 0))
            e = ttk.Entry(win, width=40)
            e.insert(0, vals[i])
            e.pack(pady=5)
            ents[l] = e
            if l == "Пароль": e.config(show="*")

        def save():
            try:
                data = {l: CryptoManager.encrypt(e.get(), self.key) for l, e in ents.items()}
                self.db.save_entry(
                    data["Сервис"], data["Логин"], data["Пароль"], data["Заметки"],
                    entry_id=entry_data[4] if entry_data else None
                )
                self.refresh_table()
                win.destroy()
            except Exception as ex:
                messagebox.showerror("Ошибка", str(ex))

        ttk.Button(win, text="Сохранить", command=save).pack(pady=20)

    def edit_entry(self):
        sel = self.tree.selection()
        if not sel: return
        row_id = self.tree.item(sel[0])['values'][0]

        try:
            raw = next((r for r in self.db.get_all_entries() if r[0] == row_id), None)
            if not raw: return

            dec_data = [CryptoManager.decrypt(raw[i], self.key) for i in range(1, 5)]
            dec_data.append(row_id)
            self.open_entry_dialog(dec_data)
        except Exception:
            messagebox.showerror("Ошибка", "Не удалось расшифровать")

    def delete_entry(self):
        sel = self.tree.selection()
        if not sel: return
        if messagebox.askyesno("Удаление", "Удалить запись?"):
            row_id = self.tree.item(sel[0])['values'][0]
            self.db.delete_entry(row_id)
            self.refresh_table()

    def copy_selected_password(self):
        sel = self.tree.selection()
        if not sel: return
        row_id = self.tree.item(sel[0])['values'][0]
        try:
            raw = next((r for r in self.db.get_all_entries() if r[0] == row_id), None)
            if raw:
                pwd = CryptoManager.decrypt(raw[3], self.key)
                self.copy_to_clipboard(pwd)
        except Exception:
            messagebox.showerror("Ошибка", "Не удалось расшифровать пароль")

    def generate_password(self):
        alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
        pwd = ''.join(secrets.choice(alphabet) for _ in range(20))
        self.copy_to_clipboard(pwd)

    def logout(self):
        self.key = None
        self.clear_clipboard()
        self.show_login()

    def clear_container(self):
        for widget in self.container.winfo_children():
            widget.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()