#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
SafePass Analyzer - GUI Premium
Autor: Generado para Daniel
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import ttkbootstrap as tb
import math, random, string, re, hashlib, base64, secrets, threading, requests, csv, time
from datetime import datetime
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

# ----------------- CONFIG -----------------
COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234",
    "111111", "1234567", "dragon", "123123", "baseball", "abc123", "football",
    "monkey", "letmein", "shadow", "master", "666666", "qwertyuiop"
}
PWNED_API_URL = 'https://api.pwnedpasswords.com/range/'

TOOLTIPS = {
    "long": "Una contraseña más larga es más difícil de adivinar.",
    "upper": "Las mayúsculas aumentan la complejidad.",
    "lower": "Las minúsculas ayudan a aumentar la variedad.",
    "digits": "Los números incrementan la dificultad de ataques por fuerza bruta.",
    "symbols": "Símbolos y puntuación hacen la contraseña más segura.",
    "common": "Evita contraseñas obvias que están en listas comunes.",
    "repeat": "Evita repeticiones (aaa, 111) que facilitan ataques.",
    "date": "Evita fechas personales que son predecibles."
}

# ----------------- UTILITIES -----------------
def estimate_entropy(password: str) -> float:
    pools = 0
    if re.search(r'[a-z]', password): pools += 26
    if re.search(r'[A-Z]', password): pools += 26
    if re.search(r'\d', password): pools += 10
    if re.search(r'[^A-Za-z0-9]', password): pools += 32
    if pools == 0: pools = 1
    return len(password) * math.log2(pools)

def evaluate_strength(password: str) -> str:
    entropy = estimate_entropy(password)
    if entropy < 28: return "Débil"
    elif entropy < 50: return "Media"
    else: return "Fuerte"

def suggestions_for(password: str) -> list:
    s = []
    if len(password) < 12: s.append(("long","Aumenta la longitud a 12+ caracteres."))
    if not re.search(r'[A-Z]', password): s.append(("upper","Añade letras mayúsculas."))
    if not re.search(r'[a-z]', password): s.append(("lower","Añade letras minúsculas."))
    if not re.search(r'\d', password): s.append(("digits","Incluye números."))
    if not re.search(r'[^A-Za-z0-9]', password): s.append(("symbols","Incluye símbolos/puntuación."))
    if password.lower() in COMMON_PASSWORDS: s.append(("common","No uses contraseñas comunes."))
    if re.search(r'(.)\1\1', password): s.append(("repeat","Evita repeticiones (aaa, 111)."))
    if re.search(r'(19|20)\d{2}', password): s.append(("date","Evita años o fechas personales."))
    return s

def check_pwned_hibp(password: str):
    sha1 = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix = sha1[:5]
    suffix = sha1[5:]
    try:
        resp = requests.get(PWNED_API_URL + prefix, timeout=10)
        if resp.status_code != 200: return 0
        for line in resp.text.splitlines():
            h, count = line.split(":")
            if h == suffix: return int(count)
        return 0
    except:
        return -1

def generate_password(length: int=16, use_upper=True, use_digits=True, use_symbols=True) -> str:
    pool = string.ascii_lowercase
    if use_upper: pool += string.ascii_uppercase
    if use_digits: pool += string.digits
    if use_symbols: pool += "!@#$%^&*()-_=+[]{};:,.<>?/|"
    password_chars = [random.choice(pool)]
    while len(password_chars) < length: password_chars.append(random.choice(pool))
    random.shuffle(password_chars)
    return ''.join(password_chars)

# ----------------- GUI PREMIUM -----------------
class ToolTip:
    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        self.tip_window = None
        self.widget.bind("<Enter>", self.show)
        self.widget.bind("<Leave>", self.hide)

    def show(self, event=None):
        if self.tip_window or not self.text: return
        x, y, _, _ = self.widget.bbox("insert") if hasattr(self.widget,"bbox") else (0,0,0,0)
        x += self.widget.winfo_rootx() + 25
        y += self.widget.winfo_rooty() + 20
        self.tip_window = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)
        tw.wm_geometry(f"+{x}+{y}")
        label = tk.Label(tw, text=self.text, background="#333", foreground="white", relief="solid", borderwidth=1, font=("Arial",10))
        label.pack()

    def hide(self, event=None):
        if self.tip_window:
            self.tip_window.destroy()
            self.tip_window = None

class SafePassPremium:
    def __init__(self):
        self.root = tb.Window(themename="darkly")
        self.root.title("SafePass Analyzer - Premium")
        self.root.geometry("1100x750")
        self.password_history = []
        self.setup_ui()
        self.root.mainloop()

    def setup_ui(self):
        # Input
        input_frame = tb.Frame(self.root, padding=10)
        input_frame.pack(fill="x")
        tb.Label(input_frame, text="Contraseña:", font=("Arial",12)).pack(side="left")
        self.password_var = tk.StringVar()
        self.password_entry = tb.Entry(input_frame, textvariable=self.password_var, width=35, show="*")
        self.password_entry.pack(side="left", padx=5)
        self.password_entry.bind("<KeyRelease>", self.update_analysis)

        # Buttons
        self.show_button = tb.Button(input_frame, text="👁", bootstyle="secondary", command=self.toggle_show)
        self.show_button.pack(side="left", padx=5)
        self.generate_button = tb.Button(input_frame, text="⚡ Generar", bootstyle="success", command=self.generate_new_password)
        self.generate_button.pack(side="left", padx=5)
        self.hibp_button = tb.Button(input_frame, text="🔍 HIBP", bootstyle="warning", command=self.start_hibp_thread)
        self.hibp_button.pack(side="left", padx=5)
        self.export_button = tb.Button(input_frame, text="📁 Exportar CSV", bootstyle="info", command=self.export_csv)
        self.export_button.pack(side="left", padx=5)
        self.theme_button = tb.Button(input_frame, text="🌙 Cambiar Tema", bootstyle="dark", command=self.toggle_theme)
        self.theme_button.pack(side="left", padx=5)

        # Strength bar
        self.strength_var = tk.StringVar(value="Estado: ")
        self.strength_label = tb.Label(self.root, textvariable=self.strength_var, font=("Arial",12,"bold"))
        self.strength_label.pack(pady=5)
        self.strength_bar = ttk.Progressbar(self.root, length=450, maximum=100)
        self.strength_bar.pack()

        # Suggestions
        tb.Label(self.root, text="Sugerencias:", font=("Arial",12,"bold")).pack()
        self.suggestion_box = tk.Text(self.root, height=6, state="disabled", bg="#222", fg="white")
        self.suggestion_box.pack(fill="x", padx=20, pady=5)

        # HIBP status
        self.hibp_var = tk.StringVar(value="HIBP: No chequeado")
        self.hibp_label = tb.Label(self.root, textvariable=self.hibp_var, font=("Arial",11))
        self.hibp_label.pack(pady=5)

        # History Table
        tb.Label(self.root, text="Historial:", font=("Arial",12,"bold")).pack()
        columns = ("Contraseña", "Entropía", "Fuerza", "Sugerencias")
        self.tree = ttk.Treeview(self.root, columns=columns, show="headings", height=10)
        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=250)
        self.tree.pack(fill="both", expand=True, padx=10, pady=10)
        self.tree.tag_configure("Débil", background="#e74c3c")
        self.tree.tag_configure("Media", background="#f39c12")
        self.tree.tag_configure("Fuerte", background="#2ecc71")

        # Chart
        self.fig = Figure(figsize=(5,2))
        self.ax = self.fig.add_subplot(111)
        self.ax.set_title("Distribución de Fuerza")
        self.canvas = FigureCanvasTkAgg(self.fig, master=self.root)
        self.canvas.get_tk_widget().pack()

    def toggle_show(self):
        self.password_entry.config(show="" if self.password_entry.cget("show")=="*" else "*")

    def toggle_theme(self):
        current = self.root.style.theme_use()
        self.root.style.theme_use("flatly" if current=="darkly" else "darkly")

    def generate_new_password(self):
        pw = generate_password(16)
        self.password_var.set(pw)
        self.update_analysis()

    def update_analysis(self, event=None):
        pw = self.password_var.get()
        if not pw: return
        entropy = estimate_entropy(pw)
        strength = evaluate_strength(pw)
        self.strength_var.set(f"Estado: {strength}")
        self.strength_bar['value'] = {"Débil":33,"Media":66,"Fuerte":100}[strength]

        # Suggestions with tooltips
        suggestions = suggestions_for(pw)
        self.suggestion_box.config(state="normal")
        self.suggestion_box.delete("1.0","end")
        for key,text in suggestions:
            self.suggestion_box.insert("end", f"- {text}\n")
        self.suggestion_box.config(state="disabled")

        # History
        self.password_history.append({"password":pw,"entropy":entropy,"strength":strength,"suggestions":"; ".join([t[1] for t in suggestions])})
        self.tree.insert("",0,values=(pw,f"{entropy:.2f}",strength,"; ".join([t[1] for t in suggestions])),tags=(strength,))
        self.update_chart()

    def start_hibp_thread(self):
        t = threading.Thread(target=self.check_hibp)
        t.start()

    def check_hibp(self):
        pw = self.password_var.get()
        self.hibp_var.set("HIBP: Chequeando...")
        for i in range(5):
            self.hibp_var.set(f"HIBP: Chequeando {'.'*i}")
            time.sleep(0.2)
        count = check_pwned_hibp(pw)
        if count==-1:
            self.hibp_var.set("HIBP: Error")
        elif count==0:
            self.hibp_var.set("HIBP: No encontrada")
        else:
            self.hibp_var.set(f"HIBP: Encontrada {count} veces")

    def update_chart(self):
        counts = {"Débil":0,"Media":0,"Fuerte":0}
        for p in self.password_history:
            counts[p["strength"]] += 1
        self.ax.clear()
        self.ax.bar(counts.keys(), counts.values(), color=["#e74c3c","#f39c12","#2ecc71"])
        self.ax.set_title("Distribución de Fuerza")
        self.canvas.draw()

    def export_csv(self):
        if not self.password_history:
            messagebox.showwarning("Aviso","No hay contraseñas para exportar")
            return
        file = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV files","*.csv")])
        if not file: return
        with open(file,"w",newline="",encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["password","entropy","strength","suggestions"])
            writer.writeheader()
            for row in self.password_history:
                writer.writerow(row)
        messagebox.showinfo("Éxito","Historial exportado correctamente")

if __name__=="__main__":
    SafePassPremium()
