import argparse, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from engine.dispatcher import run_all
from engine.reporter   import save_report

#  CLI

def run_cli(args):
    modules = args.modules if args.modules else ["ram","os","disk","network"]
    print(f"\n  GhostTrace — Digital Forensics Tool")
    print(f"  Modules   : {', '.join(modules)}")
    print(f"  Scan path : {args.scan_path or 'Default (~)'}")
    print(f"  VT Key    : {'Provided' if args.vt_key else 'Not set'}\n")

    data  = run_all(modules=modules, scan_path=args.scan_path,
                    packet_capture=args.capture, interface=args.interface,
                    vt_api_key=args.vt_key)
    paths = save_report(data, output_dir=args.output)

    print(f"\n  ✓ Report : {paths['html']}")
    print(f"  ✓ ZIP    : {paths['zip']}\n")

    try:
        import webbrowser
        webbrowser.open(f"file://{os.path.abspath(paths['html'])}")
    except Exception:
        pass


#  GUI

def run_gui():
    try:
        import tkinter as tk
        from tkinter import ttk, scrolledtext, filedialog, messagebox
    except ImportError:
        print("[!] Tkinter not available.")
        sys.exit(1)

    import threading

    # ── Theme
    BG       = "#0d1117"
    BG2      = "#161b22"
    BG3      = "#1c2128"
    BORDER   = "#30363d"
    GREEN    = "#3fb950"
    RED      = "#f85149"
    YELLOW   = "#d29922"
    BLUE     = "#79c0ff"
    ORANGE   = "#ffa657"
    GRAY     = "#8b949e"
    WHITE    = "#e6edf3"

    root = tk.Tk()
    root.title("GhostTrace — Digital Forensics Tool")
    root.geometry("980x720")
    root.configure(bg=BG)
    root.resizable(True, True)

    #  HEADER
    hdr = tk.Frame(root, bg="#161b22", pady=0)
    hdr.pack(fill=tk.X)

    hdr_inner = tk.Frame(hdr, bg="#161b22", padx=24, pady=14)
    hdr_inner.pack(fill=tk.X)

    tk.Label(hdr_inner, text="👻", font=("Segoe UI",22),
             bg="#161b22", fg=GREEN).pack(side=tk.LEFT)
    title_frame = tk.Frame(hdr_inner, bg="#161b22")
    title_frame.pack(side=tk.LEFT, padx=(10,0))
    tk.Label(title_frame, text="GhostTrace",
             font=("Segoe UI",15,"bold"), fg=GREEN, bg="#161b22").pack(anchor="w")
    tk.Label(title_frame, text="Digital Forensics Tool",
             font=("Segoe UI",9), fg=GRAY, bg="#161b22").pack(anchor="w")

    # Version badge
    tk.Label(hdr_inner, text="v1.0",
             font=("Consolas",9,"bold"), fg=BG, bg=GREEN,
             padx=8, pady=3).pack(side=tk.RIGHT)

    tk.Frame(root, bg=GREEN, height=2).pack(fill=tk.X)

    #  NOTEBOOK (tabs)
    style = ttk.Style()
    style.theme_use("clam")
    style.configure("Ghost.TNotebook",          background=BG2, borderwidth=0, tabmargins=0)
    style.configure("Ghost.TNotebook.Tab",      background=BG3, foreground=GRAY,
                    padding=[14,8], font=("Segoe UI",9,"bold"), borderwidth=0)
    style.map("Ghost.TNotebook.Tab",
              background=[("selected",BG2),("active",BG3)],
              foreground=[("selected",GREEN),("active",WHITE)])
    style.configure("Ghost.Horizontal.TProgressbar",
                    troughcolor=BG3, background=GREEN,
                    bordercolor=BORDER, lightcolor=GREEN, darkcolor=GREEN)
    style.configure("Ghost.TFrame", background=BG2)

    nb = ttk.Notebook(root, style="Ghost.TNotebook")
    nb.pack(fill=tk.BOTH, expand=True, padx=0, pady=0)

    def tab_frame(label):
        f = tk.Frame(nb, bg=BG2)
        nb.add(f, text=label)
        return f

    scan_tab     = tab_frame("  ▶  Scan  ")
    settings_tab = tab_frame("  ⚙  Settings  ")
    log_tab      = tab_frame("  📋  Log  ")

    #  SCAN TAB
    scan_inner = tk.Frame(scan_tab, bg=BG2, padx=24, pady=20)
    scan_inner.pack(fill=tk.BOTH, expand=True)

    #  Module selection
    tk.Label(scan_inner, text="SELECT MODULES",
             font=("Segoe UI",9,"bold"), fg=GRAY, bg=BG2).pack(anchor="w")
    tk.Frame(scan_inner, bg=BORDER, height=1).pack(fill=tk.X, pady=(4,12))

    mod_frame = tk.Frame(scan_inner, bg=BG2)
    mod_frame.pack(fill=tk.X)

    module_vars  = {}
    mod_info = {
        "ram":     ("🧠", "RAM",     GREEN,  "Running processes, memory, connections"),
        "os":      ("💻", "OS",      BLUE,   "System info, users, startup, software"),
        "disk":    ("💾", "Disk",    YELLOW, "File hashing, hidden files, extensions"),
        "network": ("🌐", "Network", ORANGE, "Connections, ports, ARP, DNS, packets"),
    }

    for i, (mod, (icon, label, color, desc)) in enumerate(mod_info.items()):
        var = tk.BooleanVar(value=True)
        module_vars[mod] = var

        card = tk.Frame(mod_frame, bg=BG3, bd=0,
                        highlightbackground=BORDER, highlightthickness=1)
        card.grid(row=0, column=i, padx=(0,10), sticky="nsew", ipady=8, ipadx=8)
        mod_frame.columnconfigure(i, weight=1)

        tk.Label(card, text=icon, font=("Segoe UI",18),
                 bg=BG3, fg=color).pack(pady=(8,2))
        tk.Checkbutton(card, text=label, variable=var,
                       font=("Segoe UI",10,"bold"),
                       fg=color, bg=BG3, selectcolor=BG2,
                       activebackground=BG3, activeforeground=color,
                       cursor="hand2").pack()
        tk.Label(card, text=desc, font=("Segoe UI",8),
                 fg=GRAY, bg=BG3, wraplength=160).pack(pady=(2,8))

    # -- Scan path
    tk.Frame(scan_inner, bg=BORDER, height=1).pack(fill=tk.X, pady=(16,12))
    tk.Label(scan_inner, text="DISK SCAN PATH",
             font=("Segoe UI",9,"bold"), fg=GRAY, bg=BG2).pack(anchor="w")

    path_frame = tk.Frame(scan_inner, bg=BG2)
    path_frame.pack(fill=tk.X, pady=(6,0))

    scan_path_var = tk.StringVar(value=os.path.expanduser("~"))
    path_entry = tk.Entry(path_frame, textvariable=scan_path_var,
                          font=("Consolas",10), bg=BG3, fg=WHITE,
                          insertbackground=WHITE, relief=tk.FLAT, bd=0)
    path_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=7, ipadx=10)

    def browse():
        d = filedialog.askdirectory()
        if d: scan_path_var.set(d)

    tk.Button(path_frame, text=" Browse ",
              font=("Segoe UI",9), bg=BG3, fg=GRAY, bd=0,
              activebackground=BORDER, activeforeground=GREEN,
              cursor="hand2", command=browse,
              pady=6).pack(side=tk.LEFT, padx=(4,0))

    # -- Packet capture
    cap_var = tk.BooleanVar(value=False)
    cap_frame = tk.Frame(scan_inner, bg=BG2, pady=8)
    cap_frame.pack(fill=tk.X)
    tk.Checkbutton(cap_frame,
                   text="  🔴  Enable Live Packet Capture  (requires admin/root + scapy installed)",
                   variable=cap_var, font=("Segoe UI",9),
                   fg=RED, bg=BG2, selectcolor=BG3,
                   activebackground=BG2, cursor="hand2").pack(anchor="w")

    # -- Run button + progress
    tk.Frame(scan_inner, bg=BORDER, height=1).pack(fill=tk.X, pady=(8,12))

    btn_row = tk.Frame(scan_inner, bg=BG2)
    btn_row.pack(fill=tk.X)

    status_var = tk.StringVar(value="Ready.")
    tk.Label(btn_row, textvariable=status_var,
             font=("Consolas",9), fg=GRAY, bg=BG2).pack(side=tk.RIGHT)

    progress = ttk.Progressbar(btn_row, style="Ghost.Horizontal.TProgressbar",
                                mode="indeterminate", length=220)
    progress.pack(side=tk.RIGHT, padx=(0,10))

    def start_scan():
        selected = [m for m,v in module_vars.items() if v.get()]
        if not selected:
            messagebox.showwarning("GhostTrace", "Select at least one module.")
            return

        vt_key = vt_key_var.get().strip() or None

        run_btn.config(state=tk.DISABLED, text="  ⏳  Scanning...  ")
        progress.start(12)
        status_var.set("Scanning...")

        # Switch to log tab
        nb.select(log_tab)

        def task():
            try:
                data  = run_all(modules=selected,
                                scan_path=scan_path_var.get() or None,
                                packet_capture=cap_var.get(),
                                vt_api_key=vt_key)
                status_var.set("Saving report...")
                paths = save_report(data)

                status_var.set(f"✓ Done")
                print(f"\n  ✓ Scan complete!")
                print(f"  HTML   : {paths['html']}")
                print(f"  JSON   : {paths['json']}")
                print(f"  ZIP    : {paths['zip']}\n")

                # Ask to open report
                root.after(500, lambda: _ask_open(paths['html']))

            except Exception as e:
                import traceback
                print(f"\n  [ERROR] {e}")
                traceback.print_exc()
                status_var.set("Error — check log.")
            finally:
                progress.stop()
                run_btn.config(state=tk.NORMAL, text="  ▶  Run Forensics  ")

        threading.Thread(target=task, daemon=True).start()

    def _ask_open(html_path):
        if messagebox.askyesno("GhostTrace", "Scan complete!\n\nOpen HTML report in browser?"):
            import webbrowser
            webbrowser.open(f"file://{os.path.abspath(html_path)}")

    run_btn = tk.Button(btn_row,
                        text="  ▶  Run Forensics  ",
                        font=("Segoe UI",11,"bold"),
                        bg=GREEN, fg=BG, bd=0,
                        padx=12, pady=8,
                        activebackground="#2ea043",
                        activeforeground=BG,
                        cursor="hand2",
                        command=start_scan)
    run_btn.pack(side=tk.LEFT)

    tk.Button(btn_row, text=" RAM Only ",
              font=("Segoe UI",9), bg=BG3, fg=GREEN, bd=0,
              padx=8, pady=7, activebackground=BORDER, cursor="hand2",
              command=lambda: [v.set(m=="ram") for m,v in module_vars.items()] or start_scan()
              ).pack(side=tk.LEFT, padx=(8,0))

    tk.Button(btn_row, text=" Network Only ",
              font=("Segoe UI",9), bg=BG3, fg=ORANGE, bd=0,
              padx=8, pady=7, activebackground=BORDER, cursor="hand2",
              command=lambda: [v.set(m=="network") for m,v in module_vars.items()] or start_scan()
              ).pack(side=tk.LEFT, padx=(4,0))

   #  SETTINGS TAB
    set_inner = tk.Frame(settings_tab, bg=BG2, padx=28, pady=24)
    set_inner.pack(fill=tk.BOTH, expand=True)

    tk.Label(set_inner, text="VIRUSTOTAL API",
             font=("Segoe UI",10,"bold"), fg=GRAY, bg=BG2).pack(anchor="w")
    tk.Frame(set_inner, bg=BORDER, height=1).pack(fill=tk.X, pady=(4,10))

    tk.Label(set_inner,
             text="Get a free API key at virustotal.com/gui/join-community\n"
                  "Free tier: 4 requests/minute. Only suspicious files are checked.",
             font=("Segoe UI",9), fg=GRAY, bg=BG2, justify=tk.LEFT).pack(anchor="w")

    vt_frame = tk.Frame(set_inner, bg=BG2, pady=10)
    vt_frame.pack(fill=tk.X)
    tk.Label(vt_frame, text="API Key:",
             font=("Segoe UI",10), fg=WHITE, bg=BG2, width=10).pack(side=tk.LEFT)
    vt_key_var = tk.StringVar()
    tk.Entry(vt_frame, textvariable=vt_key_var, font=("Consolas",10),
             bg=BG3, fg=GREEN, insertbackground=GREEN,
             relief=tk.FLAT, bd=0, width=55, show="•").pack(side=tk.LEFT, ipady=7, ipadx=8)
    tk.Button(vt_frame, text=" Show ",
              font=("Segoe UI",9), bg=BG3, fg=GRAY, bd=0,
              activebackground=BORDER,
              command=lambda: None).pack(side=tk.LEFT, padx=(4,0))

    tk.Frame(set_inner, bg=BORDER, height=1).pack(fill=tk.X, pady=(16,10))
    tk.Label(set_inner, text="OUTPUT DIRECTORY",
             font=("Segoe UI",10,"bold"), fg=GRAY, bg=BG2).pack(anchor="w")

    out_frame = tk.Frame(set_inner, bg=BG2, pady=10)
    out_frame.pack(fill=tk.X)
    tk.Label(out_frame, text="Output:",
             font=("Segoe UI",10), fg=WHITE, bg=BG2, width=10).pack(side=tk.LEFT)
    out_path_var = tk.StringVar(value=os.path.join(os.getcwd(),"output"))
    tk.Entry(out_frame, textvariable=out_path_var, font=("Consolas",10),
             bg=BG3, fg=BLUE, insertbackground=BLUE,
             relief=tk.FLAT, bd=0, width=55).pack(side=tk.LEFT, ipady=7, ipadx=8)
    tk.Button(out_frame, text=" Browse ",
              font=("Segoe UI",9), bg=BG3, fg=GRAY, bd=0,
              activebackground=BORDER, cursor="hand2",
              command=lambda: out_path_var.set(filedialog.askdirectory() or out_path_var.get())
              ).pack(side=tk.LEFT, padx=(4,0))

    tk.Frame(set_inner, bg=BORDER, height=1).pack(fill=tk.X, pady=(16,10))
    tk.Label(set_inner, text="ABOUT",
             font=("Segoe UI",10,"bold"), fg=GRAY, bg=BG2).pack(anchor="w")
    tk.Label(set_inner,
             text="GhostTrace  —  Digital Forensics Tool\n"
                  "Modules: RAM · OS · Disk · Network\n"
                  "Features: Threat Scoring · VirusTotal · Timeline · PDF Export · Evidence ZIP\n"
                  "Built with Python · psutil · scapy · tkinter",
             font=("Segoe UI",9), fg=GRAY, bg=BG2,
             justify=tk.LEFT, pady=6).pack(anchor="w")

    #  LOG TAB
    log_outer = tk.Frame(log_tab, bg=BG2, padx=12, pady=10)
    log_outer.pack(fill=tk.BOTH, expand=True)

    log_ctrl = tk.Frame(log_outer, bg=BG2)
    log_ctrl.pack(fill=tk.X, pady=(0,6))
    tk.Label(log_ctrl, text="SCAN OUTPUT",
             font=("Segoe UI",9,"bold"), fg=GRAY, bg=BG2).pack(side=tk.LEFT)
    tk.Button(log_ctrl, text=" Clear ",
              font=("Segoe UI",9), bg=BG3, fg=GRAY, bd=0,
              activebackground=BORDER, cursor="hand2",
              command=lambda: (log_box.config(state=tk.NORMAL),
                               log_box.delete("1.0",tk.END),
                               log_box.config(state=tk.DISABLED))
              ).pack(side=tk.RIGHT)

    log_box = scrolledtext.ScrolledText(
        log_outer, font=("Consolas",10),
        bg="#0d1117", fg=WHITE,
        insertbackground=WHITE, selectbackground=BORDER,
        relief=tk.FLAT, bd=1, state=tk.DISABLED, wrap=tk.WORD)
    log_box.pack(fill=tk.BOTH, expand=True)

    log_box.tag_config("green",  foreground=GREEN)
    log_box.tag_config("red",    foreground=RED)
    log_box.tag_config("yellow", foreground=YELLOW)
    log_box.tag_config("blue",   foreground=BLUE)
    log_box.tag_config("orange", foreground=ORANGE)
    log_box.tag_config("gray",   foreground=GRAY)

    class LogStream:
        def __init__(self, w):
            self.w = w
        def write(self, msg):
            self.w.config(state=tk.NORMAL)
            tag = "gray"
            if "[+]" in msg:     tag = "green"
            elif "[!]" in msg:   tag = "yellow"
            elif "[*]" in msg:   tag = "blue"
            elif "[VT]" in msg:  tag = "orange"
            elif "ERROR" in msg or "Error" in msg: tag = "red"
            elif "✓" in msg:     tag = "green"
            elif "====" in msg:  tag = "blue"
            self.w.insert(tk.END, msg, tag)
            self.w.see(tk.END)
            self.w.config(state=tk.DISABLED)
            self.w.update_idletasks()
        def flush(self):
            pass

    sys.stdout = LogStream(log_box)

    # Welcome
    log_box.config(state=tk.NORMAL)
    log_box.insert(tk.END, "  👻 GhostTrace — Ready\n", "green")
    log_box.insert(tk.END, "  Select modules in the Scan tab and click Run Forensics.\n", "gray")
    log_box.insert(tk.END, "  Add VirusTotal API key in Settings for hash checking.\n\n", "gray")
    log_box.config(state=tk.DISABLED)

    root.mainloop()
    sys.stdout = sys.__stdout__


#  ENTRY

def main():
    parser = argparse.ArgumentParser(
        prog="GhostTrace",
        description="Digital Forensics Tool — Final Version",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --gui
  python main.py --all
  python main.py --modules ram network
  python main.py --modules disk --scan-path C:\\Users\\Imran
  python main.py --all --vt-key YOUR_VIRUSTOTAL_KEY
        """)
    parser.add_argument("--gui",      action="store_true")
    parser.add_argument("--all",      action="store_true")
    parser.add_argument("--modules",  nargs="+", choices=["ram","os","disk","network"])
    parser.add_argument("--scan-path",type=str, default=None)
    parser.add_argument("--capture",  action="store_true")
    parser.add_argument("--interface",type=str, default=None)
    parser.add_argument("--output",   type=str, default="output")
    parser.add_argument("--vt-key",   type=str, default=None,
                        help="VirusTotal API key for hash checking")

    args = parser.parse_args()

    if args.gui or (not args.all and not args.modules):
        run_gui()
    else:
        run_cli(args)


if __name__ == "__main__":
    main()
