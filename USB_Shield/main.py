import customtkinter as ctk
import threading
import os
import queue
import time
import sys
import sqlite3
from tkinter import filedialog, messagebox
from datetime import datetime, timedelta
from PIL import Image

from database import init_db, get_recent_logs, get_threats, get_usb_devices, get_scan_history
from usb_monitor import USBMonitor
from scanner import Scanner
from quarantine import QuarantineManager
from logger import log_to_db

def resource_path(relative_path):
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)

# --- COLOR PALETTES ---
DARK_COLORS = {
    "bg_main": "#0a0f1e",
    "bg_sidebar": "#0d1321",
    "bg_card": "#111827",
    "bg_card_alt": "#1a2332",
    "bg_hover": "#1e293b",
    "border": "#1e293b",
    "border_light": "#2d3748",
    "text_primary": "#f1f5f9",
    "text_secondary": "#94a3b8",
    "text_muted": "#64748b",
    "accent_blue": "#2563eb",
    "accent_blue_light": "#3b82f6",
    "success": "#10b981",
    "success_bg": "#064e3b",
    "danger": "#ef4444",
    "danger_bg": "#7f1d1d",
    "warning": "#f59e0b",
    "warning_bg": "#78350f",
    "purple": "#8b5cf6",
    "purple_bg": "#4c1d95",
    "cyan": "#06b6d4",
    "sidebar_active": "#1e3a5f",
    "sidebar_text": "#cbd5e1",
    "notification_bg": "#1e3a5f",
    "notification_text": "#ffffff",
}

LIGHT_COLORS = {
    "bg_main": "#f8fafc",
    "bg_sidebar": "#ffffff",
    "bg_card": "#ffffff",
    "bg_card_alt": "#f1f5f9",
    "bg_hover": "#e2e8f0",
    "border": "#e2e8f0",
    "border_light": "#cbd5e1",
    "text_primary": "#0f172a",
    "text_secondary": "#475569",
    "text_muted": "#94a3b8",
    "accent_blue": "#2563eb",
    "accent_blue_light": "#3b82f6",
    "success": "#10b981",
    "success_bg": "#d1fae5",
    "danger": "#ef4444",
    "danger_bg": "#fee2e2",
    "warning": "#f59e0b",
    "warning_bg": "#fef3c7",
    "purple": "#8b5cf6",
    "purple_bg": "#ede9fe",
    "cyan": "#06b6d4",
    "sidebar_active": "#dbeafe",
    "sidebar_text": "#334155",
    "notification_bg": "#dbeafe",
    "notification_text": "#1e40af",
}

class USBShieldApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        import ctypes
        myappid = 'custom.usbshield.app.1.0'
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(myappid)

        self.title("USB Shield - Cybersecurity Monitor")
        self.geometry("1440x850")
        self.minsize(1200, 700)
        
        icon_path = resource_path(os.path.join("assets", "logo.ico"))
        if os.path.exists(icon_path):
            self.iconbitmap(default=icon_path)
            self.iconbitmap(icon_path)

        self.current_mode = "Dark"
        ctk.set_appearance_mode(self.current_mode)
        self.COLORS = DARK_COLORS
        self.configure(fg_color=self.COLORS["bg_main"])

        init_db()
        self.quarantine_mgr = QuarantineManager()
        self.event_queue = queue.Queue()
        
        self.active_usb_count = 0
        self.scan_count = 0
        self.threat_count = 0
        self.quarantine_count = len(self.quarantine_mgr.get_quarantined_files())
        self.current_page = "dashboard"
        self.usb_monitor = None
        self.notification_label = None

        self._build_ui()
        self._start_background_services()
        self._process_queue()
        self._refresh_all_data()

    def toggle_theme(self):
        if self.current_mode == "Dark":
            self.current_mode = "Light"
            ctk.set_appearance_mode("Light")
            self.COLORS = LIGHT_COLORS
        else:
            self.current_mode = "Dark"
            ctk.set_appearance_mode("Dark")
            self.COLORS = DARK_COLORS
            
        self.configure(fg_color=self.COLORS["bg_main"])
        
        for widget in self.winfo_children():
            widget.destroy()
            
        self._build_ui()
        self._create_pages()
        self._show_page(self.current_page)
        self._refresh_all_data()
        
        icon_path = resource_path(os.path.join("assets", "logo.ico"))
        if os.path.exists(icon_path):
            self.iconbitmap(default=icon_path)
            self.iconbitmap(icon_path)

    def show_notification(self, message, duration=4000):
        if self.notification_label:
            try:
                self.notification_label.destroy()
            except:
                pass
        
        self.notification_label = ctk.CTkLabel(
            self.content_frame,
            text=message,
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=self.COLORS["notification_text"],
            fg_color=self.COLORS["notification_bg"],
            corner_radius=8,
            height=40
        )
        self.notification_label.grid(row=0, column=0, sticky="ew", padx=30, pady=(0, 10))
        self.notification_label.lift()
        
        self.after(duration, self._hide_notification)

    def _hide_notification(self):
        if self.notification_label:
            try:
                self.notification_label.destroy()
                self.notification_label = None
            except:
                pass

    def _build_ui(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.sidebar = ctk.CTkFrame(self, width=260, corner_radius=0, 
                                    fg_color=self.COLORS["bg_sidebar"], border_width=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_rowconfigure(10, weight=1)

        logo_frame = ctk.CTkFrame(self.sidebar, fg_color="transparent", corner_radius=0, border_width=0)
        logo_frame.grid(row=0, column=0, padx=20, pady=(20, 10), sticky="ew")
        
        try:
            sidebar_logo_path = resource_path(os.path.join("assets", "sidebar_logo.png"))
            if os.path.exists(sidebar_logo_path):
                self.sidebar_logo_image = Image.open(sidebar_logo_path)
                self.sidebar_logo = ctk.CTkImage(
                    light_image=self.sidebar_logo_image,
                    dark_image=self.sidebar_logo_image,
                    size=(100, 100)
                )
                logo_icon = ctk.CTkLabel(logo_frame, image=self.sidebar_logo, text="")
                logo_icon.pack(pady=(10, 10))
            else:
                ctk.CTkLabel(logo_frame, text="🛡️", font=ctk.CTkFont(size=72)).pack(pady=(10, 10))
        except Exception as e:
            print(f"Error loading logo: {e}")
            ctk.CTkLabel(logo_frame, text="🛡️", font=ctk.CTkFont(size=72)).pack(pady=(10, 10))

        name_frame = ctk.CTkFrame(self.sidebar, fg_color="transparent", corner_radius=0, border_width=0)
        name_frame.grid(row=1, column=0, pady=(0, 2), sticky="ew", padx=20)
        
        shield_color = "#01173A" if self.current_mode == "Light" else "#ffffff"
        
        ctk.CTkLabel(name_frame, text="USB ", font=ctk.CTkFont(size=20, weight="bold"), text_color="#167DFF").pack(side="left")
        ctk.CTkLabel(name_frame, text="Shield", font=ctk.CTkFont(size=20, weight="bold"), text_color=shield_color).pack(side="left")
        
        ctk.CTkLabel(self.sidebar, text="Cybersecurity Monitor", 
                     font=ctk.CTkFont(size=12), 
                     text_color=self.COLORS["text_muted"]).grid(row=2, column=0, pady=(0, 20), sticky="ew", padx=20)

        ctk.CTkLabel(self.sidebar, text="MAIN MENU", 
                     font=ctk.CTkFont(size=11, weight="bold"), 
                     text_color=self.COLORS["text_muted"]).grid(row=3, column=0, padx=20, pady=(0, 10), sticky="w")

        nav_items = [
            ("🏠 Dashboard", self._show_dashboard, "dashboard"),
            ("⚠️ Threats", self._show_threats, "threats"),
            ("🔌 Active Device", self._show_devices, "devices"),
            ("📄 Scan History", self._show_scans, "scans"),
            ("📦 Quarantine", self._show_quarantine, "quarantine"),
        ]

        self.nav_buttons = {}
        for i, (text, cmd, page) in enumerate(nav_items):
            btn = ctk.CTkButton(self.sidebar, text=text, command=cmd, anchor="w", height=44,
                                fg_color="transparent" if page != "dashboard" else self.COLORS["sidebar_active"], 
                                text_color=self.COLORS["text_primary"] if page == "dashboard" else self.COLORS["sidebar_text"], 
                                hover_color=self.COLORS["bg_hover"],
                                font=ctk.CTkFont(size=14),
                                corner_radius=8)
            btn.grid(row=i+4, column=0, padx=12, pady=2, sticky="ew")
            self.nav_buttons[page] = btn

        logs_btn = ctk.CTkButton(self.sidebar, text="📋 Logs", command=self._show_logs, anchor="w", height=44,
                                 fg_color="transparent", text_color=self.COLORS["sidebar_text"],
                                 hover_color=self.COLORS["bg_hover"],
                                 font=ctk.CTkFont(size=14), corner_radius=8)
        logs_btn.grid(row=10, column=0, padx=12, pady=2, sticky="ew")
        self.nav_buttons["logs"] = logs_btn

        about_btn = ctk.CTkButton(self.sidebar, text="ℹ️ About", command=self._show_about, anchor="w", height=44,
                                  fg_color="transparent", text_color=self.COLORS["sidebar_text"],
                                  hover_color=self.COLORS["bg_hover"],
                                  font=ctk.CTkFont(size=14), corner_radius=8)
        about_btn.grid(row=11, column=0, padx=12, pady=(2, 20), sticky="ew")
        self.nav_buttons["about"] = about_btn

        self.main_frame = ctk.CTkFrame(self, corner_radius=0, fg_color=self.COLORS["bg_main"], border_width=0)
        self.main_frame.grid(row=0, column=1, sticky="nsew")
        self.main_frame.grid_columnconfigure(0, weight=1)
        self.main_frame.grid_rowconfigure(1, weight=1)

        self.top_bar = ctk.CTkFrame(self.main_frame, height=70, fg_color=self.COLORS["bg_main"], corner_radius=0, border_width=0)
        self.top_bar.grid(row=0, column=0, sticky="ew", padx=30, pady=(20, 10))
        self.top_bar.grid_columnconfigure(1, weight=1)

        self.page_title = ctk.CTkLabel(self.top_bar, text="Dashboard", 
                                        font=ctk.CTkFont(size=26, weight="bold"),
                                        text_color=self.COLORS["text_primary"], anchor="w")
        self.page_title.grid(row=0, column=0, padx=0, pady=0, sticky="w")

        self.page_subtitle = ctk.CTkLabel(self.top_bar, text="System security overview and status", 
                                          font=ctk.CTkFont(size=13),
                                          text_color=self.COLORS["text_muted"], anchor="w")
        self.page_subtitle.grid(row=1, column=0, padx=0, pady=(2, 0), sticky="w")

        status_frame = ctk.CTkFrame(self.top_bar, fg_color=self.COLORS["success_bg"], corner_radius=10, border_width=0, height=36)
        status_frame.grid(row=0, column=1, rowspan=2, padx=20, pady=0, sticky="e")
        
        ctk.CTkLabel(status_frame, text="✓", font=ctk.CTkFont(size=14, weight="bold"),
                     text_color=self.COLORS["success"]).pack(side="left", padx=(12, 8))
        ctk.CTkLabel(status_frame, text="System Protected", 
                     font=ctk.CTkFont(size=13, weight="bold"),
                     text_color=self.COLORS["success"]).pack(side="left", padx=(0, 12))

        theme_icon = "☀️" if self.current_mode == "Dark" else "🌙"
        theme_text = "Light" if self.current_mode == "Dark" else "Dark"
        
        self.theme_btn = ctk.CTkButton(self.top_bar, text=f"{theme_icon} {theme_text}", 
                                       command=self.toggle_theme,
                                       fg_color=self.COLORS["bg_card"], 
                                       hover_color=self.COLORS["bg_hover"],
                                       text_color=self.COLORS["text_primary"],
                                       border_width=1, border_color=self.COLORS["border"],
                                       width=100, height=36, corner_radius=10,
                                       font=ctk.CTkFont(size=13, weight="bold"))
        self.theme_btn.grid(row=0, column=2, rowspan=2, padx=20, pady=0, sticky="e")

        now = datetime.now()
        time_label = ctk.CTkLabel(self.top_bar, 
                                  text=f"{now.strftime('%I:%M %p')}\n{now.strftime('%B %d, %Y')}",
                                  font=ctk.CTkFont(size=12), 
                                  text_color=self.COLORS["text_secondary"],
                                  justify="right")
        time_label.grid(row=0, column=3, rowspan=2, padx=10, pady=0, sticky="e")

        avatar_frame = ctk.CTkFrame(self.top_bar, fg_color=self.COLORS["bg_card"], corner_radius=10, border_width=1, border_color=self.COLORS["border"], width=40, height=40)
        avatar_frame.grid(row=0, column=4, rowspan=2, padx=(0, 0), pady=0, sticky="e")
        ctk.CTkLabel(avatar_frame, text="👤", font=ctk.CTkFont(size=18),
                     text_color=self.COLORS["text_secondary"]).pack(padx=0, pady=0)

        self.content_frame = ctk.CTkFrame(self.main_frame, fg_color=self.COLORS["bg_main"], corner_radius=0, border_width=0)
        self.content_frame.grid(row=1, column=0, sticky="nsew", padx=30, pady=(0, 20))
        self.content_frame.grid_columnconfigure(0, weight=1)
        self.content_frame.grid_rowconfigure(0, weight=1)

        self.pages = {}
        self._create_pages()
        self._show_dashboard()

    def _create_pages(self):
        self.pages["dashboard"] = self._build_dashboard_page()
        self.pages["devices"] = self._build_devices_page()
        self.pages["scans"] = self._build_scans_page()
        self.pages["threats"] = self._build_threats_page()
        self.pages["quarantine"] = self._build_quarantine_page()
        self.pages["logs"] = self._build_logs_page()
        self.pages["about"] = self._build_about_page()

    def _set_active_nav(self, page_name):
        for page, btn in self.nav_buttons.items():
            if page == page_name:
                btn.configure(fg_color=self.COLORS["sidebar_active"], text_color=self.COLORS["text_primary"])
            else:
                btn.configure(fg_color="transparent", text_color=self.COLORS["sidebar_text"])

    def _build_dashboard_page(self):
        frame = ctk.CTkScrollableFrame(self.content_frame, fg_color=self.COLORS["bg_main"], corner_radius=0, border_width=0)
        frame.grid_columnconfigure((0, 1), weight=1)

        stats_frame = ctk.CTkFrame(frame, fg_color="transparent", corner_radius=0, border_width=0)
        stats_frame.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 20))
        stats_frame.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.stat_threats_card = self._create_modern_stat_card(stats_frame, "danger", "Threats Detected", "0", "No threats detected", 0)
        self.stat_devices_card = self._create_modern_stat_card(stats_frame, "success", "Active Device", "0", "Currently connected", 1)
        self.stat_scans_card = self._create_modern_stat_card(stats_frame, "accent_blue", "Scan History", "0", "Total scans performed", 2)
        self.stat_quarantine_card = self._create_modern_stat_card(stats_frame, "purple", "Quarantine", "0", "Items in quarantine", 3)

        middle_frame = ctk.CTkFrame(frame, fg_color="transparent", corner_radius=0, border_width=0)
        middle_frame.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=(0, 20))
        middle_frame.grid_columnconfigure((0, 1), weight=1)
        frame.grid_rowconfigure(1, weight=1)

        threats_card = self._create_section_card(middle_frame, "Threats", "View all", self._show_threats, 0, 0)
        self.dashboard_threats_frame = ctk.CTkFrame(threats_card, fg_color="transparent", corner_radius=0, border_width=0)
        self.dashboard_threats_frame.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        self._update_dashboard_threats()

        device_card = self._create_section_card(middle_frame, "Active Device", "View all", self._show_devices, 1, 0)
        self.dashboard_device_frame = ctk.CTkFrame(device_card, fg_color="transparent", corner_radius=0, border_width=0)
        self.dashboard_device_frame.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        self._update_dashboard_device()

        bottom_frame = ctk.CTkFrame(frame, fg_color="transparent", corner_radius=0, border_width=0)
        bottom_frame.grid(row=2, column=0, columnspan=2, sticky="nsew")
        bottom_frame.grid_columnconfigure((0, 1), weight=1)
        frame.grid_rowconfigure(2, weight=1)

        scans_card = self._create_section_card(bottom_frame, "Scan History", "View all", self._show_scans, 0, 0)
        self.dashboard_scans_frame = ctk.CTkFrame(scans_card, fg_color="transparent", corner_radius=0, border_width=0)
        self.dashboard_scans_frame.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        self._update_dashboard_scans()

        quarantine_card = self._create_section_card(bottom_frame, "Quarantine", "View all", self._show_quarantine, 1, 0)
        self.dashboard_quarantine_frame = ctk.CTkFrame(quarantine_card, fg_color="transparent", corner_radius=0, border_width=0)
        self.dashboard_quarantine_frame.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        self._update_dashboard_quarantine()

        return frame

    def _create_modern_stat_card(self, parent, color_key, title, value, subtitle, col):
        card = ctk.CTkFrame(parent, fg_color=self.COLORS["bg_card"], corner_radius=12, border_width=1, border_color=self.COLORS["border"])
        card.grid(row=0, column=col, padx=10, pady=0, sticky="nsew")
        
        top_frame = ctk.CTkFrame(card, fg_color="transparent", corner_radius=0, border_width=0)
        top_frame.pack(fill="x", padx=20, pady=(20, 0))
        
        icon_colors = {
            "danger": (self.COLORS["danger_bg"], self.COLORS["danger"]),
            "success": (self.COLORS["success_bg"], self.COLORS["success"]),
            "accent_blue": ("#1e3a5f" if self.current_mode == "Dark" else "#dbeafe", self.COLORS["accent_blue_light"]),
            "purple": (self.COLORS["purple_bg"], self.COLORS["purple"]),
        }
        bg_color, icon_color = icon_colors.get(color_key, (self.COLORS["bg_card_alt"], self.COLORS["text_muted"]))
        
        icon_frame = ctk.CTkFrame(top_frame, fg_color=bg_color, corner_radius=10, border_width=0, width=48, height=48)
        icon_frame.pack(side="left", padx=(0, 12))
        icon_frame.pack_propagate(False)
        
        icons = {"danger": "⚠️", "success": "🔌", "accent_blue": "📄", "purple": "📦"}
        ctk.CTkLabel(icon_frame, text=icons.get(color_key, "•"), font=ctk.CTkFont(size=20), text_color=icon_color).pack(expand=True)
        
        ctk.CTkLabel(top_frame, text=title, font=ctk.CTkFont(size=14, weight="bold"),
                     text_color=self.COLORS["text_primary"]).pack(side="left")
        
        val_label = ctk.CTkLabel(card, text=value, font=ctk.CTkFont(size=36, weight="bold"), text_color=icon_color)
        val_label.pack(pady=(8, 4))
        
        ctk.CTkLabel(card, text=subtitle, font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"]).pack(pady=(0, 20))
        
        return val_label

    def _create_section_card(self, parent, title, action_text, action_cmd, col, row):
        card = ctk.CTkFrame(parent, fg_color=self.COLORS["bg_card"], corner_radius=12, border_width=1, border_color=self.COLORS["border"])
        card.grid(row=row, column=col, padx=10, pady=0, sticky="nsew")
        
        header = ctk.CTkFrame(card, fg_color="transparent", corner_radius=0, border_width=0)
        header.pack(fill="x", padx=20, pady=(20, 16))
        
        ctk.CTkLabel(header, text=title, font=ctk.CTkFont(size=18, weight="bold"),
                     text_color=self.COLORS["text_primary"]).pack(side="left")
        
        action_btn = ctk.CTkButton(header, text=action_text, command=action_cmd,
                                   fg_color=self.COLORS["accent_blue"], 
                                   hover_color=self.COLORS["accent_blue_light"],
                                   text_color="#ffffff",
                                   font=ctk.CTkFont(size=13, weight="bold"),
                                   width=90, height=32, corner_radius=8)
        action_btn.pack(side="right")
        
        return card

    def _build_devices_page(self):
        frame = ctk.CTkFrame(self.content_frame, fg_color="transparent", corner_radius=0, border_width=0)
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(0, weight=1)
        self.devices_container = ctk.CTkFrame(frame, fg_color=self.COLORS["bg_card"], corner_radius=12, border_width=1, border_color=self.COLORS["border"])
        self.devices_container.grid(row=0, column=0, sticky="nsew")
        self.devices_container.grid_columnconfigure(0, weight=1)
        self.devices_container.grid_rowconfigure(0, weight=1)
        self.devices_scroll = ctk.CTkScrollableFrame(self.devices_container, fg_color="transparent", corner_radius=0, border_width=0)
        self.devices_scroll.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        return frame

    def _build_scans_page(self):
        frame = ctk.CTkFrame(self.content_frame, fg_color="transparent", corner_radius=0, border_width=0)
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(1, weight=1)
        
        # Added Header with Clear History button
        header = ctk.CTkFrame(frame, fg_color="transparent", corner_radius=0, border_width=0)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        clear_btn = ctk.CTkButton(header, text="Clear History", command=self._clear_scans,
                                  fg_color=self.COLORS["danger"], hover_color="#dc2626",
                                  width=120, height=34, corner_radius=8,
                                  font=ctk.CTkFont(size=13, weight="bold"))
        clear_btn.pack(side="right")

        self.scans_container = ctk.CTkFrame(frame, fg_color=self.COLORS["bg_card"], corner_radius=12, border_width=1, border_color=self.COLORS["border"])
        self.scans_container.grid(row=1, column=0, sticky="nsew")
        self.scans_container.grid_columnconfigure(0, weight=1)
        self.scans_container.grid_rowconfigure(0, weight=1)
        self.scans_scroll = ctk.CTkScrollableFrame(self.scans_container, fg_color="transparent", corner_radius=0, border_width=0)
        self.scans_scroll.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        return frame

    def _build_threats_page(self):
        frame = ctk.CTkFrame(self.content_frame, fg_color="transparent", corner_radius=0, border_width=0)
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(0, weight=1)
        self.threats_container = ctk.CTkFrame(frame, fg_color=self.COLORS["bg_card"], corner_radius=12, border_width=1, border_color=self.COLORS["border"])
        self.threats_container.grid(row=0, column=0, sticky="nsew")
        self.threats_container.grid_columnconfigure(0, weight=1)
        self.threats_container.grid_rowconfigure(0, weight=1)
        self.threats_scroll = ctk.CTkScrollableFrame(self.threats_container, fg_color="transparent", corner_radius=0, border_width=0)
        self.threats_scroll.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        return frame

    def _build_quarantine_page(self):
        frame = ctk.CTkFrame(self.content_frame, fg_color="transparent", corner_radius=0, border_width=0)
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(0, weight=1)
        self.quarantine_container = ctk.CTkFrame(frame, fg_color=self.COLORS["bg_card"], corner_radius=12, border_width=1, border_color=self.COLORS["border"])
        self.quarantine_container.grid(row=0, column=0, sticky="nsew")
        self.quarantine_container.grid_columnconfigure(0, weight=1)
        self.quarantine_container.grid_rowconfigure(0, weight=1)
        self.quarantine_scroll = ctk.CTkScrollableFrame(self.quarantine_container, fg_color="transparent", corner_radius=0, border_width=0)
        self.quarantine_scroll.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        return frame

    def _build_logs_page(self):
        frame = ctk.CTkFrame(self.content_frame, fg_color="transparent", corner_radius=0, border_width=0)
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(1, weight=1)
        header = ctk.CTkFrame(frame, fg_color="transparent", corner_radius=0, border_width=0)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 16))
        clear_btn = ctk.CTkButton(header, text="Clear Logs", command=self._clear_logs,
                                  fg_color=self.COLORS["danger"], hover_color="#dc2626",
                                  width=110, height=34, corner_radius=8,
                                  font=ctk.CTkFont(size=13, weight="bold"))
        clear_btn.pack(side="right")
        self.logs_container = ctk.CTkFrame(frame, fg_color=self.COLORS["bg_card"], corner_radius=12, border_width=1, border_color=self.COLORS["border"])
        self.logs_container.grid(row=1, column=0, sticky="nsew")
        self.logs_container.grid_columnconfigure(0, weight=1)
        self.logs_container.grid_rowconfigure(0, weight=1)
        self.logs_scroll = ctk.CTkScrollableFrame(self.logs_container, fg_color="transparent", corner_radius=0, border_width=0)
        self.logs_scroll.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        self._update_logs_page()
        return frame

    def _build_about_page(self):
        frame = ctk.CTkFrame(self.content_frame, fg_color="transparent", corner_radius=0, border_width=0)
        frame.grid_columnconfigure(0, weight=1)
        frame.grid_rowconfigure(0, weight=1)
        about_card = ctk.CTkFrame(frame, fg_color=self.COLORS["bg_card"], corner_radius=12, border_width=1, border_color=self.COLORS["border"])
        about_card.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        
        title_frame = ctk.CTkFrame(about_card, fg_color="transparent", corner_radius=0, border_width=0)
        title_frame.pack(fill="x", padx=48, pady=(40, 20))
        
        try:
            logo_path = resource_path(os.path.join("assets", "sidebar_logo.png"))
            if os.path.exists(logo_path):
                logo_img = ctk.CTkImage(Image.open(logo_path), size=(80, 80))
                ctk.CTkLabel(title_frame, image=logo_img, text="").pack(side="left", padx=(0, 20))
        except:
            ctk.CTkLabel(title_frame, text="🛡️", font=ctk.CTkFont(size=64)).pack(side="left", padx=(0, 20))
        
        title_text = ctk.CTkFrame(title_frame, fg_color="transparent", corner_radius=0, border_width=0)
        title_text.pack(side="left")
        
        shield_color = "#01173A" if self.current_mode == "Light" else "#ffffff"
        ctk.CTkLabel(title_text, text="USB ", font=ctk.CTkFont(size=32, weight="bold"), text_color="#167DFF").pack(side="left")
        ctk.CTkLabel(title_text, text="Shield", font=ctk.CTkFont(size=32, weight="bold"), text_color=shield_color).pack(side="left")
        ctk.CTkLabel(title_text, text="USB Activity Monitor + Antivirus", font=ctk.CTkFont(size=14), text_color=self.COLORS["text_muted"]).pack(anchor="w")

        desc_frame = ctk.CTkFrame(about_card, fg_color="transparent", corner_radius=0, border_width=0)
        desc_frame.pack(fill="x", padx=48, pady=20)
        ctk.CTkLabel(desc_frame, text="USB Shield is a comprehensive cybersecurity solution designed to protect your computer from USB-borne threats. It provides real-time monitoring, automatic virus scanning, and intelligent quarantine management for all connected USB devices.", font=ctk.CTkFont(size=13), text_color=self.COLORS["text_secondary"], justify="left", wraplength=900).pack(anchor="w")

        info_frame = ctk.CTkFrame(about_card, fg_color=self.COLORS["bg_card_alt"], corner_radius=10, border_width=1, border_color=self.COLORS["border"])
        info_frame.pack(fill="x", padx=48, pady=20)
        
        for label, value in [("Version:", "1.0.0"), ("Build Date:", "2026"), ("Antivirus Engine:", "ClamAV"), ("Platform:", "Windows 10/11"), ("Status:", "Active")]:
            row = ctk.CTkFrame(info_frame, fg_color="transparent", corner_radius=0, border_width=0)
            row.pack(fill="x", pady=6, padx=20)
            ctk.CTkLabel(row, text=label, font=ctk.CTkFont(size=13, weight="bold"), text_color=self.COLORS["text_muted"], width=160).pack(side="left")
            ctk.CTkLabel(row, text=value, font=ctk.CTkFont(size=13), text_color=self.COLORS["text_primary"]).pack(side="left")

        features_frame = ctk.CTkFrame(about_card, fg_color="transparent", corner_radius=0, border_width=0)
        features_frame.pack(fill="x", padx=48, pady=20)
        ctk.CTkLabel(features_frame, text="Key Features", font=ctk.CTkFont(size=17, weight="bold"), text_color=self.COLORS["text_primary"]).pack(anchor="w", pady=(0, 14))
        
        for feature in ["🔌 Real-time USB device monitoring and detection", "🛡️ Automatic virus scanning with ClamAV engine", "📦 Intelligent quarantine management system", "📊 Detailed scan history and threat reporting", "⚡ Fast, lightweight, and efficient performance"]:
            feat_row = ctk.CTkFrame(features_frame, fg_color=self.COLORS["bg_card_alt"], corner_radius=8, border_width=1, border_color=self.COLORS["border"])
            feat_row.pack(fill="x", pady=4)
            ctk.CTkLabel(feat_row, text=feature, font=ctk.CTkFont(size=13), text_color=self.COLORS["text_primary"]).pack(padx=16, pady=10, anchor="w")

        ctk.CTkLabel(about_card, text="© 2026 USB Shield. All rights reserved.\nDeveloped for cybersecurity protection.", font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], justify="center").pack(pady=(24, 40))
        return frame

    def _show_page(self, page_name):
        self.current_page = page_name
        for widget in self.content_frame.winfo_children():
            widget.grid_remove()
        self.pages[page_name].grid(row=0, column=0, sticky="nsew")
        
        titles = {
            "dashboard": ("Dashboard", "System security overview and status"),
            "devices": ("Active Devices", "Manage connected USB devices"),
            "scans": ("Scan History", "View all performed scans"),
            "threats": ("Detected Threats", "Review detected security threats"),
            "quarantine": ("Quarantine Management", "Manage quarantined files"),
            "logs": ("System Logs", "View system activity logs"),
            "about": ("About", "About USB Shield application")
        }
        title, subtitle = titles.get(page_name, ("Dashboard", ""))
        self.page_title.configure(text=title)
        self.page_subtitle.configure(text=subtitle)
        
        self._set_active_nav(page_name)
        
        if page_name == "logs":
            self._update_logs_page()
        elif page_name != "about":
            self._refresh_all_data()

    def _show_dashboard(self): self._show_page("dashboard")
    def _show_devices(self): self._show_page("devices")
    def _show_scans(self): self._show_page("scans")
    def _show_threats(self): self._show_page("threats")
    def _show_quarantine(self): self._show_page("quarantine")
    def _show_logs(self): self._show_page("logs")
    def _show_about(self): self._show_page("about")

    def _start_background_services(self):
        self.usb_monitor = USBMonitor(
            on_connect_callback=self._on_usb_connect,
            on_disconnect_callback=self._on_usb_disconnect
        )
        self.usb_monitor.start()
        
        self.scanner = Scanner(
            on_threat_callback=lambda f, t: self.event_queue.put(("THREAT", f, t)),
            on_scan_complete_callback=lambda sc, th, details: self.event_queue.put(("SCAN_DONE", sc, th, details))
        )

    def _on_usb_connect(self, name, letter, capacity):
        self.event_queue.put(("USB_CONNECT", name, letter, capacity))

    def _on_usb_disconnect(self, name, letter):
        self.event_queue.put(("USB_DISCONNECT", name, letter))

    def _process_queue(self):
        try:
            while True:
                event = self.event_queue.get_nowait()
                self._handle_event(event)
        except queue.Empty:
            pass
        finally:
            self.after(100, self._process_queue)

    def _handle_event(self, event):
        event_type = event[0]
        if event_type == "USB_CONNECT":
            _, name, letter, cap = event
            self.active_usb_count += 1
            log_to_db("INFO", f"USB Connected: {name} at {letter}")
            
            self.show_notification(f"🔌 USB Device Connected: {name} - Starting scan...")
            
            self._refresh_all_data()
            
            def delayed_scan():
                time.sleep(2)
                self.show_notification("🔍 Scan in progress... Please wait.")
                self.scanner.scan_drive(letter)
            threading.Thread(target=delayed_scan, daemon=True).start()
            
        elif event_type == "USB_DISCONNECT":
            _, name, letter = event
            self.active_usb_count = max(0, self.active_usb_count - 1)
            log_to_db("INFO", f"USB Disconnected: {name} from {letter}")
            self.show_notification(f"🔌 USB Device Disconnected: {name}")
            self._refresh_all_data()
            
        elif event_type == "THREAT":
            _, file, threat = event
            self.threat_count += 1
            self.show_notification(f"⚠️ Threat Detected: {threat}")
            threading.Thread(target=self.quarantine_mgr.quarantine_file, args=(file,), daemon=True).start()
            
        elif event_type == "SCAN_DONE":
            _, scanned, threats, details = event
            self.scan_count += 1
            
            if threats > 0:
                self.show_notification(f"✅ Scan completed - {threats} threat(s) found and quarantined!")
            else:
                self.show_notification(f"✅ Scan completed - No threats found. Your system is clean!")
            
            self._refresh_all_data()

    def _refresh_all_data(self):
        threats = get_threats()
        self.threat_count = len(threats)
        if hasattr(self, 'stat_threats_card'):
            self.stat_threats_card.configure(text=str(self.threat_count))
        
        devices = get_usb_devices()
        active_devices = [d for d in devices if d[4] == "Connected"]
        self.active_usb_count = len(active_devices)
        if hasattr(self, 'stat_devices_card'):
            self.stat_devices_card.configure(text=str(self.active_usb_count))
        
        scans = get_scan_history()
        self.scan_count = len(scans)
        if hasattr(self, 'stat_scans_card'):
            self.stat_scans_card.configure(text=str(self.scan_count))
        
        quarantine_files = self.quarantine_mgr.get_quarantined_files()
        self.quarantine_count = len(quarantine_files)
        if hasattr(self, 'stat_quarantine_card'):
            self.stat_quarantine_card.configure(text=str(self.quarantine_count))
        
        if "dashboard" in self.pages:
            self._update_dashboard_threats()
            self._update_dashboard_device()
            self._update_dashboard_scans()
            self._update_dashboard_quarantine()
        
        if "devices" in self.pages: self._update_devices_page(devices)
        if "scans" in self.pages: self._update_scans_page(scans)
        if "threats" in self.pages: self._update_threats_page(threats)
        if "quarantine" in self.pages: self._update_quarantine_page(quarantine_files)

    def _update_dashboard_threats(self):
        for widget in self.dashboard_threats_frame.winfo_children(): widget.destroy()
        threats = get_threats()[:3]
        if not threats:
            shield_frame = ctk.CTkFrame(self.dashboard_threats_frame, fg_color="transparent", corner_radius=0, border_width=0)
            shield_frame.pack(expand=True, fill="both", pady=20)
            shield_circle = ctk.CTkFrame(shield_frame, fg_color=self.COLORS["bg_card_alt"], corner_radius=50, border_width=2, border_color=self.COLORS["border_light"], width=100, height=100)
            shield_circle.pack(pady=(10, 10))
            shield_circle.pack_propagate(False)
            ctk.CTkLabel(shield_circle, text="✓", font=ctk.CTkFont(size=40, weight="bold"), text_color=self.COLORS["success"]).pack(expand=True)
            ctk.CTkLabel(shield_frame, text="No threats detected", font=ctk.CTkFont(size=16, weight="bold"), text_color=self.COLORS["text_primary"]).pack()
            ctk.CTkLabel(shield_frame, text="Your system is clean", font=ctk.CTkFont(size=13), text_color=self.COLORS["success"]).pack(pady=(4, 0))
            return
        
        for t in threats:
            row = ctk.CTkFrame(self.dashboard_threats_frame, fg_color=self.COLORS["bg_card_alt"], corner_radius=10, border_width=1, border_color=self.COLORS["border"])
            row.pack(fill="x", pady=6)
            ctk.CTkLabel(row, text="⚠️", font=ctk.CTkFont(size=18)).pack(side="left", padx=(16, 12))
            ctk.CTkLabel(row, text=t[3][:25], font=ctk.CTkFont(size=13, weight="bold"), text_color=self.COLORS["text_primary"], width=180, anchor="w").pack(side="left")
            severity_color = self.COLORS["danger"] if "Trojan" in t[3] or "Malware" in t[3] else self.COLORS["warning"]
            severity_text = "High" if severity_color == self.COLORS["danger"] else "Medium"
            sev_frame = ctk.CTkFrame(row, fg_color=self.COLORS["danger_bg"] if severity_color == self.COLORS["danger"] else self.COLORS["warning_bg"], corner_radius=6, border_width=0)
            sev_frame.pack(side="left", padx=8)
            ctk.CTkLabel(sev_frame, text=severity_text, font=ctk.CTkFont(size=11, weight="bold"), text_color=severity_color).pack(padx=10, pady=4)
            ctk.CTkLabel(row, text=t[0], font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], width=160, anchor="w").pack(side="left", padx=(12, 16))

    def _update_dashboard_device(self):
        for widget in self.dashboard_device_frame.winfo_children(): widget.destroy()
        devices = get_usb_devices()
        active = [d for d in devices if d[4] == "Connected"]
        if not active:
            empty_frame = ctk.CTkFrame(self.dashboard_device_frame, fg_color="transparent", corner_radius=0, border_width=0)
            empty_frame.pack(expand=True, fill="both", pady=20)
            usb_circle = ctk.CTkFrame(empty_frame, fg_color=self.COLORS["success_bg"], corner_radius=50, border_width=2, border_color=self.COLORS["border_light"], width=100, height=100)
            usb_circle.pack(pady=(10, 10))
            usb_circle.pack_propagate(False)
            # FIXED ICON: Changed from lightbulb to USB plug
            ctk.CTkLabel(usb_circle, text="🔌", font=ctk.CTkFont(size=40), text_color=self.COLORS["success"]).pack(expand=True)
            ctk.CTkLabel(empty_frame, text="No active devices", font=ctk.CTkFont(size=16, weight="bold"), text_color=self.COLORS["text_primary"]).pack()
            ctk.CTkLabel(empty_frame, text="Connect a USB device to begin", font=ctk.CTkFont(size=13), text_color=self.COLORS["text_muted"]).pack(pady=(4, 0))
            return
            
        d = active[0]
        row = ctk.CTkFrame(self.dashboard_device_frame, fg_color=self.COLORS["bg_card_alt"], corner_radius=10, border_width=1, border_color="#1e3a5f" if self.current_mode == "Dark" else self.COLORS["border"])
        row.pack(fill="x", pady=8)
        
        usb_frame = ctk.CTkFrame(row, fg_color=self.COLORS["success_bg"], corner_radius=10, border_width=0, width=50, height=50)
        usb_frame.pack(side="left", padx=(16, 16), pady=12)
        usb_frame.pack_propagate(False)
        ctk.CTkLabel(usb_frame, text="🔌", font=ctk.CTkFont(size=24), text_color=self.COLORS["success"]).pack(expand=True)
        
        info_frame = ctk.CTkFrame(row, fg_color="transparent", corner_radius=0, border_width=0)
        info_frame.pack(side="left", fill="x", expand=True, pady=16)
        ctk.CTkLabel(info_frame, text=d[0], font=ctk.CTkFont(size=15, weight="bold"), text_color=self.COLORS["text_primary"], anchor="w").pack(fill="x")
        ctk.CTkLabel(info_frame, text=f"USB 3.0  •  {d[2]}GB  •  Drive {d[1]}", font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], anchor="w").pack(fill="x")
        
        status_frame = ctk.CTkFrame(row, fg_color=self.COLORS["success_bg"], corner_radius=20, border_width=0)
        status_frame.pack(side="right", padx=(0, 20))
        ctk.CTkLabel(status_frame, text="Connected ●", font=ctk.CTkFont(size=12, weight="bold"), text_color=self.COLORS["success"]).pack(padx=14, pady=8)

    def _update_dashboard_scans(self):
        for widget in self.dashboard_scans_frame.winfo_children(): widget.destroy()
        scans = get_scan_history()
        if not scans:
            ctk.CTkLabel(self.dashboard_scans_frame, text="No scans performed yet", font=ctk.CTkFont(size=14), text_color=self.COLORS["text_muted"]).pack(pady=40)
            return
        
        # CHANGED: Display last 6 scans instead of 3
        for s in scans[:6]:
            row = ctk.CTkFrame(self.dashboard_scans_frame, fg_color=self.COLORS["bg_card_alt"], corner_radius=10, border_width=1, border_color=self.COLORS["border"])
            row.pack(fill="x", pady=4)
            ctk.CTkLabel(row, text="📄", font=ctk.CTkFont(size=18)).pack(side="left", padx=(14, 10))
            ctk.CTkLabel(row, text=f"Drive {s[1]} Scan", font=ctk.CTkFont(size=13, weight="bold"), text_color=self.COLORS["text_primary"], width=140, anchor="w").pack(side="left")
            status_text = "No threats found" if s[4] == "Clean" else f"{s[3]} threats found"
            status_color = self.COLORS["success"] if s[4] == "Clean" else self.COLORS["danger"]
            ctk.CTkLabel(row, text=status_text, font=ctk.CTkFont(size=12, weight="bold"), text_color=status_color, width=140, anchor="w").pack(side="left")
            ctk.CTkLabel(row, text="📅", font=ctk.CTkFont(size=14)).pack(side="left", padx=(10, 6))
            ctk.CTkLabel(row, text=s[0], font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], width=140, anchor="w").pack(side="left")
            ctk.CTkLabel(row, text="›", font=ctk.CTkFont(size=16), text_color=self.COLORS["text_muted"]).pack(side="right", padx=(0, 14))

    def _update_dashboard_quarantine(self):
        for widget in self.dashboard_quarantine_frame.winfo_children(): widget.destroy()
        files = self.quarantine_mgr.get_quarantined_files()[:3]
        if not files:
            box_frame = ctk.CTkFrame(self.dashboard_quarantine_frame, fg_color="transparent", corner_radius=0, border_width=0)
            box_frame.pack(expand=True, fill="both", pady=20)
            box_icon = ctk.CTkFrame(box_frame, fg_color=self.COLORS["purple_bg"], corner_radius=12, border_width=0, width=120, height=100)
            box_icon.pack(pady=(10, 10))
            box_icon.pack_propagate(False)
            ctk.CTkLabel(box_icon, text="📦", font=ctk.CTkFont(size=48), text_color=self.COLORS["purple"]).pack(expand=True)
            ctk.CTkLabel(box_frame, text="Quarantine is empty", font=ctk.CTkFont(size=16, weight="bold"), text_color=self.COLORS["text_primary"]).pack()
            ctk.CTkLabel(box_frame, text="No items have been quarantined", font=ctk.CTkFont(size=13), text_color=self.COLORS["text_muted"]).pack(pady=(4, 0))
            return
        
        for f in files:
            row = ctk.CTkFrame(self.dashboard_quarantine_frame, fg_color=self.COLORS["bg_card_alt"], corner_radius=10, border_width=1, border_color=self.COLORS["border"])
            row.pack(fill="x", pady=6)
            ctk.CTkLabel(row, text="📄", font=ctk.CTkFont(size=18)).pack(side="left", padx=(16, 12))
            ctk.CTkLabel(row, text=f[:35], font=ctk.CTkFont(size=13, weight="bold"), text_color=self.COLORS["text_primary"], width=220, anchor="w").pack(side="left")
            ctk.CTkLabel(row, text="Quarantined", font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], width=120, anchor="w").pack(side="left")
            ctk.CTkLabel(row, text="12 KB", font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], width=60, anchor="e").pack(side="right", padx=(0, 16))

    def _update_devices_page(self, devices):
        for widget in self.devices_scroll.winfo_children(): widget.destroy()
        if not devices:
            ctk.CTkLabel(self.devices_scroll, text="No devices recorded", font=ctk.CTkFont(size=15), text_color=self.COLORS["text_muted"]).pack(pady=48)
            return
        for d in devices:
            card = ctk.CTkFrame(self.devices_scroll, fg_color=self.COLORS["bg_card_alt"], corner_radius=10, border_width=1, border_color=self.COLORS["border"])
            card.pack(fill="x", pady=6)
            row = ctk.CTkFrame(card, fg_color="transparent", corner_radius=0, border_width=0)
            row.pack(fill="x", padx=20, pady=14)
            ctk.CTkLabel(row, text="🔌", font=ctk.CTkFont(size=28), text_color=self.COLORS["success"]).pack(side="left", padx=(0, 16))
            info = ctk.CTkFrame(row, fg_color="transparent", corner_radius=0, border_width=0)
            info.pack(side="left", fill="x", expand=True)
            ctk.CTkLabel(info, text=d[0], font=ctk.CTkFont(size=14, weight="bold"), text_color=self.COLORS["text_primary"], anchor="w").pack(fill="x")
            ctk.CTkLabel(info, text=f"Drive: {d[1]}  •  Size: {d[2]}GB  •  Connected: {d[3]}", font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], anchor="w").pack(fill="x")
            status_color = self.COLORS["success"] if d[4] == "Connected" else self.COLORS["text_muted"]
            status_bg = self.COLORS["success_bg"] if d[4] == "Connected" else self.COLORS["bg_card"]
            status_frame = ctk.CTkFrame(row, fg_color=status_bg, corner_radius=20, border_width=0)
            status_frame.pack(side="right")
            ctk.CTkLabel(status_frame, text=f"{d[4]} ●" if d[4] == "Connected" else d[4], font=ctk.CTkFont(size=12, weight="bold"), text_color=status_color).pack(padx=14, pady=6)

    def _update_scans_page(self, scans):
        for widget in self.scans_scroll.winfo_children(): widget.destroy()
        if not scans:
            ctk.CTkLabel(self.scans_scroll, text="No scans performed yet", font=ctk.CTkFont(size=15), text_color=self.COLORS["text_muted"]).pack(pady=48)
            return
        for s in scans:
            row = ctk.CTkFrame(self.scans_scroll, fg_color=self.COLORS["bg_card_alt"], corner_radius=10, border_width=1, border_color=self.COLORS["border"])
            row.pack(fill="x", pady=6)
            ctk.CTkLabel(row, text="🕐", font=ctk.CTkFont(size=20)).pack(side="left", padx=(16, 14))
            info = ctk.CTkFrame(row, fg_color="transparent", corner_radius=0, border_width=0)
            info.pack(side="left", fill="x", expand=True, pady=12)
            ctk.CTkLabel(info, text=f"Drive {s[1]} Scan", font=ctk.CTkFont(size=14, weight="bold"), text_color=self.COLORS["text_primary"], anchor="w").pack(fill="x")
            ctk.CTkLabel(info, text=f"Files scanned: {s[2]}  •  Threats found: {s[3]}", font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], anchor="w").pack(fill="x")
            status_color = self.COLORS["success"] if s[4] == "Clean" else self.COLORS["danger"]
            status_text = "Clean" if s[4] == "Clean" else "Infected"
            status_frame = ctk.CTkFrame(row, fg_color=self.COLORS["success_bg"] if s[4] == "Clean" else self.COLORS["danger_bg"], corner_radius=20, border_width=0)
            status_frame.pack(side="right", padx=(0, 16))
            ctk.CTkLabel(status_frame, text=status_text, font=ctk.CTkFont(size=12, weight="bold"), text_color=status_color).pack(padx=14, pady=8)
            ctk.CTkLabel(row, text=s[0], font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], width=160, anchor="e").pack(side="right", padx=(0, 12))

    def _update_threats_page(self, threats):
        for widget in self.threats_scroll.winfo_children(): widget.destroy()
        if not threats:
            shield_frame = ctk.CTkFrame(self.threats_scroll, fg_color="transparent", corner_radius=0, border_width=0)
            shield_frame.pack(expand=True, fill="both", pady=40)
            shield_circle = ctk.CTkFrame(shield_frame, fg_color=self.COLORS["bg_card_alt"], corner_radius=50, border_width=2, border_color=self.COLORS["border_light"], width=100, height=100)
            shield_circle.pack(pady=(10, 10))
            shield_circle.pack_propagate(False)
            ctk.CTkLabel(shield_circle, text="✓", font=ctk.CTkFont(size=40, weight="bold"), text_color=self.COLORS["success"]).pack(expand=True)
            ctk.CTkLabel(shield_frame, text="No threats detected", font=ctk.CTkFont(size=16, weight="bold"), text_color=self.COLORS["text_primary"]).pack()
            ctk.CTkLabel(shield_frame, text="Your system is clean", font=ctk.CTkFont(size=13), text_color=self.COLORS["success"]).pack(pady=(4, 0))
            return
        for t in threats:
            row = ctk.CTkFrame(self.threats_scroll, fg_color=self.COLORS["bg_card_alt"], corner_radius=10, border_width=1, border_color=self.COLORS["border"])
            row.pack(fill="x", pady=6)
            ctk.CTkLabel(row, text="⚠️", font=ctk.CTkFont(size=20)).pack(side="left", padx=(16, 14))
            info = ctk.CTkFrame(row, fg_color="transparent", corner_radius=0, border_width=0)
            info.pack(side="left", fill="x", expand=True, pady=12)
            ctk.CTkLabel(info, text=t[3], font=ctk.CTkFont(size=14, weight="bold"), text_color=self.COLORS["text_primary"], anchor="w").pack(fill="x")
            ctk.CTkLabel(info, text=f"File: {t[2]}", font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], anchor="w").pack(fill="x")
            severity_color = self.COLORS["danger"] if "Trojan" in t[3] or "Malware" in t[3] else self.COLORS["warning"]
            severity_text = "High" if severity_color == self.COLORS["danger"] else "Medium"
            sev_frame = ctk.CTkFrame(row, fg_color=self.COLORS["danger_bg"] if severity_color == self.COLORS["danger"] else self.COLORS["warning_bg"], corner_radius=20, border_width=0)
            sev_frame.pack(side="right", padx=(0, 16))
            ctk.CTkLabel(sev_frame, text=severity_text, font=ctk.CTkFont(size=12, weight="bold"), text_color=severity_color).pack(padx=14, pady=8)
            ctk.CTkLabel(row, text=t[0], font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], width=160, anchor="e").pack(side="right", padx=(0, 12))

    def _update_quarantine_page(self, files):
        for widget in self.quarantine_scroll.winfo_children(): widget.destroy()
        if not files:
            box_frame = ctk.CTkFrame(self.quarantine_scroll, fg_color="transparent", corner_radius=0, border_width=0)
            box_frame.pack(expand=True, fill="both", pady=40)
            box_icon = ctk.CTkFrame(box_frame, fg_color=self.COLORS["purple_bg"], corner_radius=12, border_width=0, width=120, height=100)
            box_icon.pack(pady=(10, 10))
            box_icon.pack_propagate(False)
            ctk.CTkLabel(box_icon, text="📦", font=ctk.CTkFont(size=48), text_color=self.COLORS["purple"]).pack(expand=True)
            ctk.CTkLabel(box_frame, text="Quarantine is empty.", font=ctk.CTkFont(size=16, weight="bold"), text_color=self.COLORS["text_primary"]).pack()
            ctk.CTkLabel(box_frame, text="No items have been quarantined", font=ctk.CTkFont(size=13), text_color=self.COLORS["text_muted"]).pack(pady=(4, 0))
            return
        for f in files:
            row = ctk.CTkFrame(self.quarantine_scroll, fg_color=self.COLORS["bg_card_alt"], corner_radius=10, border_width=1, border_color=self.COLORS["border"])
            row.pack(fill="x", pady=6)
            ctk.CTkLabel(row, text="📄", font=ctk.CTkFont(size=20)).pack(side="left", padx=(16, 14))
            info = ctk.CTkFrame(row, fg_color="transparent", corner_radius=0, border_width=0)
            info.pack(side="left", fill="x", expand=True, pady=12)
            ctk.CTkLabel(info, text=f, font=ctk.CTkFont(size=14, weight="bold"), text_color=self.COLORS["text_primary"], anchor="w").pack(fill="x")
            ctk.CTkLabel(info, text="Quarantined and secured", font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], anchor="w").pack(fill="x")
            ctk.CTkLabel(row, text="12 KB", font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], width=80, anchor="e").pack(side="right", padx=(0, 16))

    def _update_logs_page(self):
        for widget in self.logs_scroll.winfo_children(): widget.destroy()
        logs = get_recent_logs(100)
        if not logs:
            ctk.CTkLabel(self.logs_scroll, text="No logs available", font=ctk.CTkFont(size=15), text_color=self.COLORS["text_muted"]).pack(pady=48)
            return
        for log in logs:
            log_frame = ctk.CTkFrame(self.logs_scroll, fg_color=self.COLORS["bg_card_alt"], corner_radius=10, border_width=1, border_color=self.COLORS["border"])
            log_frame.pack(fill="x", pady=4)
            log_type = log[1]
            if "ERROR" in log_type:
                type_color, icon = self.COLORS["danger"], "❌"
            elif "THREAT" in log_type or "INFECTED" in log_type:
                type_color, icon = self.COLORS["warning"], "⚠️"
            elif "SCAN" in log_type:
                type_color, icon = self.COLORS["accent_blue_light"], "🔍"
            elif "USB" in log_type:
                type_color, icon = self.COLORS["success"], "🔌"
            else:
                type_color, icon = self.COLORS["text_muted"], "ℹ️"
            row = ctk.CTkFrame(log_frame, fg_color="transparent", corner_radius=0, border_width=0)
            row.pack(fill="x", padx=16, pady=10)
            ctk.CTkLabel(row, text=icon, font=ctk.CTkFont(size=18)).pack(side="left", padx=(0, 12))
            info_frame = ctk.CTkFrame(row, fg_color="transparent", corner_radius=0, border_width=0)
            info_frame.pack(side="left", fill="x", expand=True)
            ctk.CTkLabel(info_frame, text=f"[{log[0]}]  {log[1]}", font=ctk.CTkFont(size=13, weight="bold"), text_color=type_color, anchor="w").pack(fill="x")
            ctk.CTkLabel(info_frame, text=log[2], font=ctk.CTkFont(size=12), text_color=self.COLORS["text_muted"], anchor="w", wraplength=900).pack(fill="x")

    def _clear_logs(self):
        conn = sqlite3.connect("database/logs.db")
        cursor = conn.cursor()
        cursor.execute("DELETE FROM logs")
        conn.commit()
        conn.close()
        self._update_logs_page()
        self.show_notification("🗑️ System logs cleared successfully.")

    def _clear_scans(self):
        conn = sqlite3.connect("database/logs.db")
        cursor = conn.cursor()
        cursor.execute("DELETE FROM scans")
        conn.commit()
        conn.close()
        self._refresh_all_data()
        self.show_notification("🗑️ Scan history cleared successfully.")

if __name__ == "__main__":
    app = USBShieldApp()
    app.mainloop()