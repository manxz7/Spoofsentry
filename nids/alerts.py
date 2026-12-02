"""Alert model + dispatcher (console, JSON-lines log file, Telegram).

Design notes:
- Deduplication: the same alert `key` fires at most once per cooldown period,
  so a port scan produces 1 Telegram message, not 1,000.
- Telegram is sent from a background thread so a slow network never blocks
  packet capture (dropping packets = missing attacks).
"""
from __future__ import annotations

import html
import json
import queue
import threading
import time
from dataclasses import asdict, dataclass, field

import requests

from .config import Config

SEVERITY_ICON = {"LOW": "🟡", "MEDIUM": "🟠", "HIGH": "🔴", "CRITICAL": "🚨"}
SEVERITY_COLOR = {"LOW": "\033[93m", "MEDIUM": "\033[33m", "HIGH": "\033[91m", "CRITICAL": "\033[1;97;41m"}
RESET = "\033[0m"


@dataclass
class Alert:
    attack: str                 # e.g. "ARP Spoofing"
    severity: str               # LOW | MEDIUM | HIGH | CRITICAL
    summary: str                # one human-readable sentence
    details: dict               # structured evidence
    key: str                    # dedup key
    timestamp: float = field(default_factory=time.time)

    @property
    def time_str(self) -> str:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp))


class AlertManager:
    def __init__(self, cfg: Config, use_telegram: bool = True):
        self.cfg = cfg
        self.use_telegram = use_telegram and cfg.telegram_enabled
        self.sent_count = 0
        self._last_fired: dict[str, float] = {}
        self._queue: queue.Queue[Alert] = queue.Queue()
        cfg.log_file.parent.mkdir(parents=True, exist_ok=True)
        if self.use_telegram:
            threading.Thread(target=self._telegram_worker, daemon=True).start()

    # ---------------------------------------------------------------- public
    def raise_alert(self, alert: Alert) -> bool:
        """Returns True if the alert was emitted, False if suppressed by cooldown."""
        last = self._last_fired.get(alert.key)
        if last is not None and alert.timestamp - last < self.cfg.alert_cooldown:
            return False
        self._last_fired[alert.key] = alert.timestamp
        self.sent_count += 1
        self._print(alert)
        self._log(alert)
        if self.use_telegram:
            self._queue.put(alert)
        return True

    def flush(self, timeout: float = 15.0) -> None:
        """Wait (bounded) for queued Telegram messages before exiting."""
        end = time.time() + timeout
        while not self._queue.empty() and time.time() < end:
            time.sleep(0.2)

    # --------------------------------------------------------------- outputs
    def _print(self, a: Alert) -> None:
        color = SEVERITY_COLOR.get(a.severity, "")
        print(f"{color}[{a.severity}]{RESET} {a.time_str}  {a.attack}: {a.summary}")
        for k, v in a.details.items():
            print(f"      {k:<18} {v}")

    def _log(self, a: Alert) -> None:
        with open(self.cfg.log_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(asdict(a)) + "\n")

    @staticmethod
    def format_telegram(a: Alert) -> str:
        e = html.escape
        lines = [
            f"{SEVERITY_ICON.get(a.severity, '⚠️')} <b>NIDS ALERT: {e(a.attack)}</b>",
            f"<b>Severity:</b> {e(a.severity)}",
            f"<b>Time:</b> {e(a.time_str)}",
            "",
            e(a.summary),
        ]
        if a.details:
            body = "\n".join(f"{k}: {v}" for k, v in a.details.items())
            lines += ["", f"<pre>{e(body)}</pre>"]
        return "\n".join(lines)

    def send_telegram_text(self, text_html: str) -> bool:
        url = f"https://api.telegram.org/bot{self.cfg.telegram_token}/sendMessage"
        payload = {"chat_id": self.cfg.telegram_chat_id, "text": text_html, "parse_mode": "HTML"}
        for _ in range(3):
            try:
                r = requests.post(url, json=payload, timeout=10)
            except requests.RequestException as exc:
                print(f"[!] Telegram error: {exc}")
                time.sleep(2)
                continue
            if r.status_code == 429:  # rate limited: Telegram tells us how long to wait
                time.sleep(r.json().get("parameters", {}).get("retry_after", 3))
                continue
            if not r.ok:
                print(f"[!] Telegram API {r.status_code}: {r.text[:200]}")
            return r.ok
        return False

    def _telegram_worker(self) -> None:
        while True:
            alert = self._queue.get()
            self.send_telegram_text(self.format_telegram(alert))
            self._queue.task_done()
            time.sleep(1)  # stay under Telegram's ~1 msg/sec per chat limit
