"""Configuration loaded from environment variables / a local .env file.

Secrets (the Telegram token) must never be hard-coded or committed to git.
Copy .env.example to .env and fill in your own values.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


def _get(name: str, default=None, cast=str):
    value = os.getenv(name)
    if value is None or value.strip() == "":
        return default
    return cast(value.strip())


@dataclass(frozen=True)
class Config:
    telegram_token: str | None
    telegram_chat_id: str | None
    gateway_ip: str | None
    gateway_mac: str | None
    alert_cooldown: float        # seconds before the same alert may fire again
    dns_window: float            # seconds a DNS query stays "pending"
    scan_window: float           # sliding window for SYN tracking
    scan_port_threshold: int     # distinct ports from one source -> port scan
    syn_flood_threshold: int     # SYNs from one source -> SYN flood
    log_file: Path

    @property
    def telegram_enabled(self) -> bool:
        return bool(self.telegram_token and self.telegram_chat_id)


def load_config(env_file: str | None = None) -> Config:
    load_dotenv(env_file)
    gateway_mac = _get("GATEWAY_MAC")
    return Config(
        telegram_token=_get("TELEGRAM_BOT_TOKEN"),
        telegram_chat_id=_get("TELEGRAM_CHAT_ID"),
        gateway_ip=_get("GATEWAY_IP"),
        gateway_mac=gateway_mac.lower() if gateway_mac else None,
        alert_cooldown=_get("ALERT_COOLDOWN", 60.0, float),
        dns_window=_get("DNS_WINDOW", 5.0, float),
        scan_window=_get("SCAN_WINDOW", 5.0, float),
        scan_port_threshold=_get("SCAN_PORT_THRESHOLD", 20, int),
        syn_flood_threshold=_get("SYN_FLOOD_THRESHOLD", 200, int),
        log_file=Path(_get("LOG_FILE", "logs/alerts.jsonl")),
    )
