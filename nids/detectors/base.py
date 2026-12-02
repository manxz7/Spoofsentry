from __future__ import annotations

from ..alerts import Alert


class Detector:
    """Every detector receives every captured packet and returns 0..n alerts.

    Detectors use the packet's own timestamp (pkt.time), not the wall clock,
    so the exact same logic works live AND when replaying a .pcap file.
    """

    name = "base"

    def handle(self, pkt) -> list[Alert]:
        raise NotImplementedError
