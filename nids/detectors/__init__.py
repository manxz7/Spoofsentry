from ..config import Config
from .arp import ArpSpoofDetector
from .base import Detector
from .dns import DnsSpoofDetector
from .icmp import IcmpRedirectDetector
from .tcp import TcpAnomalyDetector

ALL_DETECTORS = (ArpSpoofDetector, DnsSpoofDetector, IcmpRedirectDetector, TcpAnomalyDetector)


def build_detectors(cfg: Config) -> list[Detector]:
    return [cls(cfg) for cls in ALL_DETECTORS]
