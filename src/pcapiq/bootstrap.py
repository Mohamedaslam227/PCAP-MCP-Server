"""Composition root: builds long-lived services once, from environment settings."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache

from pcapiq.adapters.file_handlers.capture_repository import InMemoryCaptureRepository
from pcapiq.adapters.file_handlers.file_system import CaptureFileSystem
from pcapiq.adapters.index import SqliteIndexStore
from pcapiq.adapters.tshark import TsharkClient
from pcapiq.adapters.tshark.runner import ProcessRunner
from pcapiq.application.services.airtime_service import AirtimeService
from pcapiq.application.services.analysis_service import AnalysisService
from pcapiq.application.services.capture_service import CaptureService
from pcapiq.application.services.connection_service import ConnectionService
from pcapiq.application.services.export_service import ExportService
from pcapiq.application.services.packet_service import PacketService
from pcapiq.application.services.roaming_service import RoamingService
from pcapiq.application.services.triage_service import TriageService
from pcapiq.application.services.wifi_service import WifiService
from pcapiq.config.settings import Settings
from pcapiq.config.thresholds import load_thresholds


@dataclass(frozen=True, slots=True)
class Container:
    settings: Settings
    thresholds: dict[str, float]
    capture: CaptureService
    packet: PacketService
    analysis: AnalysisService
    export: ExportService
    wifi: WifiService
    connection: ConnectionService
    airtime: AirtimeService
    roaming: RoamingService
    triage: TriageService


@cache
def container() -> Container:
    """Build services on first use. Raises ConfigurationError for bad settings."""
    settings = Settings.from_env()
    thresholds = load_thresholds(settings.thresholds_path)

    repository = InMemoryCaptureRepository()
    file_system = CaptureFileSystem()
    tshark = TsharkClient(ProcessRunner(settings.tshark_timeout), settings.tshark_path)
    index = SqliteIndexStore(
        tshark, settings.cache_dir, settings.cache_max_bytes, settings.cache_ttl_seconds
    )
    index.start_maintenance()  # delete expired indexes now and hourly

    wifi = WifiService(repository, index, thresholds)
    connection = ConnectionService(repository, index, thresholds)
    airtime = AirtimeService(repository, index, thresholds)
    roaming = RoamingService(repository, index, thresholds)

    return Container(
        settings=settings,
        thresholds=thresholds,
        capture=CaptureService(repository, file_system, index),
        packet=PacketService(repository, tshark, index),
        analysis=AnalysisService(repository, tshark, index),
        export=ExportService(repository, file_system, tshark),
        wifi=wifi,
        connection=connection,
        airtime=airtime,
        roaming=roaming,
        triage=TriageService(repository, index, wifi, connection, airtime, roaming),
    )
