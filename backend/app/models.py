
from datetime import datetime, timezone
from enum import Enum

from sqlalchemy import (
    DateTime,
    Enum as SQLAlchemyEnum,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utc_now():
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class AssetStatus(str, Enum):
    active = "active"
    inactive = "inactive"
    unknown = "unknown"


class ScanType(str, Enum):
    discovery = "discovery"
    port_scan = "port_scan"
    service_detection = "service_detection"


class ScanStatus(str, Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    failed = "failed"


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class FindingStatus(str, Enum):
    open = "open"
    accepted = "accepted"
    false_positive = "false_positive"
    resolved = "resolved"


class AssetCategory(str, Enum):
    server = "server"
    workstation = "workstation"
    network_device = "network_device"
    iot = "iot"
    other = "other"


class Criticality(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


def enum_values(enum_class):
    return [item.value for item in enum_class]


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )

    ip_address: Mapped[str] = mapped_column(
        String(45), unique=True, index=True, nullable=False
    )

    hostname: Mapped[str | None] = mapped_column(
        String(255), nullable=True
    )

    mac_address: Mapped[str | None] = mapped_column(
        String(17), nullable=True
    )

    os_guess: Mapped[str | None] = mapped_column(
        String(120), nullable=True
    )

    status: Mapped[AssetStatus] = mapped_column(
        SQLAlchemyEnum(
            AssetStatus,
            values_callable=enum_values,
            native_enum=False
        ),
        default=AssetStatus.unknown,
        nullable=False
    )

    category: Mapped[AssetCategory] = mapped_column(
        SQLAlchemyEnum(AssetCategory, values_callable=enum_values,
                       native_enum=False),
        default=AssetCategory.other, server_default="other", nullable=False
    )

    criticality: Mapped[Criticality] = mapped_column(
        SQLAlchemyEnum(Criticality, values_callable=enum_values,
                       native_enum=False),
        default=Criticality.medium, server_default="medium", nullable=False
    )

    notes: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now
    )


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )

    asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id"), nullable=False, index=True
    )

    scan_type: Mapped[ScanType] = mapped_column(
        SQLAlchemyEnum(
            ScanType,
            values_callable=enum_values,
            native_enum=False
        ),
        nullable=False
    )

    status: Mapped[ScanStatus] = mapped_column(
        SQLAlchemyEnum(
            ScanStatus,
            values_callable=enum_values,
            native_enum=False
        ),
        default=ScanStatus.queued,
        nullable=False
    )

    summary: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )

    results: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(
        Integer, primary_key=True, index=True
    )

    asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id"), nullable=False, index=True
    )

    scan_id: Mapped[int | None] = mapped_column(
        ForeignKey("scans.id"), nullable=True
    )

    title: Mapped[str] = mapped_column(
        String(200), nullable=False
    )

    description: Mapped[str] = mapped_column(
        Text, nullable=False
    )

    severity: Mapped[Severity] = mapped_column(
        SQLAlchemyEnum(
            Severity,
            values_callable=enum_values,
            native_enum=False
        ),
        default=Severity.info,
        nullable=False
    )

    cvss_score: Mapped[float | None] = mapped_column(
        Float, nullable=True
    )

    cve_id: Mapped[str | None] = mapped_column(
        String(30), nullable=True, index=True
    )

    status: Mapped[FindingStatus] = mapped_column(
        SQLAlchemyEnum(
            FindingStatus,
            values_callable=enum_values,
            native_enum=False
        ),
        default=FindingStatus.open,
        nullable=False
    )

    verification: Mapped[str] = mapped_column(
        String(20), default="unverified", server_default="unverified",
        nullable=False
    )
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    reference_urls: Mapped[list | None] = mapped_column(JSON, nullable=True)

    ai_explanation: Mapped[str | None] = mapped_column(Text, nullable=True)

    remediation: Mapped[str | None] = mapped_column(
        Text, nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
        onupdate=utc_now
    )
