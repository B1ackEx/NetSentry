from datetime import datetime
from typing import Literal
import ipaddress
import re

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .models import (
    AssetCategory,
    AssetStatus,
    Criticality,
    FindingStatus,
    ScanStatus,
    ScanType,
    Severity,
)


ALLOWED_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
    )
)


class AssetCreate(BaseModel):
    ip_address: str
    hostname: str | None = Field(default=None, max_length=255)
    mac_address: str | None = Field(default=None, max_length=17)
    os_guess: str | None = Field(default=None, max_length=120)
    notes: str | None = None
    category: AssetCategory = AssetCategory.other
    criticality: Criticality = Criticality.medium

    @field_validator("ip_address")
    @classmethod
    def validate_private_ip(cls, value):
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError:
            raise ValueError("Enter a valid IP address.")

        if not any(address in network for network in ALLOWED_NETWORKS):
            raise ValueError(
                "Only private network addresses are accepted."
            )

        return str(address)


class AssetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    ip_address: str
    hostname: str | None
    mac_address: str | None
    os_guess: str | None
    status: AssetStatus
    category: AssetCategory
    criticality: Criticality
    notes: str | None
    created_at: datetime
    updated_at: datetime


class ScanCreate(BaseModel):
    asset_id: int = Field(gt=0)
    scan_type: ScanType
    summary: str | None = None


class ScanRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    scan_type: ScanType
    status: ScanStatus
    summary: str | None
    created_at: datetime
    completed_at: datetime | None
    results: dict | None


class FindingCreate(BaseModel):
    asset_id: int = Field(gt=0)
    scan_id: int | None = Field(default=None, gt=0)

    title: str = Field(min_length=3, max_length=200)
    description: str = Field(min_length=5)

    severity: Severity = Severity.info

    cvss_score: float | None = Field(
        default=None, ge=0, le=10
    )

    cve_id: str | None = Field(default=None, max_length=30)
    remediation: str | None = None

    @field_validator("cve_id")
    @classmethod
    def validate_cve(cls, value):
        if value is None:
            return None

        value = value.strip().upper()

        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", value):
            raise ValueError("Invalid CVE identifier.")

        return value


class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    asset_id: int
    scan_id: int | None
    title: str
    description: str
    severity: Severity
    cvss_score: float | None
    cve_id: str | None
    status: FindingStatus
    remediation: str | None
    verification: str
    port: int | None
    evidence: str | None
    reference_urls: list[str] | None
    created_at: datetime
    updated_at: datetime


class AssetUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hostname: str | None = Field(default=None, max_length=255)
    mac_address: str | None = Field(default=None, max_length=17)
    os_guess: str | None = Field(default=None, max_length=120)
    notes: str | None = None
    status: AssetStatus | None = None
    category: AssetCategory | None = None
    criticality: Criticality | None = None

    @field_validator("status", "category", "criticality")
    @classmethod
    def not_null(cls, value):
        if value is None:
            raise ValueError("This field cannot be null.")
        return value


class ScanStatusUpdate(BaseModel):
    status: ScanStatus


class FindingUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: FindingStatus | None = None
    remediation: str | None = None

    verification: Literal["potential", "confirmed"] | None = None
    verification_note: str | None = Field(
        default=None, min_length=10, max_length=1000)

    @field_validator("status", "verification")
    @classmethod
    def not_null(cls, value):
        if value is None:
            raise ValueError("Status cannot be null.")
        return value


class ScanRun(BaseModel):
    ports: str | None = Field(default=None, pattern=r"^[0-9,-]{1,200}$")


class Discovery(BaseModel):
    cidr: str = Field(max_length=18, pattern=r"^[0-9./]+$")
