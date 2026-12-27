"""Pydantic schemas for the EdgeGuard IIoT Control Plane."""

from __future__ import annotations

from typing import Any, Optional
from pydantic import BaseModel, Field


class TelemetryIngestRequest(BaseModel):
    device_id: str
    plant_id: str
    temperature_c: float
    pressure_kpa: float
    flow_lpm: float
    status_code: int = 0
    ts: Optional[str] = None


class CredentialIssueRequest(BaseModel):
    principal_id: str
    principal_type: str = "device"
    plant_id: Optional[str] = None
    role: str = "device"


class CredentialRotateRequest(BaseModel):
    principal_id: Optional[str] = None


class CredentialRevokeRequest(BaseModel):
    credential_id: str


class OtaReleaseRegisterRequest(BaseModel):
    release_id: str
    version: str
    target_model: str
    filename: str
    sha256: str
    size_bytes: int
    signature_b64: str


class OtaVerifyRequest(BaseModel):
    release_id: str


class PlcCommandRequest(BaseModel):
    device_id: str
    command: str
    args: dict[str, Any] = Field(default_factory=dict)
