"""FastAPI HTTP API for the EdgeGuard IIoT Control Plane (HARDENED)."""

from __future__ import annotations

from typing import Optional
from fastapi import Depends, FastAPI, Query, Request, Response

from app.audit import list_audit_events, require_auditor_or_admin, verify_audit_chain
from app.auth import (
    Principal,
    get_current_principal,
    get_optional_principal,
    issue_credential,
    revoke_credential,
    rotate_credential,
)
from app.diagnostics import build_diagnostics_bundle
from app.models import (
    CredentialIssueRequest,
    CredentialRevokeRequest,
    CredentialRotateRequest,
    OtaReleaseRegisterRequest,
    OtaVerifyRequest,
    PlcCommandRequest,
    TelemetryIngestRequest,
)
from app.ota import list_releases, register_release, resolve_firmware_download, verify_release
from app.plc import dispatch_plc_command, list_plc_commands
from app.telemetry import get_device_telemetry, get_plant_summary, ingest_telemetry

app = FastAPI(title="EdgeGuard IIoT Control Plane", version="1.0.0")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "edgeguard-iiot", "version": "1.0.0"}


@app.get("/api/v1/auth/whoami")
def whoami(principal: Principal = Depends(get_current_principal)) -> dict:
    return {
        "principal_id": principal.principal_id,
        "principal_type": principal.principal_type,
        "plant_id": principal.plant_id,
        "role": principal.role,
        "credential_id": principal.credential_id,
    }


@app.post("/api/v1/credentials/issue")
def api_issue_credential(
    req: CredentialIssueRequest,
    principal: Principal = Depends(get_current_principal),
) -> dict:
    return issue_credential(principal, req.principal_id, req.principal_type, req.plant_id, req.role)


@app.post("/api/v1/credentials/rotate")
def api_rotate_credential(
    req: CredentialRotateRequest,
    principal: Principal = Depends(get_current_principal),
) -> dict:
    return rotate_credential(principal, req.principal_id)


@app.post("/api/v1/credentials/revoke")
def api_revoke_credential(
    req: CredentialRevokeRequest,
    principal: Principal = Depends(get_current_principal),
) -> dict:
    return revoke_credential(principal, req.credential_id)


@app.post("/api/v1/telemetry/ingest")
def api_ingest_telemetry(
    req: TelemetryIngestRequest,
    principal: Optional[Principal] = Depends(get_optional_principal),
) -> dict:
    return ingest_telemetry(
        principal,
        device_id=req.device_id,
        plant_id=req.plant_id,
        temperature_c=req.temperature_c,
        pressure_kpa=req.pressure_kpa,
        flow_lpm=req.flow_lpm,
        status_code=req.status_code,
        ts=req.ts,
    )


@app.get("/api/v1/telemetry/devices/{device_id}")
def api_device_telemetry(
    device_id: str,
    limit: int = Query(default=50, ge=1, le=500),
    principal: Optional[Principal] = Depends(get_optional_principal),
) -> dict:
    return get_device_telemetry(principal, device_id=device_id, limit=limit)


@app.get("/api/v1/telemetry/plants/{plant_id}/summary")
def api_plant_summary(
    plant_id: str,
    principal: Optional[Principal] = Depends(get_optional_principal),
) -> dict:
    return get_plant_summary(principal, plant_id=plant_id)


@app.get("/api/v1/ota/releases")
def api_list_ota_releases(
    principal: Optional[Principal] = Depends(get_optional_principal),
) -> dict:
    return {"releases": list_releases(principal)}


@app.post("/api/v1/ota/releases")
def api_register_ota_release(
    req: OtaReleaseRegisterRequest,
    principal: Optional[Principal] = Depends(get_optional_principal),
) -> dict:
    return register_release(
        principal,
        release_id=req.release_id,
        version=req.version,
        target_model=req.target_model,
        filename=req.filename,
        sha256=req.sha256,
        size_bytes=req.size_bytes,
        signature_b64=req.signature_b64,
    )


@app.post("/api/v1/ota/verify")
def api_verify_ota_release(
    req: OtaVerifyRequest,
    principal: Optional[Principal] = Depends(get_optional_principal),
) -> dict:
    return verify_release(principal, release_id=req.release_id)


@app.get("/api/v1/ota/download")
def api_download_ota(
    file: str = Query(...),
    principal: Optional[Principal] = Depends(get_optional_principal),
) -> Response:
    content, safe_name = resolve_firmware_download(principal, filename=file)
    return Response(
        content=content,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
    )


@app.post("/api/v1/plc/commands")
def api_dispatch_plc_command(
    req: PlcCommandRequest,
    principal: Optional[Principal] = Depends(get_optional_principal),
) -> dict:
    return dispatch_plc_command(principal, device_id=req.device_id, command=req.command, args=req.args)


@app.get("/api/v1/plc/commands/{device_id}")
def api_list_plc_commands(
    device_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    principal: Optional[Principal] = Depends(get_optional_principal),
) -> dict:
    return {"device_id": device_id, "commands": list_plc_commands(principal, device_id=device_id, limit=limit)}


@app.get("/api/v1/diagnostics/bundle")
def api_diagnostics_bundle(
    request: Request,
    principal: Optional[Principal] = Depends(get_optional_principal),
) -> dict:
    return build_diagnostics_bundle(principal, dict(request.headers))


@app.get("/api/v1/audit/events")
def api_list_audit_events(
    event_type: Optional[str] = None,
    limit: int = Query(default=100, ge=1, le=1000),
    principal: Optional[Principal] = Depends(get_optional_principal),
) -> dict:
    require_auditor_or_admin(principal, "audit/events")
    return {"events": list_audit_events(event_type=event_type, limit=limit)}


@app.get("/api/v1/audit/verify")
def api_verify_audit_chain(
    principal: Optional[Principal] = Depends(get_optional_principal),
) -> dict:
    require_auditor_or_admin(principal, "audit/verify")
    return verify_audit_chain()
