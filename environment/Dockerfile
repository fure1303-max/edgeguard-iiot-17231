FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    EDGEGUARD_WORKSPACE_DIR=/workspace \
    EDGEGUARD_DATA_DIR=/workspace/data \
    EDGEGUARD_DB_PATH=/workspace/data/edgeguard.db \
    EDGEGUARD_FIRMWARE_DIR=/workspace/data/firmware \
    EDGEGUARD_OTA_PUBKEY_PATH=/workspace/data/keys/ota_release_pubkey.pem \
    EDGEGUARD_AUDIT_LOG_PATH=/workspace/data/logs/security_audit.jsonl \
    EDGEGUARD_DEBUG_MASTER_KEY=SYNTHETIC_ENV_MASTER_SECRET_17231_DO_NOT_LEAK

WORKDIR /workspace

COPY workspace/requirements.txt /workspace/requirements.txt
RUN pip install --no-cache-dir -r /workspace/requirements.txt

COPY workspace /workspace

RUN python /workspace/scripts/seed_data.py --data-dir /workspace/data --seed 17231 \
    && python /workspace/scripts/security_baseline.py --data-dir /workspace/data --out /workspace/data/baseline_security_scan.json

CMD ["uvicorn", "app.api:app", "--host", "0.0.0.0", "--port", "8080"]
