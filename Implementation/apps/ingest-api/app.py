"""ingest-api: receives capture files from edge agents and hands them to pcap-watcher.

Each agent is set up with a User ID and a Computer ID (typed into the Windows installer) and
uploads every closed capture with
    PUT /api/v1/captures/<user_id>/<computer_id>/<file name>.pcap      (raw file bytes as the body)
The file is written to <USERS_ROOT>/<user_id>/comp/<computer_id>/pcaps/ under a hidden temporary
name and renamed when complete, so pcap-watcher never sees a partial file.

Optional shared key: if UPLOAD_KEY is set on the server, every request must carry the same value
in the X-Upload-Key header (the installer can have it built in). Without it, anyone who can reach
the server can upload files for any user ID.

Run behind an HTTPS reverse proxy in production.
"""

import hmac
import logging
import os
import re
import uuid
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request

USERS_ROOT = Path(os.environ.get("USERS_ROOT", "/srv/app/users")).resolve()
UPLOAD_KEY = os.environ.get("UPLOAD_KEY", "")
MAX_UPLOAD_BYTES = int(float(os.environ.get("MAX_UPLOAD_MB", "200")) * 1024 * 1024)

# Same rule as the edge scripts and watchers: IDs become folder names.
ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# Upload names: no path separators, no leading dot (hidden files are ignored by pcap-watcher).
FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,150}\.(pcap|pcapng|cap)$")
# pcap (usec/nsec, both byte orders) and pcapng section header block.
PCAP_MAGICS = {
    bytes.fromhex("d4c3b2a1"), bytes.fromhex("a1b2c3d4"),
    bytes.fromhex("4d3cb2a1"), bytes.fromhex("a1b23c4d"),
    bytes.fromhex("0a0d0d0a"),
}

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("ingest-api")

app = FastAPI(title="ingest-api", version="2.0")


def require_key(x_upload_key: Optional[str] = Header(default=None)) -> None:
    if UPLOAD_KEY and not hmac.compare_digest(x_upload_key or "", UPLOAD_KEY):
        raise HTTPException(401, "missing or wrong upload key")


def check_ids(user_id: str, computer_id: str) -> None:
    for name, value in (("user_id", user_id), ("computer_id", computer_id)):
        if not ID_RE.fullmatch(value) or value in (".", ".."):
            raise HTTPException(400, f"{name} may only contain letters, digits, '.', '_' and '-' (max 64)")


@app.get("/healthz")
def healthz():
    return {"ok": True}


@app.get("/api/v1/check/{user_id}/{computer_id}", dependencies=[Depends(require_key)])
def api_check(user_id: str, computer_id: str):
    """Used by the installer and `pcap-agent check`: confirms the server, key and IDs are accepted."""
    check_ids(user_id, computer_id)
    return {"ok": True, "user_id": user_id, "computer_id": computer_id}


@app.put("/api/v1/captures/{user_id}/{computer_id}/{filename}", status_code=201, dependencies=[Depends(require_key)])
async def api_upload(user_id: str, computer_id: str, filename: str, request: Request):
    check_ids(user_id, computer_id)
    if not FILENAME_RE.fullmatch(filename):
        raise HTTPException(400, "invalid file name (letters, digits, '.', '_', '-'; must end in .pcap or .pcapng)")
    declared = request.headers.get("content-length")
    if declared is not None and declared.isdigit() and int(declared) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, f"file larger than {MAX_UPLOAD_BYTES} bytes")

    pcaps_dir = USERS_ROOT / user_id / "comp" / computer_id / "pcaps"
    pcaps_dir.mkdir(parents=True, exist_ok=True)
    tmp = pcaps_dir / f".upload-{uuid.uuid4().hex}.part"

    size = 0
    head = b""
    try:
        with tmp.open("wb") as f:
            async for chunk in request.stream():
                if len(head) < 4:
                    head += chunk[: 4 - len(head)]
                size += len(chunk)
                if size > MAX_UPLOAD_BYTES:
                    raise HTTPException(413, f"file larger than {MAX_UPLOAD_BYTES} bytes")
                f.write(chunk)
            f.flush()
            os.fsync(f.fileno())
        if declared is not None and declared.isdigit() and size != int(declared):
            raise HTTPException(400, "upload was cut off (size does not match Content-Length)")
        if head not in PCAP_MAGICS:
            raise HTTPException(415, "not a pcap or pcapng file")

        dest = pcaps_dir / filename
        if dest.exists():
            dest = pcaps_dir / f"{Path(filename).stem}_{uuid.uuid4().hex[:8]}{Path(filename).suffix}"
        os.replace(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)

    log.info("Stored %s (%d bytes) for user=%s computer=%s", dest.name, size, user_id, computer_id)
    return {"stored_as": dest.name, "bytes": size}
