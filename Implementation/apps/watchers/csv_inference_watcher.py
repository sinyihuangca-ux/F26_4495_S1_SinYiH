import csv
import json
import logging
import os
import queue
import signal
import threading
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

USERS_ROOT = Path(os.environ.get("USERS_ROOT", "/srv/app/users")).resolve()
# The root FastAPI app (app/main.py) scores flows at POST /api/logs/ingest, which takes a
# JSON array of flow records (one dict per CSV row), not a multipart file upload.
INFERENCE_URL = os.environ.get("INFERENCE_URL", "http://127.0.0.1:8000/api/logs/ingest")
INFERENCE_TIMEOUT = float(os.environ.get("INFERENCE_TIMEOUT", "120"))
# Rows per POST. A CSV from one pcap can hold many thousands of flows.
INGEST_BATCH_SIZE = max(1, int(os.environ.get("INGEST_BATCH_SIZE", "500")))
POLL_INTERVAL = float(os.environ.get("POLL_INTERVAL", "3.0"))
# After a successful send the CSV is moved to csvs/processed/ (default) or deleted.
DELETE_AFTER_SEND = os.environ.get("DELETE_AFTER_SEND", "false").lower() in ("1", "true", "yes")
# Failed sends are retried with exponential backoff, then moved to csvs/failed/.
MAX_SEND_ATTEMPTS = int(os.environ.get("MAX_SEND_ATTEMPTS", "8"))
RETRY_BASE_DELAY = float(os.environ.get("RETRY_BASE_DELAY", "5"))
RETRY_MAX_DELAY = float(os.environ.get("RETRY_MAX_DELAY", "600"))

PROCESSED_DIR_NAME = "processed"
FAILED_DIR_NAME = "failed"

# CICFlowMeter 4.0 (Implementation/apps/CICFlowMeter, FlowFeature.java) names its columns
# differently from the CIC-IDS-2017 CSVs the root app's model was trained on. The app looks
# features up by name and silently uses 0 for any it can't find, so rename them here.
CICFLOWMETER_TO_CICIDS2017 = {
    "Src IP": "Source IP",
    "Src Port": "Source Port",
    "Dst IP": "Destination IP",
    "Dst Port": "Destination Port",
    "Total Fwd Packet": "Total Fwd Packets",
    "Total Bwd packets": "Total Backward Packets",
    "Total Length of Fwd Packet": "Total Length of Fwd Packets",
    "Total Length of Bwd Packet": "Total Length of Bwd Packets",
    "Packet Length Min": "Min Packet Length",
    "Packet Length Max": "Max Packet Length",
    "CWR Flag Count": "CWE Flag Count",  # CIC-IDS-2017's (misspelt) name for the same flag
    "Fwd Segment Size Avg": "Avg Fwd Segment Size",
    "Bwd Segment Size Avg": "Avg Bwd Segment Size",
    "Fwd Bytes/Bulk Avg": "Fwd Avg Bytes/Bulk",
    "Fwd Packet/Bulk Avg": "Fwd Avg Packets/Bulk",
    "Fwd Bulk Rate Avg": "Fwd Avg Bulk Rate",
    "Bwd Bytes/Bulk Avg": "Bwd Avg Bytes/Bulk",
    "Bwd Packet/Bulk Avg": "Bwd Avg Packets/Bulk",
    "Bwd Bulk Rate Avg": "Bwd Avg Bulk Rate",
    "FWD Init Win Bytes": "Init_Win_bytes_forward",
    "Bwd Init Win Bytes": "Init_Win_bytes_backward",
    "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
log = logging.getLogger("csv-inference-watcher")

stop_event = threading.Event()


def unique_destination(directory: Path, name: str) -> Path:
    """Return directory/name, or a timestamped variant if that file already exists."""
    dest = directory / name
    if dest.exists():
        dest = directory / f"{time.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}_{name}"
    return dest


def move_into(csv_path: Path, dir_name: str) -> Path:
    """Move csv into csvs/<dir_name>/. Those subdirs are too deep for parse_csv_path and the
    scan glob, so a moved file is never picked up again; this replaces a processed-state file."""
    target_dir = csv_path.parent / dir_name
    target_dir.mkdir(parents=True, exist_ok=True)
    dest = unique_destination(target_dir, csv_path.name)
    os.replace(csv_path, dest)
    return dest


def wait_until_csv_ready(path: Path, checks: int = 3, delay: float = 0.4) -> bool:
    prev_size = -1
    stable_count = 0
    for _ in range(60):
        if not path.exists():
            return False
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            return False
        if size > 0 and size == prev_size:
            stable_count += 1
            if stable_count >= checks:
                return True
        else:
            stable_count = 0
            prev_size = size
        time.sleep(delay)
    return False


def parse_csv_path(csv_path: Path) -> Optional[tuple[str, str]]:
    """
    Expects: <USERS_ROOT>/<user_id>/comp/<computer_id>/csvs/<file>.csv
    Returns: (user_id, computer_id) or None if path does not match.
    """
    try:
        rel = csv_path.resolve().relative_to(USERS_ROOT)
    except ValueError:
        return None

    if len(rel.parts) != 5:
        return None
    user_id, comp_literal, computer_id, folder_name, filename = rel.parts
    if comp_literal != "comp" or folder_name != "csvs":
        return None
    if not filename.lower().endswith(".csv"):
        return None

    return user_id, computer_id


def load_flow_records(csv_path: Path) -> List[Dict[str, str]]:
    """Read a CICFlowMeter CSV into records keyed by the CIC-IDS-2017 column names.

    Values stay strings: the app converts them itself (NaN/Infinity/blank -> 0).
    The Label column is dropped because CICFlowMeter fills it with 'NeedManualLabel', which
    the app would store as ground truth and count against its accuracy panel."""
    with csv_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
        reader = csv.reader(f)
        try:
            header = next(reader)
        except StopIteration:
            return []
        names = [CICFLOWMETER_TO_CICIDS2017.get(h.strip(), h.strip()) for h in header]
        records = []
        for row in reader:
            if not row or not any(cell.strip() for cell in row):
                continue
            rec = {name: value for name, value in zip(names, row) if name and name != "Label"}
            # CIC-IDS-2017 repeats this column; the model may use either copy.
            if "Fwd Header Length" in rec:
                rec.setdefault("Fwd Header Length.1", rec["Fwd Header Length"])
            records.append(rec)
    return records


def post_batch(records: List[Dict[str, str]]) -> Tuple[bool, str]:
    req = urllib.request.Request(
        INFERENCE_URL,
        data=json.dumps(records).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=INFERENCE_TIMEOUT) as resp:
            status = resp.getcode()
            body = resp.read().decode("utf-8", errors="replace")
            if 200 <= status < 300:
                return True, body
            return False, f"status {status}: {body[:300]}"
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:300] if exc.fp else ""
        return False, f"status {exc.code}: {body}"
    except (urllib.error.URLError, OSError) as exc:  # OSError covers timeouts and connection resets
        return False, f"could not reach {INFERENCE_URL}: {exc}"


def send_csv_to_inference(
    csv_path: Path, user_id: str, computer_id: str, start_row: int = 0
) -> Tuple[bool, int]:
    """POST the CSV's flows to the root app in batches of INGEST_BATCH_SIZE.

    Returns (all sent, rows accepted so far). After a failure the caller retries from that
    row, so batches the app already scored are not scored (and alerted on) twice.
    user_id/computer_id are only logged: /api/logs/ingest has no field for them, and extra
    keys in a record would be stored as junk features."""
    records = load_flow_records(csv_path)
    sent = min(start_row, len(records))
    totals: Dict[str, int] = {}
    while sent < len(records):
        batch = records[sent:sent + INGEST_BATCH_SIZE]
        ok, body = post_batch(batch)
        if not ok:
            log.error("Ingest failed for %s at rows %s-%s: %s", csv_path, sent, sent + len(batch), body)
            return False, sent
        sent += len(batch)
        try:
            for k, v in json.loads(body).get("verdicts", {}).items():
                totals[k] = totals.get(k, 0) + v
        except (ValueError, AttributeError, TypeError):
            pass
    log.info(
        "Ingested %s flows user=%s comp=%s csv=%s verdicts=%s",
        len(records), user_id, computer_id, csv_path.name, totals,
    )
    return True, sent


class CsvProcessor:
    def __init__(self) -> None:
        self.queue: "queue.Queue[Path]" = queue.Queue()
        self.lock = threading.Lock()
        # Paths queued or being sent; dedupes events from the observer and the rescan.
        self.in_flight: Set[str] = set()
        # path -> (failed attempts so far, monotonic time before which we do not retry)
        self.failures: Dict[str, Tuple[int, float]] = {}
        # path -> rows the app has already accepted, so a retry resumes instead of resending.
        # In memory only: a watcher restart resends a partly sent CSV from the start.
        self.progress: Dict[str, int] = {}

    def _record_failure(self, csv_path: Path, key: str, reason: str) -> None:
        with self.lock:
            attempts = self.failures.get(key, (0, 0.0))[0] + 1
            give_up = attempts >= MAX_SEND_ATTEMPTS
            delay = min(RETRY_BASE_DELAY * (2 ** (attempts - 1)), RETRY_MAX_DELAY)
            if give_up:
                self.failures.pop(key, None)
                self.progress.pop(key, None)
            else:
                self.failures[key] = (attempts, time.monotonic() + delay)
        if give_up:
            try:
                dest = move_into(csv_path, FAILED_DIR_NAME)
                log.error("Giving up on %s after %s attempts (%s); moved to %s", csv_path, attempts, reason, dest)
            except FileNotFoundError:
                pass
            return
        log.warning(
            "%s for %s (attempt %s/%s); retrying in %.0fs", reason, csv_path, attempts, MAX_SEND_ATTEMPTS, delay
        )

    def submit(self, raw_path: Path) -> None:
        """Called from the observer thread and the rescan loop; only the worker thread sends."""
        try:
            csv_path = raw_path.resolve()
        except OSError:
            return
        if parse_csv_path(csv_path) is None:
            return
        key = str(csv_path)
        with self.lock:
            if key in self.in_flight:
                return
            if time.monotonic() < self.failures.get(key, (0, 0.0))[1]:
                return
            self.in_flight.add(key)
        self.queue.put(csv_path)

    def worker_loop(self) -> None:
        while not stop_event.is_set():
            try:
                csv_path = self.queue.get(timeout=1.0)
            except queue.Empty:
                continue
            try:
                self.handle_file(csv_path)
            except Exception:
                log.exception("Unexpected error while processing %s", csv_path)
            finally:
                with self.lock:
                    self.in_flight.discard(str(csv_path))
                self.queue.task_done()

    def handle_file(self, csv_path: Path) -> None:
        key = str(csv_path)
        if stop_event.is_set() or not csv_path.exists():
            return
        parsed = parse_csv_path(csv_path)
        if not parsed:
            return

        user_id, computer_id = parsed
        # pcap-watcher moves finished CSVs in atomically; this is a safety net for CSVs
        # copied into csvs/ by other means.
        if not wait_until_csv_ready(csv_path):
            if csv_path.exists():
                self._record_failure(csv_path, key, "CSV empty or still changing")
            return

        with self.lock:
            start_row = self.progress.get(key, 0)
        log.info(
            "Sending CSV to inference engine: user=%s comp=%s file=%s from_row=%s",
            user_id, computer_id, csv_path.name, start_row,
        )
        try:
            ok, sent = send_csv_to_inference(csv_path, user_id, computer_id, start_row)
        except FileNotFoundError:
            return  # removed while we were working on it
        if not ok:
            with self.lock:
                self.progress[key] = sent
            self._record_failure(csv_path, key, "Inference request failed")
            return

        with self.lock:
            self.failures.pop(key, None)
            self.progress.pop(key, None)
        try:
            if DELETE_AFTER_SEND:
                csv_path.unlink()
                log.info("Deleted sent CSV %s", csv_path)
            else:
                dest = move_into(csv_path, PROCESSED_DIR_NAME)
                log.info("Archived sent CSV to %s", dest)
        except FileNotFoundError:
            pass


class CsvEventHandler(FileSystemEventHandler):
    def __init__(self, processor: CsvProcessor) -> None:
        self.processor = processor

    def on_created(self, event) -> None:
        if not event.is_directory:
            self.processor.submit(Path(event.src_path))

    def on_moved(self, event) -> None:
        if not event.is_directory:
            self.processor.submit(Path(event.dest_path))


def scan_existing(processor: CsvProcessor) -> None:
    for csv_file in USERS_ROOT.glob("*/comp/*/csvs/*.csv"):
        processor.submit(csv_file)


def _handle_stop_signal(signum, _frame) -> None:
    log.info("Received signal %s, finishing current send and stopping...", signum)
    stop_event.set()


def main() -> None:
    signal.signal(signal.SIGTERM, _handle_stop_signal)
    signal.signal(signal.SIGINT, _handle_stop_signal)

    USERS_ROOT.mkdir(parents=True, exist_ok=True)
    processor = CsvProcessor()
    worker = threading.Thread(target=processor.worker_loop, name="sender", daemon=True)
    worker.start()

    observer = Observer()
    observer.schedule(CsvEventHandler(processor), str(USERS_ROOT), recursive=True)
    observer.start()
    log.info("Watching CSVs under %s -> %s", USERS_ROOT, INFERENCE_URL)

    exit_code = 0
    try:
        while not stop_event.is_set():
            try:
                scan_existing(processor)
            except OSError:
                log.exception("Rescan failed")
            if not observer.is_alive():
                log.error("File observer died; exiting so the container restarts")
                exit_code = 1
                break
            stop_event.wait(POLL_INTERVAL)
    finally:
        stop_event.set()
        observer.stop()
        observer.join(timeout=10)
        worker.join(timeout=INFERENCE_TIMEOUT + 10)
        log.info("CSV inference watcher stopped.")
    raise SystemExit(exit_code)


if __name__ == "__main__":
    main()