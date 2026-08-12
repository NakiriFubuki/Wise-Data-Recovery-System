"""
Wise Data Recovery - Core Engine
=================================

Production core engine for the Wise Data Recovery application, covering both
PC (NTFS deleted-MFT + unallocated-cluster carving) and Android mobile (via adb)
DELETED/orphan recovery only — active/in-use files are never listed.

Optional: ``pytsk3`` (Sleuth Kit) for deleted metadata walks when installed.
"""

from __future__ import annotations

import ctypes
import bisect
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

try:
    import pytsk3  # type: ignore

    HAS_PYTSK3 = True
except ImportError:
    pytsk3 = None  # type: ignore
    HAS_PYTSK3 = False

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

LOG_PREFIX = "[WiseData]"
# Set WISE_DEBUG=1 to enable verbose engine / folder tracing in the terminal.
_DEBUG_VERBOSE = os.environ.get("WISE_DEBUG", "").strip().lower() in ("1", "true", "yes", "on")


def log(msg: str, *, force: bool = False) -> None:
    """ASCII-safe logger; routine messages are silent unless WISE_DEBUG=1."""
    if force or _DEBUG_VERBOSE:
        print("{} {}".format(LOG_PREFIX, msg))


# ---------------------------------------------------------------------------
# 1. RecoveredFile dataclass
# ---------------------------------------------------------------------------


@dataclass
class RecoveredFile:
    """Represents one recoverable/recovered item, from either a PC volume or a mobile device."""

    file_name: str
    extension: str = ""
    size_bytes: int = 0
    disk_offset: int = -1
    cluster_offset: int = -1
    signature: str = ""
    source_volume: str = ""
    mime_type: str = ""
    checksum: str = ""
    # Tier codes: excellent | partial | unrecoverable | unknown
    integrity: str = "unknown"
    integrity_label: str = ""
    integrity_score: int = 0
    integrity_reason: str = ""
    data_runs: List[Tuple[int, int]] = field(default_factory=list)
    payload: Optional[bytes] = None
    # Validated bytes from scan/Inspect — used if disk clusters are TRIM'd
    # between preview and recover. Not arbitrary raw reads.
    cached_data: Optional[bytes] = field(default=None, repr=False, compare=False)
    source_kind: str = "pc"
    original_path: str = ""
    device_id: str = ""
    local_cache_path: str = ""
    taken_at: str = ""
    taken_at_epoch: float = 0.0
    # Precise NTFS / filesystem event times (YYYY-MM-DD HH:MM:SS)
    created_at: str = ""
    created_at_epoch: float = 0.0
    deleted_at: str = ""
    deleted_at_epoch: float = 0.0
    modified_at: str = ""
    modified_at_epoch: float = 0.0
    # deleted | modified | created | taken
    event_kind: str = ""
    width: int = 0
    height: int = 0
    duration_sec: float = 0.0
    is_just_deleted: bool = False
    meta_label: str = ""

    def primary_timestamp(self) -> Tuple[str, float, str]:
        """
        Best display timestamp for the UI column (stamp, epoch, kind).

        Soft-delete / recycle (``.trashed`` / ``.pending`` / trash path): prefer
        the delete stamp so EXIF taken-date does not hide "when deleted".
        Phone Shadow / cache hits: prefer real capture/EXIF time — do NOT invent
        "deleted today" for older on-phone backups.
        """
        name_l = (self.file_name or "").lower()
        path_l = (self.original_path or "").lower().replace("\\", "/")
        soft_delete = (
            name_l.startswith(".trashed")
            or name_l.startswith(".pending")
            or "/trash" in path_l
            or "globaltrash" in path_l
            or "/recycle" in path_l
        )
        sig = (self.signature or "").lower()
        # Hot Vault / Phone Shadow orphans: show when the recoverable copy was
        # captured (delete proxy), not EXIF taken-date (phone clock may be wrong).
        if (
            self.is_just_deleted
            and sig in ("hot_vault", "phone_shadow")
            and self.deleted_at
            and self.deleted_at_epoch > 0
        ):
            return self.deleted_at, self.deleted_at_epoch, "deleted"
        if (
            soft_delete
            and self.deleted_at
            and self.deleted_at_epoch > 0
        ):
            kind = (self.event_kind or "deleted").lower()
            if kind not in ("deleted", "trashed", "pending"):
                kind = "deleted"
            return self.deleted_at, self.deleted_at_epoch, kind
        # Real capture / EXIF / MP4 mvhd first
        if self.taken_at and self.taken_at_epoch > 0:
            return self.taken_at, self.taken_at_epoch, "taken"
        # Explicit deletion only when it is NOT just "scan now"
        if self.deleted_at and self.deleted_at_epoch > 0:
            kind = (self.event_kind or "deleted").lower()
            if kind in ("deleted", "trashed", "pending"):
                return self.deleted_at, self.deleted_at_epoch, kind
        if self.modified_at and self.modified_at_epoch > 0:
            return self.modified_at, self.modified_at_epoch, self.event_kind or "modified"
        if self.created_at and self.created_at_epoch > 0:
            return self.created_at, self.created_at_epoch, self.event_kind or "created"
        if self.deleted_at and self.deleted_at_epoch > 0:
            return self.deleted_at, self.deleted_at_epoch, "discovered"
        return "", 0.0, ""

    def to_row(self) -> Dict[str, Any]:
        """Flatten this item into a plain dict suitable for a UI table row or JSON export."""
        stamp, epoch, kind = self.primary_timestamp()
        return {
            "file_name": self.file_name,
            "extension": self.extension,
            "size_bytes": self.size_bytes,
            "size_human": format_bytes(self.size_bytes),
            "disk_offset": self.disk_offset,
            "cluster_offset": self.cluster_offset,
            "signature": self.signature,
            "source_volume": self.source_volume,
            "mime_type": self.mime_type,
            "checksum": self.checksum,
            "integrity": self.integrity,
            "integrity_label": self.integrity_label,
            "integrity_score": self.integrity_score,
            "integrity_reason": self.integrity_reason,
            "data_runs": len(self.data_runs),
            "cached_bytes": len(self.cached_data or b""),
            "source_kind": self.source_kind,
            "original_path": self.original_path,
            "device_id": self.device_id,
            "local_cache_path": self.local_cache_path,
            "taken_at": self.taken_at,
            "taken_at_epoch": self.taken_at_epoch,
            "created_at": self.created_at,
            "created_at_epoch": self.created_at_epoch,
            "deleted_at": self.deleted_at,
            "deleted_at_epoch": self.deleted_at_epoch,
            "modified_at": self.modified_at,
            "modified_at_epoch": self.modified_at_epoch,
            "event_kind": kind or self.event_kind,
            "event_at": stamp,
            "event_at_epoch": epoch,
            "width": self.width,
            "height": self.height,
            "duration_sec": self.duration_sec,
            "is_just_deleted": self.is_just_deleted,
            "meta_label": self.meta_label,
        }


# ---------------------------------------------------------------------------
# Recovery integrity assessment (Green / Yellow / Red)
# ---------------------------------------------------------------------------

INTEGRITY_EXCELLENT = "excellent"
INTEGRITY_PARTIAL = "partial"
INTEGRITY_UNRECOVERABLE = "unrecoverable"
INTEGRITY_UNKNOWN = "unknown"

INTEGRITY_LABELS: Dict[str, str] = {
    INTEGRITY_EXCELLENT: "100% Fully Recoverable",
    INTEGRITY_PARTIAL: "Partial Recovery (50% Chance)",
    INTEGRITY_UNRECOVERABLE: "Unrecoverable",
    INTEGRITY_UNKNOWN: "Unknown",
}

INTEGRITY_SCORES: Dict[str, int] = {
    INTEGRITY_EXCELLENT: 100,
    INTEGRITY_PARTIAL: 50,
    INTEGRITY_UNRECOVERABLE: 0,
    INTEGRITY_UNKNOWN: 0,
}

# High-contrast integrity colors (deeper accents on light blue-white UI)
INTEGRITY_COLORS: Dict[str, Tuple[int, int, int]] = {
    INTEGRITY_EXCELLENT: (4, 120, 87),        # deep teal-green
    INTEGRITY_PARTIAL: (180, 83, 9),          # deep amber
    INTEGRITY_UNRECOVERABLE: (185, 28, 28),   # deep red
    INTEGRITY_UNKNOWN: (71, 85, 105),
}

# Full-row background tints — stronger wash so tiers read clearly
INTEGRITY_ROW_TINTS: Dict[str, Tuple[int, int, int]] = {
    INTEGRITY_EXCELLENT: (167, 243, 208),
    INTEGRITY_PARTIAL: (253, 230, 138),
    INTEGRITY_UNRECOVERABLE: (254, 202, 202),
    INTEGRITY_UNKNOWN: (226, 232, 240),
}

# Badge cell backgrounds (stronger than row tint)
INTEGRITY_BADGE_BG: Dict[str, Tuple[int, int, int]] = {
    INTEGRITY_EXCELLENT: (110, 231, 183),
    INTEGRITY_PARTIAL: (252, 211, 77),
    INTEGRITY_UNRECOVERABLE: (252, 165, 165),
    INTEGRITY_UNKNOWN: (203, 213, 225),
}


def normalize_integrity_tier(value: str) -> str:
    """Map legacy / free-form integrity strings onto the three-tier codes."""
    v = (value or "").strip().lower()
    if v in (INTEGRITY_EXCELLENT, "complete", "good", "green", "ok", "full", "100"):
        return INTEGRITY_EXCELLENT
    if v in (INTEGRITY_PARTIAL, "incomplete", "yellow", "poor", "half", "50", "metadata_only"):
        # metadata_only without bytes is usually unrecoverable; callers override.
        if v == "metadata_only":
            return INTEGRITY_UNRECOVERABLE
        return INTEGRITY_PARTIAL
    if v in (INTEGRITY_UNRECOVERABLE, "broken", "red", "failed", "none", "dead"):
        return INTEGRITY_UNRECOVERABLE
    return INTEGRITY_UNKNOWN


PREVIEW_CACHE_MAX_BYTES = 25 * 1024 * 1024  # Inspect cache (user clicked preview)
SCAN_PRECACHE_MAX_BYTES = 8 * 1024 * 1024   # Quick Scan pre-cache (memory budget)
PREVIEW_READ_MAX_BYTES = 50 * 1024 * 1024   # Max bytes loaded for a single preview


def content_looks_wiped(data: bytes) -> bool:
    """True when leading clusters look TRIM'd / zeroed (first 4KB all zero)."""
    if not data:
        return False
    sample = data[:4096]
    return bool(sample) and all(b == 0 for b in sample)


_TEXT_DOC_EXTS = {
    "txt", "csv", "log", "md", "json", "xml", "ini", "cfg", "conf",
    "html", "htm", "css", "js", "ts", "py", "bat", "cmd", "ps1", "rtf",
}
_OFFICE_ZIP_EXTS = {"docx", "xlsx", "pptx"}
_DOC_EXTS = _TEXT_DOC_EXTS | _OFFICE_ZIP_EXTS | {"pdf", "doc", "xls", "ppt"}


def _looks_like_text(data: bytes) -> bool:
    """Accept plain-text payloads (no magic header) for document recovery."""
    if not data:
        return False
    sample = data[: min(len(data), 4096)]
    if sample.startswith(b"\xef\xbb\xbf"):  # UTF-8 BOM
        sample = sample[3:]
    if not sample:
        return True
    # Reject mostly-null / binary blobs
    if sample.count(b"\x00") > max(1, len(sample) // 8):
        return False
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError:
        try:
            text = sample.decode("gbk", errors="strict")
        except UnicodeDecodeError:
            try:
                text = sample.decode("latin-1")
            except UnicodeDecodeError:
                return False
    if not text:
        return True
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(text)) >= 0.85


def image_payload_complete(data: bytes, extension: str = "") -> bool:
    """
    True when image bytes include a reliable end marker (JPEG EOI / PNG IEND / …).
    Truncated recoveries often decode the top of the photo and paint the rest gray.
    """
    if not data or len(data) < 16:
        return False
    ext = (extension or "").lower().lstrip(".")
    if not ext or ext == "bin":
        sniff, _ = sniff_payload_type(data[:64])
        ext = sniff
    if ext in ("jpg", "jpeg"):
        if data[:2] != b"\xFF\xD8":
            return False
        # EOI may be followed by padding zeros from cluster reads
        trimmed = data.rstrip(b"\x00")
        return trimmed.endswith(b"\xFF\xD9") or (b"\xFF\xD9" in trimmed[-8:])
    if ext == "png":
        return data[:8] == b"\x89PNG\r\n\x1a\n" and (
            b"IEND\xaeB`\x82" in data[-16:] or b"IEND" in data[-32:]
        )
    if ext == "gif":
        return data[:6] in (b"GIF87a", b"GIF89a") and (
            data.rstrip(b"\x00").endswith(b"\x3B") or b"\x3B" in data[-8:]
        )
    if ext == "webp":
        return data[:4] == b"RIFF" and data[8:12] == b"WEBP" and len(data) >= 16
    if ext == "bmp":
        if data[:2] != b"BM" or len(data) < 10:
            return False
        declared = struct.unpack_from("<I", data, 2)[0]
        return declared <= 0 or len(data) >= min(declared, len(data))
    # Unknown image types: accept header-only validation elsewhere
    return True


def media_bytes_are_preview_stub(item: RecoveredFile, data: Optional[bytes] = None) -> bool:
    """True when local/cached bytes are only a head sample of a larger original."""
    meta = (item.meta_label or "").lower()
    if "preview (full on recover)" in meta or "preview sample" in meta:
        return True
    declared = int(item.size_bytes or 0)
    blob = data
    if blob is None:
        blob = item.cached_data
    if blob is None and item.local_cache_path and os.path.isfile(item.local_cache_path):
        try:
            local_sz = os.path.getsize(item.local_cache_path)
        except OSError:
            local_sz = 0
        if declared > 0 and local_sz > 0 and local_sz < int(declared * 0.9):
            return True
        try:
            with open(item.local_cache_path, "rb") as fh:
                blob = fh.read(min(local_sz, PREVIEW_CACHE_MAX_BYTES + 1))
        except OSError:
            blob = b""
    if not blob:
        return False
    if declared > 0 and len(blob) < int(declared * 0.9):
        return True
    ext = (item.extension or "").lower().lstrip(".")
    if ext in IMAGE_EXTS or ext in ("jpg", "jpeg"):
        if not image_payload_complete(blob, ext):
            return True
    return False


def validate_recovered_content_detail(
    data: bytes, extension: str = ""
) -> Tuple[bool, str]:
    """
    Content guard for preview/recover. Returns (ok, reason).
    Rejects wiped clusters and verifies common file headers before display/export.
    """
    if not data:
        return False, "empty"
    if content_looks_wiped(data):
        return False, "clusters wiped (TRIM/overwrite)"
    ext = (extension or "").lower().lstrip(".")
    sniff_ext, _mime = sniff_payload_type(data[: max(64, min(len(data), 4096))])
    if not ext:
        ext = sniff_ext if sniff_ext != "bin" else ""
    if ext in ("jpg", "jpeg"):
        # Guide: SOI + next marker byte must be 0xFF
        if len(data) < 3 or data[0] != 0xFF or data[1] != 0xD8 or data[2] != 0xFF:
            return False, "invalid JPEG header"
        return True, ""
    if ext == "png":
        if data[:8] != b"\x89PNG\r\n\x1a\n":
            return False, "invalid PNG header"
        return True, ""
    if ext == "gif":
        if data[:6] not in (b"GIF87a", b"GIF89a"):
            return False, "invalid GIF header"
        return True, ""
    if ext == "bmp":
        if data[:2] != b"BM":
            return False, "invalid BMP header"
        return True, ""
    if ext == "webp":
        if not (data[:4] == b"RIFF" and len(data) >= 12 and data[8:12] == b"WEBP"):
            return False, "invalid WebP header"
        return True, ""
    if ext in ("tif", "tiff"):
        if data[:4] not in (b"II*\x00", b"MM\x00*"):
            return False, "invalid TIFF header"
        return True, ""
    if ext in ("heic", "heif", "avif"):
        head = data[:64]
        if b"ftyp" not in head:
            return False, "invalid HEIF/AVIF header"
        brands = (b"heic", b"heix", b"mif1", b"hevc", b"heif", b"avif", b"avis")
        if not any(tag in head for tag in brands):
            return False, "invalid HEIF/AVIF brand"
        return True, ""
    if ext in VIDEO_EXTS:
        if b"ftyp" in data[:64] or data[:4] == b"RIFF" or sniff_ext in VIDEO_EXTS:
            return True, ""
        return False, "invalid video header"
    if ext == "pdf":
        if data[:4] == b"%PDF" or sniff_ext == "pdf":
            return True, ""
        return False, "invalid PDF header"
    if ext in _OFFICE_ZIP_EXTS:
        if data[:4] == b"PK\x03\x04" or sniff_ext == "zip":
            return True, ""
        return False, "invalid Office (ZIP) header"
    if ext in ("doc", "xls", "ppt"):
        if data[:8] == b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1":
            return True, ""
        return False, "invalid OLE document header"
    if ext in _TEXT_DOC_EXTS or (not ext and _looks_like_text(data)):
        if _looks_like_text(data):
            return True, ""
        return False, "not readable text"
    if sniff_ext == "bin":
        return False, "unknown binary / no signature"
    if sniff_ext == ext:
        return True, ""
    return False, "extension/content mismatch"


def validate_recovered_content(data: bytes, extension: str = "") -> bool:
    """Lightweight content guard used by preview/recover flows."""
    ok, _reason = validate_recovered_content_detail(data, extension)
    return ok


def _maybe_store_cached_data(item: RecoveredFile, data: bytes, *, limit: int = PREVIEW_CACHE_MAX_BYTES) -> bool:
    """
    Cache only bytes that already passed validate_recovered_content.
    Prevents USB/SSD TRIM from wiping the only good copy between preview and recover.
    """
    if not data or len(data) > int(limit):
        return False
    ok, _ = validate_recovered_content_detail(data, item.extension)
    if not ok:
        return False
    # Never cache truncated photos as if they were complete originals.
    ext = (item.extension or "").lower().lstrip(".")
    declared = int(item.size_bytes or 0)
    if ext in ("jpg", "jpeg", "png", "gif", "webp", "bmp") or ext in IMAGE_EXTS:
        if declared > 0 and len(data) < int(declared * 0.95):
            return False
        if not image_payload_complete(data, ext):
            return False
    item.cached_data = bytes(data)
    return True


def _write_cached_data(item: RecoveredFile, dest_path: str) -> bool:
    """Prefer validated Inspect/scan cache when writing recovered files."""
    cached = item.cached_data
    if not cached:
        return False
    if media_bytes_are_preview_stub(item, cached):
        return False
    ok, _ = validate_recovered_content_detail(cached, item.extension)
    if not ok:
        item.cached_data = None
        return False
    want = int(item.size_bytes or 0)
    blob = cached if want <= 0 or want >= len(cached) else cached[:want]
    with open(dest_path, "wb") as fh:
        fh.write(blob)
    return True


def _safe_read_file_bytes(path: str, max_bytes: Optional[int] = None) -> bytes:
    if not path or not os.path.isfile(path):
        return b""
    try:
        with open(path, "rb") as fh:
            return fh.read() if not max_bytes or max_bytes <= 0 else fh.read(int(max_bytes))
    except OSError:
        return b""


def _read_volume_bytes(item: RecoveredFile, max_bytes: Optional[int] = None) -> bytes:
    if item.disk_offset < 0 or not item.source_volume or int(item.size_bytes or 0) <= 0:
        return b""
    limit = int(item.size_bytes or 0)
    if max_bytes and max_bytes > 0:
        limit = min(limit, int(max_bytes))
    handle = open_volume(item.source_volume)
    try:
        handle.seek(int(item.disk_offset))
        return handle.read(limit)
    except OSError:
        return b""
    finally:
        handle.close()


def get_preview_bytes(item: RecoveredFile, max_bytes: int = PREVIEW_READ_MAX_BYTES) -> bytes:
    """
    Read-only preview bytes (never writes the source volume).
    Priority: validated cache → local cache / original path → volume offset → ADB temp pull.
    """
    cached = item.cached_data or b""
    if cached:
        return cached[: int(max_bytes)]
    if item.source_kind == "mobile" and item.device_id and item.original_path.startswith("/"):
        local = _safe_read_file_bytes(item.local_cache_path, max_bytes=max_bytes)
        if local:
            return local
        client = AdbClient()
        if not client.available():
            try:
                client.adb_path = ensure_local_adb()
            except Exception:
                return b""
        tmp_path = ""
        try:
            fd, tmp_path = tempfile.mkstemp(
                prefix="wise_preview_",
                suffix=os.path.splitext(item.file_name or "")[1] or ".bin",
            )
            os.close(fd)
            timeout = min(90, _pull_timeout_for_size(int(item.size_bytes or max_bytes)))
            if client.pull(item.device_id, item.original_path, tmp_path, timeout=timeout):
                return _safe_read_file_bytes(tmp_path, max_bytes=max_bytes)
        except Exception:
            return b""
        finally:
            if tmp_path and os.path.isfile(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
        return b""
    local = _safe_read_file_bytes(item.local_cache_path, max_bytes=max_bytes)
    if local:
        return local
    src = _safe_read_file_bytes(item.original_path, max_bytes=max_bytes)
    if src:
        return src
    return _read_volume_bytes(item, max_bytes=max_bytes)


class PreviewEngine:
    """Read-only preview loader: cache → local/source path → volume; validate before cache."""

    max_preview_bytes = PREVIEW_READ_MAX_BYTES

    @staticmethod
    def load_file_data(
        item: RecoveredFile, max_bytes: int = PREVIEW_READ_MAX_BYTES
    ) -> bytes:
        data = get_preview_bytes(
            item, max_bytes=max(1, int(max_bytes or PREVIEW_READ_MAX_BYTES))
        )
        if not data:
            item.cached_data = None
            return b""
        ok, _reason = validate_recovered_content_detail(data, item.extension)
        if not ok:
            item.cached_data = None
            return data
        if len(data) <= PREVIEW_CACHE_MAX_BYTES:
            _maybe_store_cached_data(item, data, limit=PREVIEW_CACHE_MAX_BYTES)
        return data


def _load_payload_sample(item: RecoveredFile, head: int = 65536, tail: int = 65536) -> Tuple[bytes, bytes, int]:
    """
    Return (head_bytes, tail_bytes, total_size) from payload or local cache.
    Empty tuples when nothing is readable.
    """
    if item.cached_data:
        data = item.cached_data
        n = len(data)
        return data[:head], data[max(0, n - tail):], n
    if item.payload:
        data = item.payload
        n = len(data)
        return data[:head], data[max(0, n - tail):], n

    path = item.local_cache_path
    if path and os.path.isfile(path):
        try:
            n = os.path.getsize(path)
            with open(path, "rb") as fh:
                head_bytes = fh.read(head)
                tail_bytes = b""
                if n > 0:
                    fh.seek(max(0, n - tail))
                    tail_bytes = fh.read(tail)
            return head_bytes, tail_bytes, n
        except OSError:
            return b"", b"", 0

    return b"", b"", int(item.size_bytes or 0)


def _header_matches(ext: str, head: bytes) -> bool:
    if not head:
        return False
    ext = (ext or "").lower().lstrip(".")
    # Plain-text / config docs have no binary magic — printable body IS the header.
    if ext in _TEXT_DOC_EXTS:
        return _looks_like_text(head)
    sniffed, _ = sniff_payload_type(head)
    if sniffed != "bin" and (not ext or sniffed == ext or (ext in ("jpg", "jpeg") and sniffed in ("jpg", "jpeg"))):
        return True
    # Explicit fallbacks for common types
    if ext in ("jpg", "jpeg") and head[:3] == b"\xFF\xD8\xFF":
        return True
    if ext == "png" and head[:8] == b"\x89PNG\r\n\x1a\n":
        return True
    if ext == "pdf" and head[:5] == b"%PDF-":
        return True
    if ext in ("zip", "docx", "xlsx", "pptx", "apk") and head[:4] == b"PK\x03\x04":
        return True
    if ext in ("doc", "xls", "ppt") and head[:8] == b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1":
        return True
    if ext in ("mp4", "mov", "m4v") and b"ftyp" in head[:32]:
        return True
    if ext == "avi" and len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"AVI ":
        return True
    if ext in ("mkv", "webm") and head.startswith(b"\x1A\x45\xDF\xA3"):
        return True
    if ext == "gif" and head[:6] in (b"GIF87a", b"GIF89a"):
        return True
    if ext == "webp" and head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return True
    if ext == "bmp" and head[:2] == b"BM":
        return True
    return False


def _footer_complete(ext: str, head: bytes, tail: bytes, total_size: int) -> Optional[bool]:
    """
    Return True if footer/structure looks complete, False if clearly incomplete,
    None if the type has no reliable footer check.
    """
    ext = (ext or "").lower().lstrip(".")
    blob = head if total_size <= len(head) else (head + tail)

    if ext in ("jpg", "jpeg"):
        if not head.startswith(b"\xFF\xD8"):
            return False
        return tail.endswith(b"\xFF\xD9") or blob.rstrip(b"\x00").endswith(b"\xFF\xD9")

    if ext == "png":
        if not head.startswith(b"\x89PNG\r\n\x1a\n"):
            return False
        return b"IEND" in tail or b"IEND\xaeB`\x82" in blob[-16:]

    if ext == "pdf":
        return b"%%EOF" in tail or b"%%EOF" in blob[-1024:]

    if ext in ("zip", "docx", "xlsx", "apk"):
        return b"PK\x05\x06" in tail or b"PK\x05\x06" in blob[-256:]

    if ext in ("mp4", "mov", "m4v"):
        if b"ftyp" not in head[:64]:
            return False
        return total_size >= 1024

    if ext == "avi":
        if not (len(head) >= 12 and head[:4] == b"RIFF" and head[8:12] == b"AVI "):
            return False
        return b"idx1" in tail or b"idx1" in blob[-65536:] or total_size >= 1024

    if ext in ("mkv", "webm"):
        if not head.startswith(b"\x1A\x45\xDF\xA3"):
            return False
        return total_size >= 1024

    if ext == "gif":
        return tail.endswith(b"\x3B") or b"\x3B" in tail[-8:]

    return None


def _apply_integrity(item: RecoveredFile, tier: str, reason: str) -> RecoveredFile:
    tier = normalize_integrity_tier(tier)
    if tier == INTEGRITY_UNKNOWN:
        tier = INTEGRITY_PARTIAL
    item.integrity = tier
    item.integrity_label = INTEGRITY_LABELS.get(tier, INTEGRITY_LABELS[INTEGRITY_PARTIAL])
    item.integrity_score = INTEGRITY_SCORES.get(tier, 50)
    item.integrity_reason = reason
    return item


def assess_recovery_integrity(item: RecoveredFile) -> RecoveredFile:
    """
    Evaluate recovery chance for a PC or Mobile item and set:
      integrity / integrity_label / integrity_score / integrity_reason

    Green  (excellent):      clusters intact / header+footer match / fully pulled
    Yellow (partial):        header OK but truncated / partial overwrite
    Red    (unrecoverable):  no readable data / broken cluster map / overwrite
    """
    head, tail, readable_size = _load_payload_sample(item)
    ext = (item.extension or "").lower().lstrip(".")
    if not ext and head:
        ext, _ = sniff_payload_type(head)
        if ext != "bin":
            item.extension = ext

    declared = int(item.size_bytes or 0)
    has_bytes = bool(head) or (item.local_cache_path and os.path.isfile(item.local_cache_path))
    has_runs = bool(item.data_runs)
    valid_runs = [r for r in (item.data_runs or []) if r and r[0] >= 0 and r[1] > 0]
    broken_runs = has_runs and not valid_runs

    # --- Unrecoverable: no content and broken / missing map ---
    if not has_bytes and (broken_runs or (item.signature == "mft" and not has_runs and item.disk_offset < 0)):
        return _apply_integrity(
            item,
            INTEGRITY_UNRECOVERABLE,
            "MFT/cluster map broken and no readable payload remains (fully overwritten).",
        )

    if not has_bytes and declared <= 0 and item.disk_offset < 0 and not item.original_path:
        return _apply_integrity(
            item,
            INTEGRITY_UNRECOVERABLE,
            "No payload, cache, disk offset, or remote path — nothing to recover.",
        )

    if not has_bytes and item.source_kind == "mobile":
        return _apply_integrity(
            item,
            INTEGRITY_UNRECOVERABLE,
            "ADB pull failed or remote file is empty/inaccessible.",
        )

    if not has_bytes and item.signature == "mft":
        return _apply_integrity(
            item,
            INTEGRITY_UNRECOVERABLE,
            "Deleted MFT entry found but clusters could not be read (overwritten).",
        )

    if not has_bytes:
        return _apply_integrity(
            item,
            INTEGRITY_UNRECOVERABLE,
            "No readable file bytes available for recovery.",
        )

    # Documents / tiny just-deleted text files: they have no JPEG-style magic.
    # Old logic treated "no magic + size < 64" as overwritten — wrongly marking
    # intact 222.txt (3 bytes "111") as Unrecoverable even when preview works.
    probe = item.cached_data or head
    doc_truncated = bool(
        declared > 0 and readable_size > 0 and readable_size < int(declared * 0.85)
    )
    if probe and (
        ext in _TEXT_DOC_EXTS
        or ext in _DOC_EXTS
        or validate_recovered_content(probe, ext or item.extension)
    ):
        text_ok = ext in _TEXT_DOC_EXTS and _looks_like_text(probe)
        doc_ok = validate_recovered_content(probe, ext or item.extension)
        full_enough = (
            declared <= 0
            or readable_size >= int(declared * 0.9)
            or (declared > 0 and readable_size >= min(declared, len(probe)))
        )
        if (text_ok or doc_ok) and full_enough and not doc_truncated:
            return _apply_integrity(
                item,
                INTEGRITY_EXCELLENT,
                "Document/text bytes fully readable (validated) — ready to recover.",
            )
        if text_ok or doc_ok:
            return _apply_integrity(
                item,
                INTEGRITY_PARTIAL,
                "Document/text bytes readable but shorter than declared size.",
            )

    # --- Structural checks on readable bytes ---
    header_ok = _header_matches(ext, head)
    footer_state = _footer_complete(ext, head, tail, readable_size)

    size_ratio = 1.0
    if declared > 0 and readable_size > 0:
        size_ratio = min(readable_size, declared) / float(max(declared, readable_size))

    truncated = False
    if declared > 0 and readable_size > 0 and readable_size < int(declared * 0.85):
        truncated = True
    if footer_state is False:
        truncated = True

    # Carved with explicit complete/partial legacy flags still present
    legacy = (item.integrity or "").lower()

    # Gallery list-thumbs (e.g. Vivo 135x135) must never score Green
    if _is_tiny_image_thumbnail(item) or (
        (item.signature or "").lower() == "media_cache"
        and _image_max_edge(item) > 0
        and _image_max_edge(item) <= 400
    ):
        return _apply_integrity(
            item,
            INTEGRITY_PARTIAL,
            "Gallery thumbnail only (~{}x{}), not original camera resolution.".format(
                item.width or "?", item.height or "?"
            ),
        )

    if broken_runs and truncated:
        return _apply_integrity(
            item,
            INTEGRITY_UNRECOVERABLE,
            "Cluster runs invalid and payload truncated — sectors overwritten.",
        )

    # Only treat tiny non-document blobs without magic as overwritten.
    # Text/docs already handled above.
    if not header_ok and readable_size < 64 and ext not in _TEXT_DOC_EXTS and ext not in _DOC_EXTS:
        return _apply_integrity(
            item,
            INTEGRITY_UNRECOVERABLE,
            "File header missing/corrupt; core sectors overwritten.",
        )

    if not header_ok:
        return _apply_integrity(
            item,
            INTEGRITY_PARTIAL,
            "Bytes present but magic header does not match expected type (partial overwrite).",
        )

    # Header OK from here
    if footer_state is True and not truncated and size_ratio >= 0.9:
        reason = "Header and footer signatures match; readable size intact."
        if item.source_kind == "mobile":
            reason = "Mobile file pulled intact; header/footer validated."
        elif item.signature == "mft":
            reason = "MFT data runs readable with intact file signature (0% overwrite detected)."
        elif item.signature in CARVE_SIGNATURES or legacy in ("complete", INTEGRITY_EXCELLENT):
            reason = "Raw carve: matching header + complete footer (e.g. JPEG SOI/EOI)."
        return _apply_integrity(item, INTEGRITY_EXCELLENT, reason)

    if footer_state is True and truncated:
        return _apply_integrity(
            item,
            INTEGRITY_PARTIAL,
            "Footer found but size is short of declared length — possible partial overwrite.",
        )

    if footer_state is False:
        return _apply_integrity(
            item,
            INTEGRITY_PARTIAL,
            "Valid header but missing/incomplete footer — may recover only part of the media.",
        )

    # Types without footer (mp4 etc.) or unknown footer — including small intact docs
    if truncated or size_ratio < 0.85:
        return _apply_integrity(
            item,
            INTEGRITY_PARTIAL,
            "Header valid but data length incomplete (partial cluster overwrite likely).",
        )

    # Small intact files (e.g. 3-byte txt) with valid "header" (text body)
    if header_ok and readable_size > 0 and (declared <= 0 or readable_size >= int(declared * 0.9)):
        reason = "Content validated and fully readable — ready to recover."
        if item.source_kind == "mobile":
            reason = "Mobile file pulled successfully with valid header."
        elif item.signature == "pytsk_unalloc":
            reason = "Deleted file extracted from unallocated FS entry — content intact."
        return _apply_integrity(item, INTEGRITY_EXCELLENT, reason)

    if readable_size >= 256 and header_ok:
        reason = "Header validated and readable body present."
        if item.source_kind == "mobile":
            reason = "Mobile file pulled successfully with valid header."
        return _apply_integrity(item, INTEGRITY_EXCELLENT, reason)

    return _apply_integrity(
        item,
        INTEGRITY_PARTIAL,
        "Limited readable data; recovery chance uncertain.",
    )


def assess_all_integrity(items: Sequence[RecoveredFile]) -> List[RecoveredFile]:
    """Run integrity assessment on every item (mutates and returns the same list)."""
    out: List[RecoveredFile] = []
    for item in items:
        out.append(assess_recovery_integrity(item))
    return out



# ---------------------------------------------------------------------------
# 2. UAC helpers
# ---------------------------------------------------------------------------


def is_admin() -> bool:
    """Return True if the current process already has administrator/root rights."""
    if os.name != "nt":
        try:
            return os.geteuid() == 0  # type: ignore[attr-defined]
        except AttributeError:
            return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def ensure_admin(relaunch: bool = True, exit_parent: bool = False) -> bool:
    """
    Ensure the current process has administrator rights.

    Returns True if already elevated. If not elevated and relaunch=True,
    attempts to relaunch this same script via ShellExecuteW's "runas" verb
    (triggers the Windows UAC prompt).

    IMPORTANT: this function NEVER calls sys.exit() when exit_parent is
    False; it always returns control to the caller so a GUI/CLI can decide
    how to proceed with an unelevated process.
    """
    if is_admin():
        return True

    if not relaunch:
        log("Administrator privileges are required but relaunch=False; continuing unelevated.")
        return False

    if os.name != "nt":
        log("Elevation relaunch is only supported on Windows; continuing unelevated.")
        return False

    try:
        params = " ".join('"{}"'.format(a) for a in sys.argv[1:])
        script = os.path.abspath(sys.argv[0])
        executable = sys.executable

        shell32 = ctypes.windll.shell32
        shell32.ShellExecuteW.restype = ctypes.c_void_p
        ret = shell32.ShellExecuteW(
            None, "runas", executable, '"{}" {}'.format(script, params), None, 1
        )
        ret_val = 0 if ret is None else int(ret)

        if ret_val <= 32:
            log("Elevation request was declined or failed (ShellExecuteW returned {}).".format(ret_val))
            if exit_parent:
                sys.exit(1)
            return False

        log("Relaunched elevated process; this instance will continue unelevated.")
        if exit_parent:
            sys.exit(0)
        return False
    except Exception as exc:
        log("Failed to relaunch elevated: {}".format(exc))
        if exit_parent:
            sys.exit(1)
        return False


# ---------------------------------------------------------------------------
# 3. Volume helpers
# ---------------------------------------------------------------------------


def normalize_volume(vol: str) -> str:
    """Normalize 'C', 'C:', 'C:\\', or '\\\\.\\C:' into the device path '\\\\.\\C:'."""
    v = vol.strip()
    if v.startswith("\\\\.\\"):
        return v
    v = v.rstrip("\\/")
    if len(v) == 1 and v.isalpha():
        v = v + ":"
    if len(v) == 2 and v[1] == ":":
        return "\\\\.\\{}".format(v.upper())
    return v


def volume_letter(vol: str) -> str:
    """Extract just the drive letter (e.g. 'C') from any volume representation."""
    v = vol.strip().rstrip("\\/")
    if v.startswith("\\\\.\\"):
        v = v[4:]
    v = v.rstrip(":")
    return v[:1].upper() if v else ""


GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3


def open_volume(vol: str):
    """
    Open a raw volume or physical drive for binary reading.

    Accepts 'C', 'C:', '\\\\.\\C:', or '\\\\.\\PhysicalDriveN'. Returns a
    standard Python file object (mode 'rb', unbuffered) backed by the
    underlying OS handle so callers can seek()/read() as usual.
    """
    if vol.upper().startswith("\\\\.\\PHYSICALDRIVE"):
        path = vol
    else:
        path = normalize_volume(vol)

    if os.name != "nt":
        return open(path, "rb")

    kernel32 = ctypes.windll.kernel32
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]

    handle = kernel32.CreateFileW(
        path,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    INVALID = ctypes.c_void_p(-1).value
    if handle is None or handle == 0 or handle == INVALID:
        raise OSError("Unable to open volume {} (error {}).".format(path, ctypes.GetLastError()))

    import msvcrt

    fd = msvcrt.open_osfhandle(int(handle), os.O_RDONLY)
    return os.fdopen(fd, "rb", buffering=0)


# FSCTL_LOCK_VOLUME / unlock — used only as a soft nudge; flush is primary.
FSCTL_LOCK_VOLUME = 0x00090018
FSCTL_UNLOCK_VOLUME = 0x0009001C
GENERIC_READ_WRITE = 0xC0000000


def flush_volume_caches(vol: str) -> bool:
    """
    Force Windows to commit cached NTFS metadata (including recent delete
    records) to the physical volume before we read \\\\.\\X:.

    Opens the logical volume with share-read/write, calls FlushFileBuffers,
    then closes. Safe no-op on non-Windows or on failure (scan still proceeds).
    """
    if os.name != "nt":
        try:
            path = normalize_volume(vol)
            with open(path, "rb") as fh:
                os.fsync(fh.fileno())
            return True
        except OSError:
            return False

    path = normalize_volume(vol)
    letter = volume_letter(vol)
    # Also touch the mount root so the FS driver drains dirty metadata.
    root = "{}:\\".format(letter) if letter else None

    kernel32 = ctypes.windll.kernel32
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.FlushFileBuffers.argtypes = [ctypes.c_void_p]
    kernel32.FlushFileBuffers.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.DeviceIoControl.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_void_p,
    ]
    kernel32.DeviceIoControl.restype = ctypes.c_int

    flushed = False
    INVALID = ctypes.c_void_p(-1).value

    # 1) Flush the volume device handle
    h = kernel32.CreateFileW(
        path,
        GENERIC_READ | 0x40000000,  # GENERIC_WRITE bit for FlushFileBuffers
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    if h and h != 0 and h != INVALID:
        try:
            if kernel32.FlushFileBuffers(h):
                flushed = True
                log("FlushFileBuffers OK on {}.".format(path))
            else:
                log(
                    "FlushFileBuffers returned false on {} (err={}); continuing.".format(
                        path, ctypes.GetLastError()
                    )
                )
            # Soft lock/unlock nudge — ignore failures (volume in use is normal)
            returned = ctypes.c_uint32(0)
            kernel32.DeviceIoControl(
                h, FSCTL_LOCK_VOLUME, None, 0, None, 0, ctypes.byref(returned), None
            )
            kernel32.DeviceIoControl(
                h, FSCTL_UNLOCK_VOLUME, None, 0, None, 0, ctypes.byref(returned), None
            )
        finally:
            kernel32.CloseHandle(h)
    else:
        log("Could not open {} for flush (err={}).".format(path, ctypes.GetLastError()))

    # 2) Sync a directory handle on the mount point (forces FS metadata writeback)
    if root and os.path.isdir(root):
        FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
        dh = kernel32.CreateFileW(
            root.rstrip("\\"),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
        if dh and dh != 0 and dh != INVALID:
            try:
                if kernel32.FlushFileBuffers(dh):
                    flushed = True
            finally:
                kernel32.CloseHandle(dh)

    return flushed


def force_pc_pre_scan_sync(vol: str) -> bool:
    """
    Best-effort NTFS metadata/data writeback immediately before raw carving.

    ``fsutil behavior set disablelastaccess`` is intentionally not used: it
    changes a persistent NTFS policy and does not flush cached delete metadata.
    FlushFileBuffers plus the existing soft FSCTL lock/unlock is the relevant,
    non-destructive mechanism.
    """
    first = flush_volume_caches(vol)
    time.sleep(0.15)
    second = flush_volume_caches(vol)
    return first or second


def volume_boundary_bytes(vol: str) -> int:
    """Return the logical volume boundary used by full-drive raw fallback."""
    letter = volume_letter(vol)
    if letter:
        try:
            return int(shutil.disk_usage("{}:\\".format(letter)).total)
        except OSError:
            pass
    return 0


# Win32 GetDriveTypeW values
DRIVE_UNKNOWN = 0
DRIVE_NO_ROOT = 1
DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
DRIVE_CDROM = 5
DRIVE_RAMDISK = 6


def list_fixed_drives() -> List[str]:
    """
    Return drive letters for volumes the PC scanner can open.

    Includes fixed disks (HDD/SSD partitions) and removable USB / SD volumes.
    Excludes CD-ROM and network shares (not useful for NTFS MFT recovery).
    """
    drives: List[str] = []
    if os.name != "nt":
        return drives

    kernel32 = ctypes.windll.kernel32
    bitmask = kernel32.GetLogicalDrives()
    for i in range(26):
        if not (bitmask & (1 << i)):
            continue
        letter = chr(ord("A") + i)
        root = "{}:\\".format(letter)
        drive_type = int(kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)))
        if drive_type in (DRIVE_FIXED, DRIVE_REMOVABLE):
            drives.append(letter)
    return drives


def drive_type_label(letter: str) -> str:
    """Short label for UI: Fixed / USB / Other."""
    if os.name != "nt" or not letter:
        return ""
    root = "{}:\\".format(letter[0].upper())
    try:
        dt = int(ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)))
    except Exception:
        return ""
    if dt == DRIVE_FIXED:
        return "Fixed"
    if dt == DRIVE_REMOVABLE:
        return "USB"
    if dt == DRIVE_REMOTE:
        return "Network"
    if dt == DRIVE_CDROM:
        return "CD/DVD"
    return ""


def drive_volume_label(letter: str) -> str:
    """Windows volume label (e.g. 'Windows', 'Data'), or empty if unnamed."""
    if os.name != "nt" or not letter:
        return ""
    root = "{}:\\".format(letter[0].upper())
    try:
        buf = ctypes.create_unicode_buffer(261)
        serial = ctypes.c_uint32()
        max_comp = ctypes.c_uint32()
        flags = ctypes.c_uint32()
        fs_name = ctypes.create_unicode_buffer(261)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(root),
            buf,
            261,
            ctypes.byref(serial),
            ctypes.byref(max_comp),
            ctypes.byref(flags),
            fs_name,
            261,
        )
        if ok and buf.value:
            return str(buf.value).strip()
    except Exception:
        pass
    return ""


def format_drive_display_name(letter: str) -> str:
    """
    Human-friendly drive row for the UI, e.g.:
      C:  Windows  ·  Fixed  ·  476 GB
      E:  USB Drive  ·  USB  ·  29.8 GB
    """
    L = (letter or "C")[0].upper()
    kind = drive_type_label(L) or "Disk"
    label = drive_volume_label(L)
    if not label:
        if kind == "USB":
            label = "USB Drive"
        elif L == "C":
            label = "System"
        else:
            label = "Local Disk"
    size_txt = ""
    try:
        total = shutil.disk_usage("{}:\\".format(L)).total
        size_txt = format_bytes(total)
    except OSError:
        size_txt = ""
    parts = ["{}:".format(L), label, kind]
    if size_txt:
        parts.append(size_txt)
    return "  ·  ".join(parts)


def format_bytes(num: float) -> str:
    """Human-readable byte size, e.g. 1536 -> '1.50 KB'."""
    n = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(n) < 1024.0:
            if unit == "B":
                return "{:.0f} {}".format(n, unit)
            return "{:.2f} {}".format(n, unit)
        n /= 1024.0
    return "{:.2f} EB".format(n)


# ---------------------------------------------------------------------------
# 4. Signature carving table
# ---------------------------------------------------------------------------

CARVE_SIGNATURES: Dict[str, Dict[str, Any]] = {
    "jpg": {
        "header": [b"\xFF\xD8\xFF"],
        "footer": b"\xFF\xD9",
        "extension": "jpg",
        "mime_type": "image/jpeg",
        "max_size": 60 * 1024 * 1024,
        "offset_match": 0,
    },
    "png": {
        "header": [b"\x89PNG\r\n\x1a\n"],
        "footer": b"IEND\xaeB`\x82",
        "extension": "png",
        "mime_type": "image/png",
        "max_size": 60 * 1024 * 1024,
        "offset_match": 0,
    },
    "pdf": {
        "header": [b"%PDF-"],
        "footer": b"%%EOF",
        "extension": "pdf",
        "mime_type": "application/pdf",
        "max_size": 200 * 1024 * 1024,
        "offset_match": 0,
    },
    "zip": {
        "header": [b"PK\x03\x04"],
        "footer": b"PK\x05\x06",
        "extension": "zip",
        "mime_type": "application/zip",
        "max_size": 500 * 1024 * 1024,
        "offset_match": 0,
    },
    # ISO BMFF (MP4 / MOV / M4V) — size-prefixed ftyp box + generic ftyp@+4
    "mp4": {
        "headers": [
            (b"\x00\x00\x00\x18ftyp", 0),
            (b"\x00\x00\x00\x20ftyp", 0),
            (b"\x00\x00\x00\x1Cftyp", 0),
            (b"\x00\x00\x00\x14ftyp", 0),
            (b"ftyp", 4),
        ],
        "footer": None,
        "extension": "mp4",
        "mime_type": "video/mp4",
        "max_size": 2 * 1024 * 1024 * 1024,
    },
    # AVI: RIFF....AVI
    "avi": {
        "header": [b"RIFF"],
        "confirm": b"AVI ",
        "confirm_offset": 8,
        "footer": b"idx1",
        "extension": "avi",
        "mime_type": "video/x-msvideo",
        "max_size": 2 * 1024 * 1024 * 1024,
        "offset_match": 0,
    },
    # Matroska / WebM container (EBML)
    "mkv": {
        "header": [b"\x1A\x45\xDF\xA3"],
        "footer": None,
        "extension": "mkv",
        "mime_type": "video/x-matroska",
        "max_size": 4 * 1024 * 1024 * 1024,
        "offset_match": 0,
    },
}


def _iter_signature_headers(sig: Dict[str, Any]) -> Iterator[Tuple[bytes, int]]:
    """Yield (header_bytes, offset_match) for a carve signature entry."""
    if "headers" in sig:
        for header, offset_match in sig["headers"]:
            yield header, int(offset_match)
        return
    offset_match = int(sig.get("offset_match", 0))
    for header in sig.get("header") or []:
        yield header, offset_match


def _signature_confirmed(buffer: bytes, start: int, sig: Dict[str, Any]) -> bool:
    """Optional secondary magic check (e.g. RIFF + AVI )."""
    confirm = sig.get("confirm")
    if not confirm:
        return True
    off = int(sig.get("confirm_offset", 0))
    abs_off = start + off
    if abs_off < 0 or abs_off + len(confirm) > len(buffer):
        return False
    return buffer[abs_off:abs_off + len(confirm)] == confirm


def _refine_video_extension(payload_head: bytes, default_ext: str) -> str:
    """Distinguish MP4 vs MOV (and WebM vs MKV) from brand / EBML DocType."""
    ext = (default_ext or "mp4").lower()
    if len(payload_head) >= 12 and b"ftyp" in payload_head[:12]:
        brand = payload_head[8:12] if payload_head[4:8] == b"ftyp" else (
            payload_head[8:12] if len(payload_head) >= 12 else b""
        )
        # When header is size+ftyp, brand sits at bytes 8..12
        if payload_head[4:8] == b"ftyp":
            brand = payload_head[8:12]
        if brand in (b"qt  ", b"QT  "):
            return "mov"
        return "mp4" if ext in ("mp4", "mov", "m4v") else ext
    if payload_head.startswith(b"\x1A\x45\xDF\xA3"):
        # Look for DocType "webm" vs "matroska"
        sample = payload_head[:256].lower()
        if b"webm" in sample:
            return "webm"
        return "mkv"
    if len(payload_head) >= 12 and payload_head[:4] == b"RIFF" and payload_head[8:12] == b"AVI ":
        return "avi"
    return ext


# ---------------------------------------------------------------------------
# 5. Payload sniffing
# ---------------------------------------------------------------------------

IMAGE_EXTS = {"jpg", "jpeg", "png", "gif", "bmp", "heic", "webp", "tiff", "tif", "svg", "ico", "raw", "cr2", "nef", "dng"}
VIDEO_EXTS = {"mp4", "mov", "m4v", "avi", "mkv", "webm", "3gp", "wmv", "flv", "mpeg", "mpg", "ts", "m2ts"}
AUDIO_EXTS = {"mp3", "wav", "m4a", "flac", "aac", "ogg", "wma", "aiff", "opus"}
MEDIA_EXTS = IMAGE_EXTS | VIDEO_EXTS | AUDIO_EXTS
ARCHIVE_EXTS = {"zip", "rar", "7z", "tar", "gz", "bz2", "xz", "iso", "cab"}
# All common user files we should surface after Delete / Shift+Delete — not just
# a couple of example names. System junk is filtered separately.
USER_FILE_EXTS = MEDIA_EXTS | _DOC_EXTS | ARCHIVE_EXTS | {
    "psd", "ai", "eps", "sketch", "fig",
    "sqlite", "db", "mdb",
    "eml", "msg", "oft",
    "apk", "ipa",
    "torrent",
    "vcf", "ics",
    "numbers", "pages", "key",
}


def _is_user_file_ext(ext: str) -> bool:
    e = (ext or "").lower().lstrip(".")
    return bool(e) and e in USER_FILE_EXTS

_SNIFF_TABLE: Tuple[Tuple[bytes, int, str, str], ...] = (
    (b"\xFF\xD8\xFF", 0, "jpg", "image/jpeg"),
    (b"\x89PNG\r\n\x1a\n", 0, "png", "image/png"),
    (b"GIF87a", 0, "gif", "image/gif"),
    (b"GIF89a", 0, "gif", "image/gif"),
    (b"BM", 0, "bmp", "image/bmp"),
    (b"%PDF-", 0, "pdf", "application/pdf"),
    (b"PK\x03\x04", 0, "zip", "application/zip"),
    (b"\x1A\x45\xDF\xA3", 0, "mkv", "video/x-matroska"),
    (b"ftyp", 4, "mp4", "video/mp4"),
    (b"ID3", 0, "mp3", "audio/mpeg"),
)


def sniff_payload_type(payload: bytes) -> Tuple[str, str]:
    """
    Inspect the leading bytes of a payload and return (extension, mime_type).
    Falls back to ('bin', 'application/octet-stream') when unrecognized.
    """
    if not payload:
        return "bin", "application/octet-stream"

    if len(payload) >= 12 and payload[:4] == b"RIFF":
        kind = payload[8:12]
        if kind == b"WEBP":
            return "webp", "image/webp"
        if kind == b"AVI ":
            return "avi", "video/x-msvideo"
        if kind == b"WAVE":
            return "wav", "audio/wav"

    if payload.startswith(b"\x1A\x45\xDF\xA3"):
        sample = payload[:256].lower()
        if b"webm" in sample:
            return "webm", "video/webm"
        return "mkv", "video/x-matroska"

    # Size-prefixed ftyp (MP4/MOV) — bytes 4..8 == ftyp
    if len(payload) >= 12 and payload[4:8] == b"ftyp":
        brand = payload[8:12]
        if brand in (b"qt  ", b"QT  "):
            return "mov", "video/quicktime"
        return "mp4", "video/mp4"

    for marker, marker_offset, ext, mime in _SNIFF_TABLE:
        end = marker_offset + len(marker)
        if len(payload) >= end and payload[marker_offset:end] == marker:
            if ext == "mp4" and len(payload) >= marker_offset + 8:
                brand = payload[marker_offset + 4: marker_offset + 8]
                if brand in (b"qt  ", b"QT  "):
                    return "mov", "video/quicktime"
            return ext, mime

    return "bin", "application/octet-stream"


def apply_sniff_to_item(item: RecoveredFile) -> RecoveredFile:
    """Re-detect item's real file type from its payload/cache file, then run metadata enrichment."""
    payload = item.cached_data or item.payload
    if payload is None and item.local_cache_path and os.path.isfile(item.local_cache_path):
        try:
            with open(item.local_cache_path, "rb") as fh:
                payload = fh.read(65536)
        except OSError:
            payload = None

    if payload:
        ext, mime = sniff_payload_type(payload)
        if ext != "bin":
            item.extension = ext
            item.mime_type = mime
            base, _ = os.path.splitext(item.file_name)
            item.file_name = "{}.{}".format(base, ext)

    return enrich_recovered_item(item)


# ---------------------------------------------------------------------------
# 6. EXIF / PNG / MP4 metadata extraction
# ---------------------------------------------------------------------------


def _parse_exif_datetime(value: str) -> Optional[datetime]:
    value = value.strip().strip("\x00")
    for fmt in ("%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    return None


def _read_jpeg_dimensions(data: bytes) -> Tuple[int, int]:
    """Walk JPEG markers looking for a Start-Of-Frame segment to read width/height."""
    i = 2
    n = len(data)
    sof_markers = (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF)
    while i + 4 <= n:
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker == 0xD8 or marker == 0x01 or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        if marker == 0xD9:
            break
        if i + 4 > n:
            break
        seg_len = struct.unpack(">H", data[i + 2:i + 4])[0]
        if marker in sof_markers and i + 9 <= n:
            height = struct.unpack(">H", data[i + 5:i + 7])[0]
            width = struct.unpack(">H", data[i + 7:i + 9])[0]
            return width, height
        i += 2 + seg_len
    return 0, 0


def extract_jpeg_meta(payload: bytes) -> Dict[str, Any]:
    """Parse basic EXIF (DateTimeOriginal, width/height) out of a JPEG byte payload."""
    meta: Dict[str, Any] = {"width": 0, "height": 0, "taken_at": None}
    if not payload or payload[:2] != b"\xFF\xD8":
        return meta

    meta["width"], meta["height"] = _read_jpeg_dimensions(payload)

    idx = payload.find(b"Exif\x00\x00")
    if idx == -1:
        return meta
    tiff_start = idx + 6
    if tiff_start + 8 > len(payload):
        return meta

    endian = payload[tiff_start:tiff_start + 2]
    if endian == b"II":
        fmt_prefix = "<"
    elif endian == b"MM":
        fmt_prefix = ">"
    else:
        return meta

    try:
        ifd_offset = struct.unpack(fmt_prefix + "I", payload[tiff_start + 4:tiff_start + 8])[0]
    except struct.error:
        return meta

    def read_ifd(offset: int) -> Dict[int, Any]:
        entries: Dict[int, Any] = {}
        abs_off = tiff_start + offset
        if abs_off + 2 > len(payload):
            return entries
        try:
            count = struct.unpack(fmt_prefix + "H", payload[abs_off:abs_off + 2])[0]
        except struct.error:
            return entries
        pos = abs_off + 2
        type_sizes = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 9: 4, 10: 8}
        for _ in range(count):
            if pos + 12 > len(payload):
                break
            tag, typ, cnt = struct.unpack(fmt_prefix + "HHI", payload[pos:pos + 8])
            value_bytes = payload[pos + 8:pos + 12]
            size = type_sizes.get(typ, 1) * max(cnt, 1)
            if size <= 4:
                raw = value_bytes
            else:
                try:
                    voff = struct.unpack(fmt_prefix + "I", value_bytes)[0]
                except struct.error:
                    voff = 0
                raw = payload[tiff_start + voff:tiff_start + voff + size]

            value: Any
            if typ == 2:
                value = raw.split(b"\x00")[0].decode("ascii", errors="ignore")
            elif typ == 3 and len(raw) >= 2:
                value = struct.unpack(fmt_prefix + "H", raw[:2])[0]
            elif typ == 4 and len(raw) >= 4:
                value = struct.unpack(fmt_prefix + "I", raw[:4])[0]
            else:
                value = raw
            entries[tag] = value
            pos += 12
        return entries

    ifd0 = read_ifd(ifd_offset)

    exif_entries: Dict[int, Any] = {}
    exif_ifd_ptr = ifd0.get(0x8769)
    if isinstance(exif_ifd_ptr, int):
        exif_entries = read_ifd(exif_ifd_ptr)

    date_str = exif_entries.get(0x9003) or exif_entries.get(0x9004) or ifd0.get(0x0132)
    if isinstance(date_str, str):
        dt = _parse_exif_datetime(date_str)
        if dt:
            meta["taken_at"] = dt

    width = exif_entries.get(0xA002)
    height = exif_entries.get(0xA003)
    if isinstance(width, int) and width:
        meta["width"] = width
    if isinstance(height, int) and height:
        meta["height"] = height

    return meta


def extract_png_meta(payload: bytes) -> Dict[str, Any]:
    """Parse PNG IHDR dimensions plus tIME/tEXt timestamp chunks."""
    meta: Dict[str, Any] = {"width": 0, "height": 0, "taken_at": None}
    if not payload or payload[:8] != b"\x89PNG\r\n\x1a\n":
        return meta

    pos = 8
    n = len(payload)
    while pos + 8 <= n:
        length = struct.unpack(">I", payload[pos:pos + 4])[0]
        ctype = payload[pos + 4:pos + 8]
        data_start = pos + 8
        data_end = data_start + length
        if data_end > n:
            break
        chunk_data = payload[data_start:data_end]

        if ctype == b"IHDR" and len(chunk_data) >= 8:
            meta["width"] = struct.unpack(">I", chunk_data[0:4])[0]
            meta["height"] = struct.unpack(">I", chunk_data[4:8])[0]
        elif ctype == b"tIME" and len(chunk_data) == 7:
            year, month, day, hour, minute, second = struct.unpack(">HBBBBB", chunk_data)
            try:
                meta["taken_at"] = datetime(year, month, day, hour, minute, second)
            except ValueError:
                pass
        elif ctype == b"tEXt":
            try:
                key, _, value = chunk_data.partition(b"\x00")
                key_str = key.decode("ascii", errors="ignore").lower()
                if key_str in ("creation time", "date:create", "date"):
                    dt = _parse_exif_datetime(value.decode("ascii", errors="ignore"))
                    if dt and not meta["taken_at"]:
                        meta["taken_at"] = dt
            except Exception:
                pass
        elif ctype == b"IEND":
            break

        pos = data_end + 4  # skip 4-byte CRC

    return meta


_MP4_EPOCH_ADJUST = 2082844800  # seconds between 1904-01-01 (MP4 epoch) and 1970-01-01 (unix epoch)


def extract_mp4_meta(payload: bytes) -> Dict[str, Any]:
    """Walk MP4/MOV ISO-BMFF boxes for mvhd creation time/duration and tkhd width/height."""
    meta: Dict[str, Any] = {"width": 0, "height": 0, "taken_at": None, "duration_sec": 0.0}
    if not payload or len(payload) < 8:
        return meta

    def walk(data: bytes, depth: int) -> None:
        if depth > 6:
            return
        pos = 0
        n = len(data)
        while pos + 8 <= n:
            size = struct.unpack(">I", data[pos:pos + 4])[0]
            box_type = data[pos + 4:pos + 8]
            header_size = 8
            if size == 1:
                if pos + 16 > n:
                    break
                size = struct.unpack(">Q", data[pos + 8:pos + 16])[0]
                header_size = 16
            if size == 0:
                size = n - pos
            box_end = pos + size
            if size < header_size or box_end > n:
                break
            body = data[pos + header_size:box_end]

            if box_type == b"mvhd" and len(body) >= 20:
                version = body[0]
                if version == 1 and len(body) >= 32:
                    creation_time, modification_time, timescale, duration = struct.unpack(
                        ">QQIQ", body[4:32]
                    )
                else:
                    creation_time, modification_time, timescale, duration = struct.unpack(
                        ">IIII", body[4:20]
                    )
                if creation_time:
                    try:
                        meta["taken_at"] = datetime(1970, 1, 1) + timedelta(
                            seconds=creation_time - _MP4_EPOCH_ADJUST
                        )
                    except (OverflowError, OSError, ValueError):
                        pass
                if timescale:
                    meta["duration_sec"] = duration / float(timescale)

            elif box_type == b"tkhd" and len(body) >= 84:
                version = body[0]
                width_off = 88 if version == 1 else 76
                if len(body) >= width_off + 8:
                    width_fp = struct.unpack(">I", body[width_off:width_off + 4])[0]
                    height_fp = struct.unpack(">I", body[width_off + 4:width_off + 8])[0]
                    w, h = width_fp >> 16, height_fp >> 16
                    if w and h and (w > meta["width"] or h > meta["height"]):
                        meta["width"] = w
                        meta["height"] = h

            elif box_type in (b"moov", b"trak", b"mdia", b"udta"):
                walk(body, depth + 1)

            pos = box_end

    walk(payload, 0)
    return meta


def extract_media_metadata(payload: bytes, extension: str = "") -> Dict[str, Any]:
    """Dispatch to the correct metadata extractor based on extension or a payload sniff."""
    ext = extension.lower().lstrip(".") if extension else ""
    if ext not in ("jpg", "jpeg", "png", "mp4", "mov", "m4v"):
        ext, _ = sniff_payload_type(payload[:64] if payload else b"")

    if ext in ("jpg", "jpeg"):
        return extract_jpeg_meta(payload)
    if ext == "png":
        return extract_png_meta(payload)
    if ext in ("mp4", "mov", "m4v"):
        return extract_mp4_meta(payload)
    return {"width": 0, "height": 0, "taken_at": None}


def enrich_recovered_item(item: RecoveredFile) -> RecoveredFile:
    """
    Extract EXIF/PNG/MP4 metadata for a recovered item and populate its
    width/height/taken_at/duration fields. When a capture date is known and
    the item still has a generic 'carved_*' name, rename it (and its cache
    file on disk, if any) to Photo_Taken_YYYYMMDD_HHMMSS.<ext>.
    """
    payload = item.cached_data or item.payload
    if payload is None and item.local_cache_path and os.path.isfile(item.local_cache_path):
        try:
            with open(item.local_cache_path, "rb") as fh:
                payload = fh.read()
        except OSError:
            payload = None

    if not payload:
        return item

    ext = item.extension or sniff_payload_type(payload)[0]
    meta = extract_media_metadata(payload, ext)

    if meta.get("width"):
        item.width = int(meta["width"])
    if meta.get("height"):
        item.height = int(meta["height"])
    if meta.get("duration_sec"):
        item.duration_sec = float(meta["duration_sec"])

    taken_dt = meta.get("taken_at")
    if isinstance(taken_dt, datetime):
        # Preserve second-level precision for UI column
        apply_datetime_fields(item, taken=taken_dt, deleted_hint=False)

        if item.file_name.lower().startswith("carved_"):
            new_name = "Photo_Taken_{}.{}".format(
                taken_dt.strftime("%Y%m%d_%H%M%S"), item.extension or ext
            )
            if item.local_cache_path and os.path.isfile(item.local_cache_path):
                new_path = os.path.join(os.path.dirname(item.local_cache_path), new_name)
                try:
                    if not os.path.exists(new_path):
                        os.rename(item.local_cache_path, new_path)
                        item.local_cache_path = new_path
                except OSError:
                    pass
            item.file_name = new_name

    label_parts: List[str] = []
    if item.width and item.height:
        label_parts.append("{}x{}".format(item.width, item.height))
    if item.duration_sec:
        label_parts.append("{:.1f}s".format(item.duration_sec))
    stamp, _, kind = item.primary_timestamp()
    if stamp:
        label_parts.append("{}:{}".format(kind or "time", stamp))
    item.meta_label = ", ".join(label_parts)

    return item


def sort_recovered_by_timeline(items: Sequence[RecoveredFile], newest_first: bool = True) -> List[RecoveredFile]:
    """
    Sort recovered items for the UI (DESCENDING):
      1) Full originals (Phone Shadow / Hot Vault / high integrity / large pixels)
      2) Raw Discovered / just-deleted trash
      3) Tiny gallery thumbnails last
      4) Newest event time as tie-breaker
    """
    def _is_raw(it: RecoveredFile) -> bool:
        sig = (it.signature or "")
        meta = (it.meta_label or "")
        return sig.startswith("raw_") or "Raw Discovered" in meta

    def _epoch(it: RecoveredFile) -> float:
        sig = (it.signature or "").lower()
        # Vault/shadow orphans: sort by when the recoverable copy landed
        if it.is_just_deleted and sig in ("hot_vault", "phone_shadow"):
            if it.deleted_at_epoch and it.deleted_at_epoch > 0:
                return float(it.deleted_at_epoch)
        # Prefer binary-header capture time, then deletion/discovery
        if it.taken_at_epoch and it.taken_at_epoch > 0:
            return float(it.taken_at_epoch)
        _, epoch, _ = it.primary_timestamp()
        if epoch > 0:
            return epoch
        return float(it.deleted_at_epoch or it.created_at_epoch or 0.0)

    def _key(it: RecoveredFile):
        meta = (it.meta_label or "").lower()
        klass = _classify_mobile_hit(it)
        is_thumb = klass == "cache_or_thumbnail" or _is_tiny_image_thumbnail(it)
        is_full = (
            klass == "phone_shadow_or_vault"
            or "phone shadow" in meta
            or "hot vault" in meta
            or (
                not is_thumb
                and int(it.integrity_score or 0) >= 100
                and (
                    _image_max_edge(it) >= 800
                    or int(it.size_bytes or 0) >= 200000
                )
            )
        )
        raw = 1 if _is_raw(it) else 0
        video = 1 if (
            (it.extension or "").lower() in VIDEO_EXTS
            or (it.signature or "") == "mobile_video_orphan"
            or "Video Orphan" in (it.meta_label or "")
        ) else 0
        just = 1 if it.is_just_deleted else 0
        name = (it.file_name or "").lower()
        trashed = 1 if (
            name.startswith(".trashed")
            or name.startswith(".pending")
            or ".trashed_" in name
            or name.startswith(".trash")
        ) else 0
        quality = 0 if is_thumb else (3 if is_full else 1)
        pixels = 0 if is_thumb else _image_max_edge(it)
        score = 0 if is_thumb else int(it.integrity_score or 0)
        boost = float(it.deleted_at_epoch or it.taken_at_epoch or 0.0) if (raw or video) else 0.0
        # quality first so 2MB Phone Shadow beats 135px imgcache even if times equal
        return (quality, score, pixels, video, raw, boost, just, trashed, _epoch(it))

    return sorted(items, key=_key, reverse=newest_first)


# ---------------------------------------------------------------------------
# 7. NTFS MFT quick scan
# ---------------------------------------------------------------------------

NTFS_RECORD_SIGNATURE = b"FILE"
FILE_RECORD_FLAG_IN_USE = 0x0001
FILE_RECORD_FLAG_DIRECTORY = 0x0002

# Windows FILETIME: 100-ns intervals since 1601-01-01 UTC
_FILETIME_UNIX_DIFF = 116444736000000000
_STAMP_FMT = "%Y-%m-%d %H:%M:%S"


def filetime_to_datetime(ft: int) -> Optional[datetime]:
    """Convert a 64-bit Win32 FILETIME to a local datetime (second precision)."""
    if not ft or ft <= 0 or ft >= 0xFFFFFFFFFFFFFFFF:
        return None
    try:
        # Reject clearly bogus values (before ~1980 / after ~2100)
        unix_sec = (int(ft) - _FILETIME_UNIX_DIFF) / 10_000_000.0
        if unix_sec < 315532800 or unix_sec > 4102444800:  # 1980 .. 2100
            return None
        return datetime.fromtimestamp(unix_sec)
    except (OSError, OverflowError, ValueError, TypeError):
        return None


def format_datetime_stamp(dt: Optional[datetime]) -> str:
    """Human-readable YYYY-MM-DD HH:MM:SS."""
    if not isinstance(dt, datetime):
        return ""
    return dt.strftime(_STAMP_FMT)


def apply_datetime_fields(
    item: RecoveredFile,
    *,
    created: Optional[datetime] = None,
    modified: Optional[datetime] = None,
    mft_changed: Optional[datetime] = None,
    accessed: Optional[datetime] = None,
    taken: Optional[datetime] = None,
    deleted_hint: bool = False,
) -> RecoveredFile:
    """
    Populate precise created/modified/deleted/taken stamp fields on an item.
    For deleted MFT records, prefer $STANDARD_INFORMATION MFT-change time as
    the deletion/modification event (most recently updated when the file was removed).
    """
    if created:
        item.created_at = format_datetime_stamp(created)
        item.created_at_epoch = created.timestamp()
    if modified:
        item.modified_at = format_datetime_stamp(modified)
        item.modified_at_epoch = modified.timestamp()
    if taken:
        item.taken_at = format_datetime_stamp(taken)
        item.taken_at_epoch = taken.timestamp()

    # Deletion proxy: MFT change time on unused records, else modified
    del_dt = None
    if deleted_hint:
        del_dt = mft_changed or modified or accessed or created
        if del_dt:
            item.deleted_at = format_datetime_stamp(del_dt)
            item.deleted_at_epoch = del_dt.timestamp()
            item.event_kind = "deleted"
            item.is_just_deleted = True
            # Keep taken_at as EXIF when present; otherwise mirror deletion stamp
            # into taken_at for legacy sort/display paths.
            if not item.taken_at:
                item.taken_at = item.deleted_at
                item.taken_at_epoch = item.deleted_at_epoch
    elif taken:
        if not item.event_kind:
            item.event_kind = "taken"
    elif modified:
        if not item.event_kind:
            item.event_kind = "modified"
        if not item.taken_at:
            item.taken_at = item.modified_at
            item.taken_at_epoch = item.modified_at_epoch
    elif created:
        if not item.event_kind:
            item.event_kind = "created"
        if not item.taken_at:
            item.taken_at = item.created_at
            item.taken_at_epoch = item.created_at_epoch

    return item


@dataclass
class _NtfsBootInfo:
    bytes_per_sector: int
    sectors_per_cluster: int
    mft_cluster: int
    bytes_per_file_record: int

    @property
    def bytes_per_cluster(self) -> int:
        return self.bytes_per_sector * self.sectors_per_cluster


def _parse_ntfs_boot_sector(handle) -> _NtfsBootInfo:
    handle.seek(0)
    boot = handle.read(512)
    if len(boot) < 512 or boot[3:11] != b"NTFS    ":
        raise ValueError("Not an NTFS volume (missing NTFS boot sector signature).")

    bytes_per_sector = struct.unpack("<H", boot[11:13])[0]
    sectors_per_cluster = boot[13]
    mft_cluster = struct.unpack("<q", boot[48:56])[0]
    clusters_per_record_raw = struct.unpack("<b", boot[64:65])[0]

    if clusters_per_record_raw > 0:
        bytes_per_file_record = clusters_per_record_raw * bytes_per_sector * sectors_per_cluster
    else:
        bytes_per_file_record = 1 << (-clusters_per_record_raw)

    return _NtfsBootInfo(
        bytes_per_sector=bytes_per_sector,
        sectors_per_cluster=sectors_per_cluster,
        mft_cluster=mft_cluster,
        bytes_per_file_record=bytes_per_file_record,
    )


def _apply_fixup(record: bytearray, bytes_per_sector: int) -> bool:
    """Apply the NTFS update-sequence-array fixup in place. Best-effort/tolerant for a quick scan."""
    if len(record) < 8 or bytes_per_sector == 0:
        return False
    usa_offset = struct.unpack("<H", record[4:6])[0]
    usa_count = struct.unpack("<H", record[6:8])[0]
    if usa_offset == 0 or usa_offset + usa_count * 2 > len(record):
        return usa_count == 0

    for i in range(1, usa_count):
        sector_end = i * bytes_per_sector
        if sector_end > len(record):
            break
        stored = record[usa_offset + i * 2: usa_offset + i * 2 + 2]
        if len(stored) == 2:
            record[sector_end - 2:sector_end] = stored
    return True


def _parse_data_runs(run_data: bytes) -> List[Tuple[int, int]]:
    """Decode an NTFS mapping-pairs (data-run) byte stream into (lcn, cluster_count) pairs."""
    runs: List[Tuple[int, int]] = []
    pos = 0
    current_lcn = 0
    n = len(run_data)
    while pos < n:
        header = run_data[pos]
        if header == 0:
            break
        length_size = header & 0x0F
        offset_size = (header >> 4) & 0x0F
        pos += 1
        if pos + length_size + offset_size > n:
            break

        run_length = int.from_bytes(run_data[pos:pos + length_size], "little", signed=False)
        pos += length_size

        if offset_size:
            run_offset = int.from_bytes(run_data[pos:pos + offset_size], "little", signed=True)
            pos += offset_size
            current_lcn += run_offset
            runs.append((current_lcn, run_length))
        else:
            runs.append((-1, run_length))  # sparse run

    return runs


def _decode_filename_attr(value: bytes) -> Optional[Tuple[str, int]]:
    if len(value) < 66:
        return None
    name_len = value[64]
    namespace = value[65]
    name_bytes = value[66:66 + name_len * 2]
    try:
        name = name_bytes.decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    return name, namespace


def _parse_mft_record(raw: bytes, boot: _NtfsBootInfo) -> Optional[Dict[str, Any]]:
    """Parse one fixed-up MFT record: in-use/directory flags, best $FILE_NAME, and $DATA location."""
    if raw[0:4] != NTFS_RECORD_SIGNATURE:
        return None
    record = bytearray(raw)
    if not _apply_fixup(record, boot.bytes_per_sector):
        return None

    flags = struct.unpack("<H", record[22:24])[0]
    attrs_offset = struct.unpack("<H", record[20:22])[0]

    result: Dict[str, Any] = {
        "in_use": bool(flags & FILE_RECORD_FLAG_IN_USE),
        "is_directory": bool(flags & FILE_RECORD_FLAG_DIRECTORY),
        "file_name": None,
        "size_bytes": 0,
        "data_runs": [],
        "resident_data": None,
        "si_created": None,
        "si_modified": None,
        "si_mft_modified": None,
        "si_accessed": None,
        "fn_created": None,
        "fn_modified": None,
        "fn_mft_modified": None,
        "fn_accessed": None,
        "parent_mft_ref": 0,
    }

    pos = attrs_offset
    n = len(record)
    best_namespace = -1

    while pos + 16 <= n:
        attr_type = struct.unpack("<I", record[pos:pos + 4])[0]
        if attr_type == 0xFFFFFFFF:
            break
        attr_len = struct.unpack("<I", record[pos + 4:pos + 8])[0]
        if attr_len == 0 or pos + attr_len > n:
            break
        non_resident = record[pos + 8]

        if attr_type == 0x10 and non_resident == 0:  # $STANDARD_INFORMATION
            content_off = struct.unpack("<H", record[pos + 20:pos + 22])[0]
            content_len = struct.unpack("<I", record[pos + 16:pos + 20])[0]
            value = bytes(record[pos + content_off: pos + content_off + content_len])
            if len(value) >= 32:
                c_ft, m_ft, mft_ft, a_ft = struct.unpack("<QQQQ", value[0:32])
                result["si_created"] = filetime_to_datetime(c_ft)
                result["si_modified"] = filetime_to_datetime(m_ft)
                result["si_mft_modified"] = filetime_to_datetime(mft_ft)
                result["si_accessed"] = filetime_to_datetime(a_ft)

        elif attr_type == 0x30:  # $FILE_NAME
            content_off = struct.unpack("<H", record[pos + 20:pos + 22])[0]
            content_len = struct.unpack("<I", record[pos + 16:pos + 20])[0]
            value = bytes(record[pos + content_off: pos + content_off + content_len])
            decoded = _decode_filename_attr(value)
            if decoded and decoded[1] >= best_namespace:
                result["file_name"], best_namespace = decoded
                result["parent_mft_ref"] = _parent_mft_ref_from_fn_value(value)
                if len(value) >= 56:
                    file_size = struct.unpack("<Q", value[48:56])[0]
                    result["size_bytes"] = max(result["size_bytes"], file_size)
                # $FILE_NAME also carries FILETIME stamps (creation..access)
                if len(value) >= 40:
                    c_ft, m_ft, mft_ft, a_ft = struct.unpack("<QQQQ", value[8:40])
                    result["fn_created"] = filetime_to_datetime(c_ft)
                    result["fn_modified"] = filetime_to_datetime(m_ft)
                    result["fn_mft_modified"] = filetime_to_datetime(mft_ft)
                    result["fn_accessed"] = filetime_to_datetime(a_ft)

        elif attr_type == 0x80:  # $DATA
            name_len = record[pos + 9]
            attr_name_off = struct.unpack("<H", record[pos + 10:pos + 12])[0]
            attr_name = record[pos + attr_name_off: pos + attr_name_off + name_len * 2].decode(
                "utf-16-le", errors="ignore"
            )
            if attr_name:
                pos += attr_len
                continue  # skip alternate data streams in a quick scan

            if non_resident == 0:
                content_off = struct.unpack("<H", record[pos + 20:pos + 22])[0]
                content_len = struct.unpack("<I", record[pos + 16:pos + 20])[0]
                result["resident_data"] = bytes(record[pos + content_off: pos + content_off + content_len])
                result["size_bytes"] = max(result["size_bytes"], content_len)
            else:
                real_size = struct.unpack("<Q", record[pos + 48:pos + 56])[0]
                run_list_off = struct.unpack("<H", record[pos + 32:pos + 34])[0]
                run_data = bytes(record[pos + run_list_off: pos + attr_len])
                result["data_runs"] = _parse_data_runs(run_data)
                result["size_bytes"] = max(result["size_bytes"], real_size)

        pos += attr_len

    return result


def _extract_data_runs_to_file(
    handle, data_runs: List[Tuple[int, int]], boot: _NtfsBootInfo, size_bytes: int, output_dir: str, name: str
) -> str:
    """Read the given NTFS data runs off the volume and write them out contiguously to disk."""
    os.makedirs(output_dir, exist_ok=True)
    safe_name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name) or "recovered_file"
    out_path = os.path.join(output_dir, safe_name)
    remaining = size_bytes if size_bytes > 0 else sum(c for lcn, c in data_runs) * boot.bytes_per_cluster

    with open(out_path, "wb") as out_fh:
        for lcn, cluster_count in data_runs:
            run_bytes = cluster_count * boot.bytes_per_cluster
            to_read = min(run_bytes, remaining) if remaining > 0 else run_bytes
            if lcn < 0:
                out_fh.write(b"\x00" * to_read)
            else:
                handle.seek(lcn * boot.bytes_per_cluster)
                out_fh.write(handle.read(to_read))
            remaining -= to_read
            if remaining <= 0:
                break

    return out_path


def scan_mft_deleted(
    volume: str,
    max_records: int = 600000,
    prefer_media: bool = True,
    output_dir: Optional[str] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    max_age_hours: float = 0.0,
    force_extract: bool = True,
    keep_metadata_media: bool = False,
    name_hint: str = "",
) -> List[RecoveredFile]:
    """
    Quick-scan an NTFS volume's Master File Table for deleted (not-in-use)
    file records that still carry a resolvable resident payload or data run.

    ``max_age_hours`` > 0 keeps only records whose MFT/SI timestamps fall in
    that window (best effort for Shift+Delete \"just deleted\").
    ``force_extract`` pulls non-resident data runs into cache when possible.
    ``keep_metadata_media`` keeps photo/video/doc names even when bytes are gone
    (so Shift+Delete hits still appear in the list as red metadata rows).
    ``name_hint`` forces inclusion of deleted names containing that substring
    (bypasses media/age gates so SEARCH / NAME HINT finds 7777, logos, etc.).
    """
    try:
        flush_volume_caches(volume)
    except Exception as exc:
        log("Pre-MFT flush: {}".format(exc))

    handle = open_volume(volume)
    results: List[RecoveredFile] = []
    vol_letter = volume_letter(volume) or "C"
    index_map: Dict[int, Tuple[str, int]] = {}
    hint = (name_hint or "").strip().lower()
    cutoff = 0.0
    if max_age_hours and max_age_hours > 0:
        cutoff = time.time() - (max_age_hours * 3600.0)
    try:
        boot = _parse_ntfs_boot_sector(handle)
        mft_offset = boot.mft_cluster * boot.bytes_per_cluster
        record_size = boot.bytes_per_file_record
        if record_size <= 0:
            raise ValueError("Invalid NTFS file record size.")

        handle.seek(mft_offset)
        index = 0
        while index < max_records:
            raw = handle.read(record_size)
            if len(raw) < record_size:
                break
            index += 1

            if raw[0:4] != NTFS_RECORD_SIGNATURE:
                if progress_cb:
                    progress_cb(index, max_records)
                continue

            try:
                parsed = _parse_mft_record(raw, boot)
            except Exception:
                parsed = None

            if progress_cb:
                progress_cb(index, max_records)

            # STRICT: FILE_RECORD_FLAG_IN_USE (0x01) means ACTIVE — never list it.
            if not parsed:
                continue
            mft_idx = index - 1
            fn = parsed.get("file_name")
            if fn:
                index_map[mft_idx] = (
                    fn,
                    int(parsed.get("parent_mft_ref") or 0),
                )
            if parsed.get("in_use"):
                continue  # Active / normal file — skip immediately
            if parsed.get("is_directory") or not parsed.get("file_name"):
                continue

            # Just-deleted window: use the NEWEST of all NTFS stamps.
            # Critical: Windows Shift+Delete often leaves $STANDARD_INFORMATION
            # create/modify times unchanged, so picking the first stamp with `or`
            # wrongly treats a file deleted 1 minute ago as "months old" and drops it.
            newest_epoch = 0.0
            for key in (
                "si_mft_modified",
                "si_modified",
                "si_created",
                "si_accessed",
                "fn_mft_modified",
                "fn_modified",
                "fn_created",
                "fn_accessed",
            ):
                stamp = parsed.get(key)
                if stamp is None:
                    continue
                try:
                    newest_epoch = max(newest_epoch, float(stamp.timestamp()))
                except Exception:
                    pass

            # Stale SI create/modify is common after Shift+Delete; MFT-change
            # time is usually fresh. When ALL stamps are outside the window:
            # still attempt extract (clusters may remain), but do not flood the
            # UI with ancient metadata-only names (those get truncated away and
            # hide the file you just deleted).
            age_stale = bool(
                cutoff > 0 and newest_epoch > 0 and newest_epoch < cutoff
            )
            name = parsed["file_name"]
            name_matched = bool(hint and hint in str(name).lower())
            if (
                age_stale
                and not keep_metadata_media
                and not force_extract
                and not name_matched
            ):
                continue

            ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            resident_data = parsed["resident_data"]
            # Name-hunt pass (prefer_media=False + hint): only keep matches.
            if hint and not prefer_media and not name_matched:
                continue
            # Prefer common user files (photos/videos/docs/archives/…) — not a
            # single filename. Optional name_hint only boosts one search string.
            if (
                prefer_media
                and not name_matched
                and ext
                and not _is_user_file_ext(ext)
            ):
                continue
            if prefer_media and not ext and not name_matched:
                sniff_ok = False
                if resident_data:
                    sniff_ext, _ = sniff_payload_type(resident_data[:64])
                    sniff_ok = _is_user_file_ext(sniff_ext) or sniff_ext in ("pdf", "zip")
                if not sniff_ok and not parsed["data_runs"] and resident_data is None:
                    continue

            data_runs = parsed["data_runs"]
            disk_offset = -1
            payload = None
            local_cache_path = ""

            if resident_data is not None:
                payload = resident_data
                disk_offset = mft_offset + (index - 1) * record_size
            elif data_runs and force_extract:
                first_lcn = next((lcn for lcn, _ in data_runs if lcn >= 0), -1)
                disk_offset = first_lcn * boot.bytes_per_cluster if first_lcn >= 0 else -1
                if output_dir and first_lcn >= 0:
                    try:
                        local_cache_path = _extract_data_runs_to_file(
                            handle, data_runs, boot, parsed["size_bytes"], output_dir, name
                        )
                        handle.seek(mft_offset + index * record_size)
                        # Verify we got usable bytes
                        if local_cache_path and os.path.isfile(local_cache_path):
                            got = os.path.getsize(local_cache_path)
                            want = int(parsed["size_bytes"] or 0)
                            if got <= 0 or (want > 64 and got < min(want, 64)):
                                local_cache_path = ""
                    except Exception:
                        local_cache_path = ""
            elif data_runs:
                first_lcn = next((lcn for lcn, _ in data_runs if lcn >= 0), -1)
                disk_offset = first_lcn * boot.bytes_per_cluster if first_lcn >= 0 else -1

            has_bytes = bool(payload or local_cache_path)
            # Age-stale stamps are common on Shift+Delete of OLD photos (create
            # date stays 2024, only MFT flag flips). Do NOT drop those names —
            # that made just-deleted wallpapers vanish while tiny new .txt appeared.
            if age_stale and not has_bytes and not name_matched:
                if not (keep_metadata_media and _is_user_file_ext(ext)):
                    continue
            if not has_bytes and not keep_metadata_media and not name_matched:
                continue
            if cutoff > 0 and not has_bytes and not name_matched:
                # Recent window: keep metadata for ANY common user file type
                if not (keep_metadata_media and (_is_user_file_ext(ext) or not ext)):
                    continue

            original_path = _resolve_mft_original_path(
                int(parsed.get("parent_mft_ref") or 0),
                name,
                index_map,
                vol_letter,
            )
            rec = RecoveredFile(
                file_name=name,
                extension=ext,
                size_bytes=parsed["size_bytes"],
                disk_offset=disk_offset,
                signature="mft",
                source_volume=volume,
                original_path=original_path or "",
                integrity="complete" if (payload or local_cache_path) else "metadata_only",
                data_runs=[dr for dr in data_runs if dr[0] >= 0],
                payload=payload,
                source_kind="pc",
                local_cache_path=local_cache_path,
                is_just_deleted=True,
                meta_label=(
                    (
                        "Name-hint match ({})".format(hint)
                        if name_matched
                        else (
                            "Shift+Delete MFT (just deleted)"
                            if cutoff > 0
                            else "Deleted MFT record"
                        )
                    )
                ),
            )
            if name_matched:
                rec.meta_label = (
                    (rec.meta_label + ", ") if rec.meta_label else ""
                ) + "NAME HINT"
            # Prefer $STANDARD_INFORMATION FILETIMEs; fall back to $FILE_NAME stamps
            apply_datetime_fields(
                rec,
                created=parsed.get("si_created") or parsed.get("fn_created"),
                modified=parsed.get("si_modified") or parsed.get("fn_modified"),
                mft_changed=parsed.get("si_mft_modified") or parsed.get("fn_mft_modified"),
                accessed=parsed.get("si_accessed") or parsed.get("fn_accessed"),
                deleted_hint=True,
            )
            # If this deleted media was found during a Shift+Delete hunt but stamps
            # look ancient, still surface it as a recent delete candidate.
            if cutoff > 0 and keep_metadata_media:
                if float(rec.deleted_at_epoch or 0.0) < cutoff:
                    # Prefer "now" only when we actually extracted bytes (strong signal
                    # the clusters were still present — typical just after Shift+Delete).
                    if payload or local_cache_path:
                        now = time.time()
                        rec.deleted_at_epoch = now
                        try:
                            rec.deleted_at = format_datetime_stamp(datetime.fromtimestamp(now))
                        except Exception:
                            pass
                        rec.event_kind = "deleted"
                        rec.is_just_deleted = True
                        if "Shift+Delete" not in (rec.meta_label or ""):
                            rec.meta_label = (
                                (rec.meta_label + ", ") if rec.meta_label else ""
                            ) + "Shift+Delete (extracted)"
            if payload:
                rec.checksum = hashlib.sha256(payload).hexdigest()
                sniff_ext, sniff_mime = sniff_payload_type(payload)
                rec.mime_type = sniff_mime
                if not rec.extension:
                    rec.extension = sniff_ext
                if len(payload) <= SCAN_PRECACHE_MAX_BYTES:
                    _maybe_store_cached_data(rec, payload, limit=SCAN_PRECACHE_MAX_BYTES)
                enrich_recovered_item(rec)
            elif local_cache_path and os.path.isfile(local_cache_path):
                try:
                    with open(local_cache_path, "rb") as fh:
                        head = fh.read(1 << 20)
                    rec.checksum = hashlib.sha256(head).hexdigest()
                    sniff_ext, sniff_mime = sniff_payload_type(head)
                    rec.mime_type = sniff_mime
                    apply_sniff_to_item(rec)
                    got = os.path.getsize(local_cache_path)
                    want = int(parsed["size_bytes"] or 0)
                    if got > 0 and (want <= 0 or got >= int(want * 0.9)):
                        rec.integrity = INTEGRITY_EXCELLENT
                        rec.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
                        rec.integrity_score = 100
                        rec.integrity_reason = (
                            "Shift+Delete: full MFT data-run bytes extracted before overwrite."
                        )
                    if got > 0 and got <= SCAN_PRECACHE_MAX_BYTES:
                        _maybe_store_cached_data(
                            rec,
                            _safe_read_file_bytes(local_cache_path, max_bytes=SCAN_PRECACHE_MAX_BYTES + 1),
                            limit=SCAN_PRECACHE_MAX_BYTES,
                        )
                except OSError:
                    pass

            if not (rec.integrity_score == 100):
                assess_recovery_integrity(rec)
            results.append(rec)
    finally:
        handle.close()

    # Prefer recovered bytes, then newest deletion proxy — critical before any
    # caller truncates with hits[:N] (stale wallpaper stamps otherwise lose).
    results.sort(
        key=lambda it: (
            1 if (it.payload or it.local_cache_path) else 0,
            float(it.deleted_at_epoch or it.modified_at_epoch or 0.0),
        ),
        reverse=True,
    )
    return results


def scan_mft_just_deleted(
    volume: str,
    *,
    hours: float = 2.0,
    output_dir: Optional[str] = None,
    max_files: int = 400,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    keep_metadata_media: bool = True,
    name_hint: str = "",
) -> List[RecoveredFile]:
    """Shift+Delete focused MFT hunt for the last ``hours`` (needs Administrator)."""
    out = output_dir or os.path.join(tempfile.gettempdir(), "wise_mft_just")
    os.makedirs(out, exist_ok=True)
    # Pass A: time-windowed list + extract (fresh MFT-change stamps)
    hits = scan_mft_deleted(
        volume,
        max_records=800000,
        prefer_media=True,
        output_dir=out,
        progress_cb=progress_cb,
        max_age_hours=max(0.25, float(hours)),
        force_extract=True,
        keep_metadata_media=keep_metadata_media,
        name_hint=name_hint,
    )
    # Pass B: extract ANY deleted media whose clusters still exist — catches
    # Shift+Delete files whose SI create/modify times were never bumped.
    try:
        extracted = scan_mft_deleted(
            volume,
            max_records=800000,
            prefer_media=True,
            output_dir=out,
            progress_cb=progress_cb,
            max_age_hours=0.0,
            force_extract=True,
            keep_metadata_media=False,
            name_hint=name_hint,
        )
        hits = merge_unique_recovered(hits, extracted)
    except Exception as exc:
        _dbg("just-deleted extract-all pass: {}".format(exc))
    # Pass C: name-hint only — no media filter (finds 7777.txt, logos, etc.)
    hint = (name_hint or "").strip()
    if hint:
        try:
            named = scan_mft_deleted(
                volume,
                max_records=1200000,
                prefer_media=False,
                output_dir=out,
                progress_cb=progress_cb,
                max_age_hours=0.0,
                force_extract=True,
                keep_metadata_media=True,
                name_hint=hint,
            )
            hits = merge_unique_recovered(hits, named)
        except Exception as exc:
            _dbg("just-deleted name-hint pass: {}".format(exc))
    hits.sort(
        key=lambda it: (
            1
            if hint
            and hint.lower()
            in (
                (it.file_name or "") + " " + (it.original_path or "")
            ).lower()
            else 0,
            1 if (it.extension or "").lower() in IMAGE_EXTS else 0,
            1 if (it.extension or "").lower() in VIDEO_EXTS else 0,
            1 if (it.payload or it.local_cache_path) else 0,
            float(it.deleted_at_epoch or it.modified_at_epoch or 0.0),
        ),
        reverse=True,
    )
    return hits[: max(1, int(max_files))]


def scan_pc_shift_delete_media(
    volume: str,
    output_dir: Optional[str] = None,
    *,
    hours: float = 336.0,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    cancel_cb: Optional[Callable[[], bool]] = None,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    name_hint: str = "",
) -> List[RecoveredFile]:
    """
    Dedicated Shift+Delete recovery for all common user files
    (photos, videos, documents, archives — not one filename).

    Shift+Delete never enters Recycle Bin — only MFT + unallocated FS entries
    remain. This path:
      1) Extracts recent file data-runs when clusters are still intact
      2) Lists deleted names even when content is already TRIM'd (metadata rows)
      3) Walks pytsk3 unallocated entries for user file types
    """
    if not is_admin():
        raise PermissionError(
            "Shift+Delete scan needs Administrator. "
            "Right-click run_app.bat -> Run as administrator."
        )
    output_dir = output_dir or os.path.join(tempfile.gettempdir(), "wise_shift_delete")
    os.makedirs(output_dir, exist_ok=True)
    results: List[RecoveredFile] = []

    def _emit(rec: RecoveredFile) -> None:
        results.append(rec)
        if found_cb:
            try:
                found_cb(rec)
            except Exception:
                pass

    if progress_cb:
        progress_cb(5, 100)
    try:
        flush_volume_caches(volume)
    except Exception:
        pass

    # 1) Extract + list Shift+Delete media from MFT (14 days default)
    if progress_cb:
        progress_cb(15, 100)
    try:
        just = scan_mft_just_deleted(
            volume,
            hours=max(1.0, float(hours)),
            output_dir=os.path.join(output_dir, "mft_extract"),
            max_files=4000,
            progress_cb=progress_cb,
            keep_metadata_media=True,
            name_hint=name_hint,
        )
        for hit in just:
            hit.is_just_deleted = True
            if "Shift+Delete" not in (hit.meta_label or ""):
                hit.meta_label = (
                    (hit.meta_label + ", ") if hit.meta_label else ""
                ) + "Shift+Delete media"
            _emit(hit)
        _dbg("Shift+Delete MFT extract/list: {}".format(len(just)))
    except Exception as exc:
        _dbg("Shift+Delete MFT failed: {}".format(exc))

    # 2) Broader deleted-media index (recent window) — names + offsets
    if progress_cb:
        progress_cb(55, 100)
    try:
        listed = scan_mft_deleted(
            volume,
            max_records=1200000,
            prefer_media=True,
            output_dir=None,
            progress_cb=progress_cb,
            max_age_hours=max(24.0, float(hours)),
            force_extract=False,
            keep_metadata_media=True,
            name_hint=name_hint,
        )
        existing = {_dedup_key_recovered(r) for r in results}
        for hit in listed:
            key = _dedup_key_recovered(hit)
            if key in existing:
                continue
            hit.is_just_deleted = True
            if not hit.meta_label:
                hit.meta_label = "Shift+Delete / deleted media (MFT)"
            _emit(hit)
            existing.add(key)
        _dbg("Shift+Delete MFT media list added")
    except Exception as exc:
        _dbg("Shift+Delete MFT list failed: {}".format(exc))

    # 3) pytsk unallocated media walk
    if progress_cb:
        progress_cb(75, 100)
    if not (cancel_cb and cancel_cb()):
        try:
            tsk = scan_deleted_via_pytsk3(
                volume,
                output_dir=os.path.join(output_dir, "pytsk"),
                progress_cb=progress_cb,
                cancel_cb=cancel_cb,
                max_walk_entries=100000,
            )
            for hit in tsk:
                ext = (hit.extension or "").lower()
                if ext and not _is_user_file_ext(ext):
                    continue
                hit.is_just_deleted = True
                hit.meta_label = (
                    (hit.meta_label + ", ") if hit.meta_label else ""
                ) + "Shift+Delete pytsk unalloc"
                _emit(hit)
            _dbg("Shift+Delete pytsk: {}".format(len(tsk)))
        except Exception as exc:
            _dbg("Shift+Delete pytsk failed: {}".format(exc))

    # Hot Vault orphans (if Desktop Guard was used earlier)
    try:
        index = _load_pc_vault_index()
        for ap, meta in list(index.items()):
            if os.path.isfile(ap):
                continue
            local = str((meta or {}).get("local") or "")
            if not local or not os.path.isfile(local):
                continue
            name = str((meta or {}).get("name") or os.path.basename(ap))
            ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            rec = RecoveredFile(
                file_name=name,
                extension=ext,
                size_bytes=os.path.getsize(local),
                source_kind="pc",
                original_path=ap,
                local_cache_path=local,
                signature="hot_vault",
                is_just_deleted=True,
                meta_label="Desktop Hot Vault (Shift+Delete 100%)",
                source_volume=(volume_letter(volume) or "C") + ":",
            )
            rec.integrity = INTEGRITY_EXCELLENT
            rec.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
            rec.integrity_score = 100
            _emit(rec)
    except Exception as exc:
        _dbg("Shift+Delete vault: {}".format(exc))

    results = filter_user_relevant_pc_hits(results)
    results = sort_recovered_by_timeline(results)
    if progress_cb:
        progress_cb(100, 100)
    _dbg("Shift+Delete media scan total: {}".format(len(results)))
    return results


# ---------------------------------------------------------------------------
# 8. Raw signature carving
# ---------------------------------------------------------------------------

# Hardware-aligned carve window: 4KB clusters (also works on 512-byte sectors).
# Smaller strides prevent small recently-deleted media (1–5 MB) from being
# missed when magic numbers sit near sector/cluster boundaries.
SECTOR_SIZE = 512
CLUSTER_SIZE = 4096
BLOCK_SIZE = CLUSTER_SIZE  # deep-scan read step
OVERLAP_SIZE = CLUSTER_SIZE + 64  # cover headers spanning a cluster edge
SIGNATURE_SLACK = 16  # allow magic to sit up to 16 bytes after a cluster start
# Extraction still streams in larger chunks for throughput
EXTRACT_BLOCK_SIZE = 1024 * 1024


def _find_all(data: bytes, needle: bytes) -> Iterator[int]:
    start = 0
    while True:
        idx = data.find(needle, start)
        if idx == -1:
            return
        yield idx
        start = idx + 1


def _candidate_starts(
    buffer: bytes,
    header: bytes,
    offset_match: int,
    slack: int = SIGNATURE_SLACK,
) -> Iterator[int]:
    """
    Yield unique file-start offsets for a magic header.

    Primary: exact (match_pos - offset_match).
    Relaxed: also try nearby offset_match values (0 .. offset_match+slack)
    so slightly shifted box headers (common after just-delete) still match.
    Extra: probe each 4KB/512B boundary for a magic within `slack` bytes.
    """
    seen: set = set()
    n = len(buffer)
    hlen = len(header)
    if hlen == 0 or n < hlen:
        return

    # Prefer the declared offset_match, then nearby alternatives
    alt_offsets = [offset_match] + [
        o for o in range(0, max(offset_match, 0) + slack + 1) if o != offset_match
    ]

    for match_pos in _find_all(buffer, header):
        for off in alt_offsets:
            start = match_pos - off
            if start >= 0 and start not in seen:
                seen.add(start)
                yield start
                break  # one start per magic occurrence

    for stride in (CLUSTER_SIZE, SECTOR_SIZE):
        for base in range(0, max(0, n - hlen + 1), stride):
            for shift in range(0, slack + 1):
                pos = base + shift
                if pos + hlen > n:
                    break
                if buffer[pos:pos + hlen] != header:
                    continue
                for off in alt_offsets:
                    start = pos - off
                    if start >= 0 and start not in seen:
                        seen.add(start)
                        yield start
                        break
                break


def _near_duplicate_offset(results: Sequence[RecoveredFile], disk_offset: int, window: int = 64) -> bool:
    """True if we already carved something within `window` bytes of this offset."""
    for r in results:
        if abs(int(r.disk_offset) - disk_offset) <= window:
            return True
    return False


def carve_buffer(
    buffer: bytes,
    base_offset: int = 0,
    source_volume: str = "",
    extract_payload: bool = True,
    max_files: Optional[int] = None,
) -> List[RecoveredFile]:
    """Scan an in-memory buffer for known file signatures and carve out matches (in-memory)."""
    results: List[RecoveredFile] = []

    for sig_name, sig in CARVE_SIGNATURES.items():
        for header, offset_match in _iter_signature_headers(sig):
            for start in _candidate_starts(buffer, header, offset_match, SIGNATURE_SLACK):
                if not _signature_confirmed(buffer, start, sig):
                    # Retry confirm with small shifts for AVI etc.
                    confirmed = False
                    for adj in range(0, SIGNATURE_SLACK + 1):
                        if start + adj < len(buffer) and _signature_confirmed(buffer, start + adj, sig):
                            start = start + adj
                            confirmed = True
                            break
                    if not confirmed:
                        continue

                footer = sig.get("footer")
                max_size = sig.get("max_size", 50 * 1024 * 1024)
                if footer:
                    footer_pos = buffer.find(footer, start)
                    if footer_pos == -1:
                        end = min(start + max_size, len(buffer))
                        complete = False
                    else:
                        end = min(footer_pos + len(footer), start + max_size, len(buffer))
                        complete = True
                else:
                    end = min(start + max_size, len(buffer))
                    complete = True

                size = end - start
                if size <= 0:
                    continue

                payload = buffer[start:end]
                checksum = hashlib.sha256(payload).hexdigest() if extract_payload else ""
                disk_offset = base_offset + start
                if _near_duplicate_offset(results, disk_offset):
                    continue
                ext = _refine_video_extension(payload[:64], sig["extension"])
                mime = sig["mime_type"]
                if ext == "mov":
                    mime = "video/quicktime"
                elif ext == "webm":
                    mime = "video/webm"
                elif ext == "avi":
                    mime = "video/x-msvideo"

                rec = RecoveredFile(
                    file_name="carved_{}.{}".format(disk_offset, ext),
                    extension=ext,
                    size_bytes=size,
                    disk_offset=disk_offset,
                    signature=sig_name,
                    source_volume=source_volume,
                    mime_type=mime,
                    checksum=checksum,
                    integrity="complete" if complete else "partial",
                    payload=payload if extract_payload else None,
                    source_kind="pc",
                    is_just_deleted=True,
                )
                assess_recovery_integrity(rec)
                results.append(rec)
                if max_files and len(results) >= max_files:
                    return results

    return results


_MP4_TOP_LEVEL_BOXES: Set[bytes] = {
    b"ftyp", b"free", b"skip", b"wide", b"mdat", b"moov", b"moof",
    b"mfra", b"sidx", b"styp", b"pdin", b"uuid",
}


def _estimate_contiguous_mp4_size(handle, start_offset: int, max_size: int) -> int:
    """
    Determine a contiguous ISO-BMFF length from top-level box sizes.

    This prevents header-only MP4 hits from blindly copying 2 GB. A candidate
    is accepted only if it starts with ftyp and contains mdat or moov.
    """
    pos = start_offset
    limit = start_offset + max_size
    saw_ftyp = False
    saw_payload = False
    boxes = 0
    try:
        while pos + 8 <= limit and boxes < 4096:
            handle.seek(pos)
            header = handle.read(16)
            if len(header) < 8:
                break
            size32 = struct.unpack(">I", header[:4])[0]
            box_type = header[4:8]
            header_size = 8
            if boxes == 0 and box_type != b"ftyp":
                return 0
            if box_type not in _MP4_TOP_LEVEL_BOXES:
                break
            if size32 == 1:
                if len(header) < 16:
                    break
                box_size = struct.unpack(">Q", header[8:16])[0]
                header_size = 16
            elif size32 == 0:
                # Extends to EOF: unsafe for a raw candidate.
                break
            else:
                box_size = int(size32)
            if box_size < header_size or pos + box_size > limit:
                break
            saw_ftyp = saw_ftyp or box_type == b"ftyp"
            saw_payload = saw_payload or box_type in (b"mdat", b"moov", b"moof")
            pos += box_size
            boxes += 1
    except (OSError, struct.error):
        return 0
    size = pos - start_offset
    return size if saw_ftyp and saw_payload and boxes >= 2 else 0


def carve_stream_file(
    handle,
    start_offset: int,
    sig_name: str,
    sig: Dict[str, Any],
    output_dir: Optional[str] = None,
) -> RecoveredFile:
    """
    Stream-read from `handle` starting at start_offset until the signature's
    footer is found (or max_size reached), optionally writing carved bytes
    to output_dir. Returns the resulting RecoveredFile.
    """
    footer = sig.get("footer")
    max_size = int(sig.get("max_size", 50 * 1024 * 1024))
    extension = sig["extension"]
    mime_type = sig["mime_type"]

    handle.seek(start_offset)
    # Secondary magic confirm (e.g. RIFF must be followed by AVI )
    confirm = sig.get("confirm")
    if confirm:
        peek = handle.read(max(int(sig.get("confirm_offset", 0)) + len(confirm), 16))
        handle.seek(start_offset)
        if not _signature_confirmed(peek, 0, sig):
            return RecoveredFile(
                file_name="skipped_{}.bin".format(start_offset),
                extension="bin",
                size_bytes=0,
                disk_offset=start_offset,
                signature=sig_name,
                integrity="unrecoverable",
                source_kind="pc",
            )

    head_sample = handle.read(64)
    handle.seek(start_offset)
    extension = _refine_video_extension(head_sample, extension)
    if extension == "mov":
        mime_type = "video/quicktime"
    elif extension == "webm":
        mime_type = "video/webm"
    elif extension == "avi":
        mime_type = "video/x-msvideo"

    if extension in ("mp4", "mov", "m4v"):
        estimated = _estimate_contiguous_mp4_size(handle, start_offset, max_size)
        if estimated <= 0:
            return RecoveredFile(
                file_name="skipped_{}.bin".format(start_offset),
                extension="bin",
                size_bytes=0,
                disk_offset=start_offset,
                signature=sig_name,
                integrity=INTEGRITY_UNRECOVERABLE,
                source_kind="pc",
            )
        max_size = estimated

    handle.seek(start_offset)
    hasher = hashlib.sha256()
    written = 0
    out_path = ""
    out_fh = None
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
        out_path = os.path.join(output_dir, "carved_{}.{}".format(start_offset, extension))
        out_fh = open(out_path, "wb")

    found_footer = False
    tail = b""
    try:
        while written < max_size:
            chunk = handle.read(min(EXTRACT_BLOCK_SIZE, max_size - written))
            if not chunk:
                break

            if footer:
                search_zone = tail + chunk
                pos = search_zone.find(footer)
                if pos != -1:
                    cut = max(pos + len(footer) - len(tail), 0)
                    chunk_to_write = chunk[:cut]
                    if out_fh:
                        out_fh.write(chunk_to_write)
                    hasher.update(chunk_to_write)
                    written += len(chunk_to_write)
                    found_footer = True
                    break

            if out_fh:
                out_fh.write(chunk)
            hasher.update(chunk)
            written += len(chunk)
            tail = chunk[-len(footer):] if footer else b""
    finally:
        if out_fh:
            out_fh.close()

    rec = RecoveredFile(
        file_name="carved_{}.{}".format(start_offset, extension),
        extension=extension,
        size_bytes=written,
        disk_offset=start_offset,
        signature=sig_name,
        mime_type=mime_type,
        checksum=hasher.hexdigest(),
        integrity="complete" if (found_footer or not footer) else "partial",
        local_cache_path=out_path,
        source_kind="pc",
    )
    return assess_recovery_integrity(rec)


def _read_mft_record_n(handle, boot: _NtfsBootInfo, record_index: int) -> Optional[bytes]:
    """Read a single MFT record by index from the start of $MFT (contiguous assumption)."""
    mft_offset = boot.mft_cluster * boot.bytes_per_cluster
    record_size = boot.bytes_per_file_record
    handle.seek(mft_offset + record_index * record_size)
    raw = handle.read(record_size)
    if len(raw) < record_size or raw[0:4] != NTFS_RECORD_SIGNATURE:
        return None
    return raw


def load_ntfs_cluster_bitmap(volume: str) -> Tuple[bytes, _NtfsBootInfo, int]:
    """
    Load the NTFS $Bitmap (MFT record #6) as raw bytes.
    Bit=1 => allocated cluster; Bit=0 => unallocated / free (deleted residue).
    Returns (bitmap_bytes, boot, cluster_count_estimate).
    """
    handle = open_volume(volume)
    try:
        boot = _parse_ntfs_boot_sector(handle)
        raw = _read_mft_record_n(handle, boot, 6)
        if not raw:
            raise RuntimeError("Unable to read NTFS $Bitmap (MFT #6).")
        parsed = _parse_mft_record(raw, boot)
        if not parsed:
            raise RuntimeError("Unable to parse NTFS $Bitmap record.")

        bitmap = b""
        if parsed.get("resident_data") is not None:
            bitmap = parsed["resident_data"]
        elif parsed.get("data_runs"):
            # Extract $Bitmap clusters into memory (usually a few MB)
            size = int(parsed.get("size_bytes") or 0)
            chunks: List[bytes] = []
            remaining = size if size > 0 else sum(
                c * boot.bytes_per_cluster for lcn, c in parsed["data_runs"] if lcn >= 0
            )
            for lcn, cluster_count in parsed["data_runs"]:
                if remaining <= 0:
                    break
                if lcn < 0:
                    fill = min(cluster_count * boot.bytes_per_cluster, remaining)
                    chunks.append(b"\x00" * fill)
                    remaining -= fill
                    continue
                handle.seek(lcn * boot.bytes_per_cluster)
                to_read = min(cluster_count * boot.bytes_per_cluster, remaining)
                chunks.append(handle.read(to_read))
                remaining -= to_read
            bitmap = b"".join(chunks)
        else:
            raise RuntimeError("$Bitmap has no readable $DATA.")

        cluster_count = len(bitmap) * 8
        log(
            "Loaded NTFS $Bitmap: {} bytes (≈{} clusters) for unallocated-only carve.".format(
                len(bitmap), cluster_count
            )
        )
        return bitmap, boot, cluster_count
    finally:
        handle.close()


def cluster_is_allocated(bitmap: bytes, cluster: int) -> bool:
    """True if cluster is ALLOCATED (active file). Unknown past end => treated allocated (skip)."""
    if cluster < 0:
        return True
    byte_i = cluster // 8
    if byte_i >= len(bitmap):
        return True
    return bool(bitmap[byte_i] & (1 << (cluster % 8)))


def _volume_byte_is_unallocated(bitmap: bytes, boot: _NtfsBootInfo, disk_offset: int) -> bool:
    if disk_offset < 0:
        return False
    cluster = disk_offset // boot.bytes_per_cluster
    return not cluster_is_allocated(bitmap, cluster)


if HAS_PYTSK3:

    class _PytskImg(pytsk3.Img_Info):  # type: ignore[misc, valid-type]
        """Thin Img_Info wrapper over an already-opened binary volume handle."""

        def __init__(self, path: str):
            self._path = path
            self._fh = open_volume(path if not path.upper().startswith("\\\\.\\") else path)
            try:
                self._fh.seek(0, os.SEEK_END)
                self._size = int(self._fh.tell())
            except OSError:
                self._size = 0
            pytsk3.Img_Info.__init__(self, "")

        def close(self) -> None:
            try:
                self._fh.close()
            except Exception:
                pass

        def read(self, offset: int, size: int) -> bytes:  # type: ignore[override]
            self._fh.seek(offset)
            return self._fh.read(size)

        def get_size(self) -> int:  # type: ignore[override]
            return self._size

else:

    class _PytskImg:  # type: ignore[no-redef]
        def __init__(self, *args: Any, **kwargs: Any):
            raise RuntimeError("pytsk3 not available")


def scan_deleted_via_pytsk3(
    volume: str,
    output_dir: Optional[str] = None,
    max_files: int = 2000,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    cancel_cb: Optional[Callable[[], bool]] = None,
    max_walk_entries: int = 30000,
) -> List[RecoveredFile]:
    """
    Walk the filesystem with pytsk3 and ONLY collect entries whose meta/name
    flags include TSK_FS_META_FLAG_UNALLOC / TSK_FS_NAME_FLAG_UNALLOC.
    Active (ALLOC) files are never returned.
    """
    if not HAS_PYTSK3:
        log("pytsk3 not installed — skipping Sleuth Kit deleted walk.")
        return []

    results: List[RecoveredFile] = []
    path = normalize_volume(volume)
    img = None
    try:
        try:
            img = pytsk3.Img_Info(path)
        except Exception:
            img = _PytskImg(volume)
        fs = pytsk3.FS_Info(img)
    except Exception as exc:
        log("pytsk3 FS open failed: {}".format(exc))
        if img is not None and hasattr(img, "close"):
            try:
                img.close()
            except Exception:
                pass
        return []

    output_dir = output_dir or os.path.join(tempfile.gettempdir(), "wise_pytsk_deleted")
    os.makedirs(output_dir, exist_ok=True)
    seen: Set[str] = set()
    walked = 0
    walk_limit = max(1000, int(max_walk_entries or 30000))

    def _is_unalloc(entry) -> bool:
        try:
            if entry.info.name and (
                int(entry.info.name.flags) & int(pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
            ):
                return True
        except Exception:
            pass
        try:
            if entry.info.meta and (
                int(entry.info.meta.flags) & int(pytsk3.TSK_FS_META_FLAG_UNALLOC)
            ):
                return True
        except Exception:
            pass
        return False

    def _is_dir(entry) -> bool:
        try:
            return int(entry.info.meta.type) == int(pytsk3.TSK_FS_META_TYPE_DIR)
        except Exception:
            return False

    def _walk(directory, prefix: str, depth: int = 0) -> None:
        nonlocal walked
        if len(results) >= max_files or depth > 40 or walked >= walk_limit:
            return
        try:
            iterator = iter(directory)
        except Exception:
            return
        for entry in iterator:
            if cancel_cb and cancel_cb():
                return
            walked += 1
            if progress_cb and (walked <= 8 or walked % 256 == 0):
                progress_cb(min(walked, walk_limit), walk_limit)
            if len(results) >= max_files or walked >= walk_limit:
                return
            try:
                raw_name = entry.info.name.name
            except Exception:
                continue
            if isinstance(raw_name, bytes):
                name = raw_name.decode("utf-8", errors="replace")
            else:
                name = str(raw_name)
            if name in (".", ".."):
                continue
            full = (prefix.rstrip("/") + "/" + name) if prefix else name

            # Recurse into directories (allocated dirs still hold deleted children)
            if entry.info.meta is not None and _is_dir(entry):
                try:
                    _walk(entry.as_directory(), full, depth + 1)
                except Exception:
                    try:
                        _walk(fs.open_dir(path=full), full, depth + 1)
                    except Exception:
                        pass

            if not _is_unalloc(entry):
                continue  # ACTIVE / allocated — skip
            if entry.info.meta is None:
                continue
            if _is_dir(entry):
                continue

            key = "{}:{}".format(full, getattr(entry.info.meta, "addr", -1))
            if key in seen:
                continue
            seen.add(key)

            size = int(getattr(entry.info.meta, "size", 0) or 0)
            ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            if ext and not _is_user_file_ext(ext):
                continue

            rec = RecoveredFile(
                file_name=name,
                extension=ext,
                size_bytes=size,
                signature="pytsk_unalloc",
                source_volume=volume,
                original_path=full,
                source_kind="pc",
                is_just_deleted=True,
            )
            # Timestamps from Sleuth Kit (seconds since epoch when available)
            try:
                cr = int(getattr(entry.info.meta, "crtime", 0) or 0)
                md = int(getattr(entry.info.meta, "mtime", 0) or 0)
                ctime = datetime.fromtimestamp(cr) if cr > 0 else None
                mtime = datetime.fromtimestamp(md) if md > 0 else None
                apply_datetime_fields(
                    rec, created=ctime, modified=mtime, mft_changed=mtime, deleted_hint=True
                )
            except Exception:
                pass

            # Extract deleted file bytes when still readable
            if size > 0 and size < 200 * 1024 * 1024:
                try:
                    fobj = entry
                    data = fobj.read_random(0, min(size, 8 * 1024 * 1024))
                    if data:
                        safe = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name) or "deleted"
                        out = os.path.join(output_dir, "tsk_{}_{}".format(len(results), safe))
                        with open(out, "wb") as fh:
                            fh.write(data)
                            left = size - len(data)
                            off = len(data)
                            while left > 0:
                                chunk = fobj.read_random(off, min(left, EXTRACT_BLOCK_SIZE))
                                if not chunk:
                                    break
                                fh.write(chunk)
                                off += len(chunk)
                                left -= len(chunk)
                        rec.local_cache_path = out
                        rec.size_bytes = os.path.getsize(out)
                        if rec.size_bytes > 0 and rec.size_bytes <= SCAN_PRECACHE_MAX_BYTES:
                            _maybe_store_cached_data(
                                rec,
                                _safe_read_file_bytes(out, max_bytes=SCAN_PRECACHE_MAX_BYTES + 1),
                                limit=SCAN_PRECACHE_MAX_BYTES,
                            )
                        apply_sniff_to_item(rec)
                except Exception as exc:
                    log("pytsk extract failed for {}: {}".format(full, exc))

            assess_recovery_integrity(rec)
            results.append(rec)
            if progress_cb:
                progress_cb(len(results), max_files)

    try:
        _walk(fs.open_dir(path="/"), "", 0)
    except Exception as exc:
        log("pytsk3 walk error: {}".format(exc))
    finally:
        if img is not None and hasattr(img, "close"):
            try:
                img.close()
            except Exception:
                pass

    if progress_cb:
        progress_cb(walk_limit, walk_limit)
    log(
        "pytsk3 deleted/unalloc walk found {} item(s) after {} entries.".format(
            len(results), walked
        )
    )
    return results


def carve_volume(
    volume: str,
    output_dir: str,
    max_bytes: Optional[int] = None,
    signatures: Optional[Sequence[str]] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    cancel_cb: Optional[Callable[[], bool]] = None,
) -> List[RecoveredFile]:
    """
    Deep-carve ONLY unallocated NTFS clusters (bit=0 in $Bitmap).

    Allocated clusters belonging to active/normal files are completely
    skipped so live JPEGs/MP4s never appear in recovery results.
    """
    sig_items = [(name, CARVE_SIGNATURES[name]) for name in (signatures or CARVE_SIGNATURES.keys())]
    results: List[RecoveredFile] = []

    try:
        bitmap, boot, cluster_count = load_ntfs_cluster_bitmap(volume)
    except Exception as exc:
        log("Unallocated carve aborted — cannot load $Bitmap: {}".format(exc))
        return results

    bpc = boot.bytes_per_cluster
    handle = open_volume(volume)
    total_read = 0
    # Accumulate contiguous free-cluster runs, then signature-scan each run
    run_buf = bytearray()
    run_base_offset = -1
    max_run = 16 * 1024 * 1024  # flush large free runs periodically

    def _flush_run() -> None:
        nonlocal run_buf, run_base_offset
        if not run_buf or run_base_offset < 0:
            run_buf = bytearray()
            run_base_offset = -1
            return
        carved = carve_buffer(
            bytes(run_buf),
            base_offset=run_base_offset,
            source_volume=volume,
            extract_payload=False,
            max_files=200,
        )
        for hit in carved:
            if _near_duplicate_offset(results, hit.disk_offset):
                continue
            sig_name = hit.signature if hit.signature in CARVE_SIGNATURES else ""
            if not sig_name:
                for sn, sg in CARVE_SIGNATURES.items():
                    if sg.get("extension") == (hit.extension or ""):
                        sig_name = sn
                        break
            if not sig_name:
                continue
            sig = CARVE_SIGNATURES[sig_name]
            try:
                rec = carve_stream_file(handle, hit.disk_offset, sig_name, sig, output_dir)
            except Exception:
                continue
            rec.source_volume = volume
            rec.is_just_deleted = True
            rec.signature = "unalloc_carve"
            if rec.size_bytes > 0 and _volume_byte_is_unallocated(bitmap, boot, rec.disk_offset):
                assess_recovery_integrity(rec)
                results.append(rec)
                if found_cb:
                    try:
                        found_cb(rec)
                    except Exception:
                        pass
        run_buf = bytearray()
        run_base_offset = -1
        handle.seek(0)  # position irrelevant; carve_stream seeks itself

    try:
        # Iterate clusters; only append UNALLOCATED ones into the carve buffer
        end_cluster = cluster_count
        if max_bytes:
            end_cluster = min(end_cluster, max(1, max_bytes // bpc))

        for cluster in range(end_cluster):
            if cancel_cb and cancel_cb():
                break
            if progress_cb and cluster % 4096 == 0:
                progress_cb(cluster * bpc, end_cluster * bpc)

            if cluster_is_allocated(bitmap, cluster):
                # Boundary of free space — flush any pending unalloc run
                if run_buf:
                    _flush_run()
                continue

            disk_off = cluster * bpc
            handle.seek(disk_off)
            data = handle.read(bpc)
            if not data:
                break
            if run_base_offset < 0:
                run_base_offset = disk_off
            run_buf.extend(data)
            total_read += len(data)
            if len(run_buf) >= max_run:
                _flush_run()

            if max_bytes and total_read >= max_bytes:
                break

        if run_buf:
            _flush_run()
    finally:
        handle.close()

    log("Unallocated carve found {} orphan/fragment(s).".format(len(results)))
    return results


def _load_active_ntfs_byte_ranges(
    volume: str, max_records: int = 500_000
) -> Tuple[List[int], List[Tuple[int, int]]]:
    """
    Build merged byte ranges owned by active MFT records.

    Hybrid full-volume fallback uses these ranges to avoid presenting ordinary
    live files as deleted merely because their JPEG/PNG/MP4 magic was seen.
    """
    handle = open_volume(volume)
    ranges: List[Tuple[int, int]] = []
    try:
        boot = _parse_ntfs_boot_sector(handle)
        mft_offset = boot.mft_cluster * boot.bytes_per_cluster
        record_size = boot.bytes_per_file_record
        handle.seek(mft_offset)
        for _index in range(max_records):
            raw = handle.read(record_size)
            if len(raw) < record_size:
                break
            if raw[:4] != NTFS_RECORD_SIGNATURE:
                continue
            try:
                parsed = _parse_mft_record(raw, boot)
            except Exception:
                continue
            if not parsed or not parsed.get("in_use") or parsed.get("is_directory"):
                continue
            for lcn, cluster_count in parsed.get("data_runs") or []:
                if lcn < 0 or cluster_count <= 0:
                    continue
                start = int(lcn) * boot.bytes_per_cluster
                end = start + int(cluster_count) * boot.bytes_per_cluster
                ranges.append((start, end))
    finally:
        handle.close()

    if not ranges:
        return [], []
    ranges.sort()
    merged: List[Tuple[int, int]] = []
    for start, end in ranges:
        if merged and start <= merged[-1][1]:
            if end > merged[-1][1]:
                merged[-1] = (merged[-1][0], end)
        else:
            merged.append((start, end))
    return [start for start, _ in merged], merged


def _offset_in_ranges(
    offset: int, starts: Sequence[int], ranges: Sequence[Tuple[int, int]]
) -> bool:
    """O(log n) active-file range lookup."""
    if not starts:
        return False
    idx = bisect.bisect_right(starts, offset) - 1
    return idx >= 0 and ranges[idx][0] <= offset < ranges[idx][1]


def carve_volume_legacy_full(
    volume: str,
    output_dir: str,
    max_bytes: Optional[int] = None,
    signatures: Optional[Sequence[str]] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    cancel_cb: Optional[Callable[[], bool]] = None,
    exclude_active_ranges: bool = False,
    max_files: int = 2000,
) -> List[RecoveredFile]:
    """
    DEPRECATED full-volume carve (includes allocated space). Kept for emergency
    forensic use only — normal Deep Scan uses carve_volume (unallocated-only).
    """
    log("WARNING: hybrid full-volume carve is scanning allocated and free clusters.")
    sig_items = [(name, CARVE_SIGNATURES[name]) for name in (signatures or CARVE_SIGNATURES.keys())]
    results: List[RecoveredFile] = []
    active_starts: List[int] = []
    active_ranges: List[Tuple[int, int]] = []
    if exclude_active_ranges:
        try:
            active_starts, active_ranges = _load_active_ntfs_byte_ranges(volume)
            _dbg(
                "Hybrid active-file exclusion loaded {} merged range(s).".format(
                    len(active_ranges)
                )
            )
        except Exception as exc:
            _dbg("Hybrid active-range exclusion unavailable: {}".format(exc))
    handle = open_volume(volume)
    offset = 0
    total_read = 0
    tail = b""
    read_window = CLUSTER_SIZE * 64
    try:
        while True:
            if cancel_cb and cancel_cb():
                _dbg("Hybrid full-volume carve cancelled.")
                break
            if max_bytes and total_read >= max_bytes:
                break
            chunk = handle.read(read_window)
            if not chunk:
                break
            window = tail + chunk
            window_base = offset - len(tail)
            for sig_name, sig in sig_items:
                for header, offset_match in _iter_signature_headers(sig):
                    for local_start in _candidate_starts(
                        window, header, offset_match, SIGNATURE_SLACK
                    ):
                        if not _signature_confirmed(window, local_start, sig):
                            continue
                        start = window_base + local_start
                        if start < 0 or _near_duplicate_offset(results, start):
                            continue
                        if _offset_in_ranges(start, active_starts, active_ranges):
                            continue
                        rec = carve_stream_file(handle, start, sig_name, sig, output_dir)
                        rec.source_volume = volume
                        rec.is_just_deleted = True
                        rec.signature = "raw_hybrid_{}".format(sig_name)
                        rec.meta_label = "💎 Hybrid Raw Candidate"
                        apply_sniff_to_item(rec)
                        assess_recovery_integrity(rec)
                        if rec.size_bytes > 0:
                            results.append(rec)
                            if found_cb:
                                try:
                                    found_cb(rec)
                                except Exception:
                                    pass
                        handle.seek(offset + len(chunk))
                        if len(results) >= max_files:
                            _dbg("Hybrid candidate cap reached ({}).".format(max_files))
                            return results
            keep = OVERLAP_SIZE
            tail = window[-keep:] if len(window) > keep else window
            offset += len(chunk)
            total_read += len(chunk)
            if progress_cb:
                progress_cb(total_read, max_bytes or -1)
    finally:
        handle.close()
    return results


# ---------------------------------------------------------------------------
# 9. ADB (Android Debug Bridge) integration
# ---------------------------------------------------------------------------

PLATFORM_TOOLS_URL = "https://dl.google.com/android/repository/platform-tools-latest-windows.zip"


def find_local_adb() -> Optional[str]:
    """Look for adb.exe in ./platform-tools next to this module first, then fall back to PATH."""
    candidates = [
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "platform-tools", "adb.exe"),
        os.path.join(os.getcwd(), "platform-tools", "adb.exe"),
    ]
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate

    which = shutil.which("adb") or shutil.which("adb.exe")
    return which or None


def ensure_local_adb(
    dest_dir: Optional[str] = None,
    timeout: int = 60,
    progress_cb: Optional[Callable[[str], None]] = None,
    force_download: bool = False,
) -> Optional[str]:
    """
    Ensure a working adb.exe is available, downloading Google's official
    platform-tools zip and extracting it to ./platform-tools if not already
    present locally or on PATH.
    """
    def _prog(msg: str) -> None:
        log(msg)
        if progress_cb:
            try:
                progress_cb(msg)
            except Exception:
                pass

    existing = find_local_adb()
    if existing and not force_download:
        return existing

    dest_dir = dest_dir or os.path.dirname(os.path.abspath(__file__))
    target_dir = os.path.join(dest_dir, "platform-tools")
    zip_path = os.path.join(dest_dir, "_platform-tools.zip")

    try:
        _prog("Downloading Android platform-tools from {}".format(PLATFORM_TOOLS_URL))
        req = urllib.request.Request(PLATFORM_TOOLS_URL, headers={"User-Agent": "WiseDataRecovery/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as response, open(zip_path, "wb") as out_fh:
            shutil.copyfileobj(response, out_fh)

        _prog("Extracting platform-tools to {}".format(target_dir))
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(dest_dir)
    except Exception as exc:
        _prog("Failed to download/extract platform-tools: {}".format(exc))
        return None
    finally:
        if os.path.isfile(zip_path):
            try:
                os.remove(zip_path)
            except OSError:
                pass

    adb_path = os.path.join(target_dir, "adb.exe")
    if os.path.isfile(adb_path):
        _prog("Local ADB ready: {}".format(adb_path))
        return adb_path
    return None


@dataclass
class AdbDevice:
    serial: str
    state: str = "device"
    model: str = ""
    manufacturer: str = ""
    android_version: str = ""

    @property
    def display_name(self) -> str:
        parts = [p for p in (self.manufacturer, self.model) if p]
        return " ".join(parts) if parts else self.serial

    @property
    def label(self) -> str:
        bits = [self.display_name, self.serial]
        if self.state and self.state != "device":
            bits.append("[{}]".format(self.state))
        return " - ".join(bits)


class AdbClient:
    """Thin, dependency-free wrapper around the adb command-line tool."""

    def __init__(self, adb_path: Optional[str] = None):
        self.adb_path = adb_path or find_local_adb()

    def available(self) -> bool:
        return bool(self.adb_path and os.path.isfile(self.adb_path))

    def _run(self, args: List[str], serial: Optional[str] = None, timeout: int = 30):
        if not self.available():
            raise RuntimeError("adb executable is not available.")
        cmd = [self.adb_path]
        if serial:
            cmd += ["-s", serial]
        cmd += args
        creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        return subprocess.run(cmd, capture_output=True, timeout=timeout, creationflags=creationflags)

    def list_devices(self) -> List[AdbDevice]:
        """List connected/authorized Android devices with a few basic build.prop properties."""
        devices: List[AdbDevice] = []
        if not self.available():
            return devices

        proc = self._run(["devices"])
        lines = proc.stdout.decode("utf-8", errors="ignore").splitlines()
        for line in lines[1:]:
            line = line.strip()
            if not line or "\t" not in line:
                continue
            serial, state = line.split("\t", 1)
            device = AdbDevice(serial=serial.strip(), state=state.strip())
            if device.state == "device":
                device.model = self._get_prop(device.serial, "ro.product.model")
                device.manufacturer = self._get_prop(device.serial, "ro.product.manufacturer")
                device.android_version = self._get_prop(device.serial, "ro.build.version.release")
            devices.append(device)
        return devices

    def restart_server(self) -> None:
        """Restart the ADB daemon — often fixes 'no devices' after cable plug/unplug."""
        if not self.available():
            return
        try:
            self._run(["kill-server"], timeout=15)
        except Exception:
            pass
        try:
            self._run(["start-server"], timeout=20)
        except Exception:
            pass
        # Give USB enumeration a moment on Windows
        time.sleep(1.0)

    def _get_prop(self, serial: str, prop: str) -> str:
        try:
            return self.shell(serial, "getprop {}".format(prop), timeout=10).strip()
        except Exception:
            return ""

    def shell(self, serial: str, command: str, timeout: int = 30) -> str:
        """Run a shell command on the device and return decoded stdout text."""
        proc = self._run(["shell", command], serial=serial, timeout=timeout)
        return proc.stdout.decode("utf-8", errors="ignore")

    def exec_out_binary(self, serial: str, command: str, timeout: int = 60) -> bytes:
        """Run 'adb exec-out <command>' and return the raw stdout bytes (binary-safe)."""
        proc = self._run(["exec-out", command], serial=serial, timeout=timeout)
        return proc.stdout

    def exec_out_stream(
        self,
        serial: str,
        command: str,
        chunk_cb: Callable[[bytes], None],
        timeout: int = 600,
    ) -> int:
        """
        Stream binary stdout from ``adb exec-out <command>`` in chunks.
        Returns total bytes delivered to chunk_cb.
        """
        if not self.available():
            raise RuntimeError("adb executable is not available.")
        cmd = [self.adb_path, "-s", serial, "exec-out", "sh", "-c", command]
        creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        total = 0
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=creationflags,
        )
        try:
            assert proc.stdout is not None
            while True:
                chunk = proc.stdout.read(256 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                chunk_cb(chunk)
            proc.wait(timeout=timeout)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
            raise
        return total

    def pull(self, serial: str, remote_path: str, local_path: str, timeout: int = 120) -> bool:
        os.makedirs(os.path.dirname(os.path.abspath(local_path)) or ".", exist_ok=True)
        proc = self._run(["pull", remote_path, local_path], serial=serial, timeout=timeout)
        return proc.returncode == 0

    def push(self, serial: str, local_path: str, remote_path: str, timeout: int = 120) -> bool:
        proc = self._run(["push", local_path, remote_path], serial=serial, timeout=timeout)
        return proc.returncode == 0

    def mkdir_p(self, serial: str, remote_dir: str) -> bool:
        try:
            self.shell(serial, "mkdir -p '{}'".format(remote_dir), timeout=15)
            return True
        except Exception:
            return False

    def trigger_media_scan(self, serial: str, remote_path: str) -> bool:
        """
        Make a newly pushed media file visible in Gallery apps: first via a
        MEDIA_SCANNER_SCAN_FILE broadcast, then via a direct MediaStore
        content-provider insert as a fallback for stricter Android versions.
        """
        ok = True
        try:
            self.shell(
                serial,
                "am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file://{}".format(remote_path),
                timeout=15,
            )
        except Exception:
            ok = False

        try:
            self.shell(
                serial,
                "content insert --uri content://media/external/images/media "
                "--bind _data:s:'{}'".format(remote_path),
                timeout=15,
            )
        except Exception:
            ok = False

        return ok


# ---------------------------------------------------------------------------
# 10. Mobile + PC smart fallback (media cache / recycle / recent artifacts)
# ---------------------------------------------------------------------------

# Primary trash + MediaStore rename targets
# Xiaomi/HyperOS keeps gallery deletes under DCIM/.globalTrash (hidden .Name.ext)
MOBILE_TRASH_ONLY_PATHS: Tuple[str, ...] = (
    "/sdcard/DCIM/.globalTrash",
    "/storage/emulated/0/DCIM/.globalTrash",
    "/storage/emulated/999/DCIM/.globalTrash",
    "/sdcard/Pictures/.globalTrash",
    "/sdcard/MIUI/Gallery/cloud/.trashBin",
    "/storage/emulated/0/MIUI/Gallery/cloud/.trashBin",
    "/sdcard/.Trash",
    "/sdcard/Trash",
    "/sdcard/.trash",
    "/sdcard/.Trash/files",
    "/sdcard/Trash/files",
    "/sdcard/.FilesByGoogleTrash",
    "/storage/emulated/0/.FilesByGoogleTrash",
    "/data/media/0/.trash",
    "/sdcard/Android/data/com.android.gallery3d/files/.trash",
    "/sdcard/Android/data/com.miui.gallery/files/.trash",
    "/sdcard/Android/data/com.miui.gallery/files/trashBin",
    "/sdcard/Android/data/com.google.android.apps.photos/files/trash",
    "/sdcard/Android/data/com.sec.android.gallery3d/files/.trash",
    "/sdcard/Android/data/com.sec.android.gallery3d/files/trash",
    "/sdcard/Android/data/com.oneplus.gallery/files/.trash",
    "/sdcard/Android/data/com.coloros.gallery3d/files/.trash",
    "/sdcard/Android/data/com.huawei.photos/files/.trash",
    "/sdcard/Android/data/com.vivo.gallery/files/.trash",
    "/sdcard/Android/data/com.vivo.gallery/files/trash",
    "/sdcard/Android/data/com.vivo.gallery/files/Trash",
    "/sdcard/Android/data/com.oplus.gallery/files/.trash",
    "/sdcard/Android/media/com.whatsapp/WhatsApp/.trash",
    "/sdcard/WhatsApp/.trash",
    # Vivo Gallery "Recently Deleted" on shared storage (official path)
    # Hidden files like ".IMG_2026....jpg" — strip leading dot to restore.
    "/sdcard/Pictures/vivogallery/trash",
    "/storage/emulated/0/Pictures/vivogallery/trash",
    "/sdcard/Pictures/vivoGallery/trash",
    "/sdcard/Pictures/VivoGallery/trash",
    "/sdcard/Pictures/vivogallery/Trash",
    "/sdcard/DCIM/vivogallery/trash",
    "/sdcard/.recycle",
    "/sdcard/.RecycleBin",
    "/sdcard/RecycleBin",
    "/sdcard/.Recycler",
    # Samsung Gallery
    "/sdcard/DCIM/.Trash",
    "/sdcard/DCIM/.trash",
    "/sdcard/Android/data/com.sec.android.gallery3d/files/Trash",
    "/sdcard/Android/data/com.sec.android.gallery3d/cache/Trash",
    # Huawei / Honor
    "/sdcard/HWCamera/.trash",
    "/sdcard/HWCamera/trash",
    "/sdcard/Pictures/huawei/trash",
    "/sdcard/Android/data/com.huawei.photos/files/trash",
    "/sdcard/Android/data/com.huawei.photos/files/Trash",
    "/sdcard/Android/data/com.hihonor.photos/files/trash",
    # Motorola / Lenovo
    "/sdcard/Android/data/com.motorola.gallery/files/trash",
    "/sdcard/Android/data/com.zui.gallery/files/trash",
    # Google Pixel / AOSP
    "/sdcard/Android/data/com.google.android.apps.photos/files/trash",
    "/storage/emulated/0/Android/media/com.google.android.apps.photos/.Trash",
    # Nothing / OnePlus / OPPO extended
    "/sdcard/Android/data/com.nothing.gallery/files/trash",
    "/sdcard/Android/data/com.oplus.gallery/files/trash",
    "/sdcard/Android/data/com.oplus.gallery/files/Trash",
    "/sdcard/Android/data/com.realme.gallery/files/trash",
    # File Manager recycle (ColorOS / MIUI / generic)
    "/sdcard/Android/data/com.coloros.filemanager/files/Recycle",
    "/sdcard/Android/data/com.miui.cleaner/files/trash",
    "/sdcard/.fileManagerTrash",
)

# Shared-storage roots scanned in Maximum Non-Root mode (owner + XSpace).
MOBILE_STORAGE_ROOTS: Tuple[str, ...] = (
    "/sdcard",
    "/storage/emulated/0",
    "/storage/emulated/999",
)

MOBILE_RECENT_VIDEO_ROOTS: Tuple[str, ...] = (
    "/sdcard/DCIM",
    "/sdcard/Pictures",
    "/sdcard/Movies",
    "/sdcard/Download",
    "/sdcard/DCIM/Camera",
    "/sdcard/DCIM/Screenrecorder",
    "/sdcard/DCIM/ScreenRecorder",
    "/sdcard/Pictures/WeiXin",
    "/sdcard/Android/media/com.whatsapp/WhatsApp/Media",
    "/storage/emulated/0/DCIM",
    "/storage/emulated/0/Pictures",
    "/storage/emulated/0/Movies",
    "/storage/emulated/0/Download",
    "/storage/emulated/999/DCIM",
    "/storage/emulated/999/Pictures",
    "/storage/emulated/999/Movies",
)

# Folders where user PNGs / screenshots are commonly soft-deleted
MOBILE_PHOTO_HUNT_DIRS: Tuple[str, ...] = (
    "/sdcard/Pictures/Screenshots",
    "/sdcard/Pictures/Screenshot",
    "/sdcard/DCIM/Screenshots",
    "/sdcard/DCIM/Screenshot",
    "/sdcard/Pictures",
    "/sdcard/Download",
    "/sdcard/DCIM",
    "/sdcard/DCIM/Camera",
    "/storage/emulated/0/Pictures/Screenshots",
    "/storage/emulated/0/Pictures/Screenshot",
    "/storage/emulated/0/DCIM/Screenshots",
    "/storage/emulated/0/Pictures",
    "/storage/emulated/0/Download",
    "/storage/emulated/0/DCIM",
    "/storage/emulated/0/DCIM/Camera",
    "/mnt/shell/emulated/0/Pictures/Screenshots",
    "/mnt/shell/emulated/0/Pictures",
    "/mnt/shell/emulated/0/DCIM",
)

# Android 11+ keeps .trashed-<ms>-name.ext in the original media folders
MOBILE_MEDIA_LIBRARY_ROOTS: Tuple[str, ...] = (
    "/sdcard/DCIM",
    "/sdcard/Pictures",
    "/sdcard/Pictures/Restored",
    "/sdcard/Movies",
    "/sdcard/Download",
    "/sdcard/WhatsApp/Media",
    "/storage/emulated/0/DCIM",
    "/storage/emulated/0/Pictures",
    "/storage/emulated/0/Pictures/Restored",
    "/storage/emulated/0/Movies",
    "/storage/emulated/0/Download",
)

# Fallback: hidden caches that still hold recently-deleted media bytes
MOBILE_MEDIA_CACHE_PATHS: Tuple[str, ...] = (
    "/sdcard/.thumbnails",
    "/sdcard/DCIM/.thumbnails",
    "/sdcard/Pictures/.thumbnails",
    "/sdcard/Android/data/com.miui.gallery/cache",
    "/sdcard/Android/data/com.miui.gallery/files",
    "/sdcard/Android/data/com.android.gallery3d/cache",
    "/sdcard/Android/data/com.android.gallery3d/files",
    "/sdcard/Android/data/com.google.android.apps.photos/cache",
    "/sdcard/Android/data/com.sec.android.gallery3d/cache",
    "/sdcard/Android/data/com.oneplus.gallery/cache",
    "/sdcard/Android/data/com.coloros.gallery3d/cache",
    "/sdcard/Android/data/com.coloros.gallery3d/cache/preload",
    "/sdcard/Android/data/com.oplus.gallery/cache",
    "/sdcard/Android/data/com.huawei.photos/cache",
    "/sdcard/Android/data/com.vivo.gallery/cache",
    "/sdcard/Android/data/com.oplus.gallery/cache",
)

# Xiaomi Gallery disk-cache tiers — often keep a JPEG/preview after recycle emptied
MOBILE_GALLERY_DISK_CACHE_PATHS: Tuple[str, ...] = (
    "/sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/full_size",
    "/sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/original_size",
    "/sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/small_size",
    "/sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/mini_size",
    "/sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/micro_size",
    "/sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/tiny_size",
    "/sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/image_manager_disk_cache",
)

MOBILE_QUICK_PATHS = MOBILE_TRASH_ONLY_PATHS
MOBILE_GALLERY_TRASH_PATHS = MOBILE_TRASH_ONLY_PATHS + MOBILE_MEDIA_CACHE_PATHS
MOBILE_DEEP_ROOTS = MOBILE_GALLERY_TRASH_PATHS

RECENT_HOURS = 24
# Soft-deleted gallery items often keep the original taken-date mtime; window is
# for "recent deletes we care about", not find -mtime alone.
MOBILE_RECENT_DELETE_DAYS = 7
MOBILE_MAXIMUM_RECENT_DAYS = 14
MOBILE_JUST_DELETED_MINUTES = 60 * 24 * 7  # Just Deleted covers ~7 days of recycle

GOOGLE_PHOTOS_TRASH_URL = "https://photos.google.com/trash"

# ---------------------------------------------------------------------------
# Legacy Android shell compatibility (Android 5.x / toolbox without find/head)
# Vivo Y31A (API 22) has no `find`, no `head`, no `sed`, and `ls -t`/`ls -1`
# are unsupported — every modern ADB pipeline would return empty otherwise.
# ---------------------------------------------------------------------------

_SHELL_CAPS_CACHE: Dict[str, "MobileShellCaps"] = {}

# Chinese OEM folder names (Unicode escapes — must match on-device paths on Vivo etc.)
_MOBILE_FOLDER_CAMERA = "\u76f8\u673a"
_MOBILE_FOLDER_CAMCORDER = "\u6444\u50cf\u5934"

# Camera / media roots used across OEMs (incl. localized folder names on old Vivo)
MOBILE_CAMERA_DIRS: Tuple[str, ...] = (
    "/sdcard/DCIM/Camera",
    "/sdcard/DCIM/100ANDRO",
    "/sdcard/DCIM/100MEDIA",
    "/sdcard/DCIM/Screenrecorder",
    "/sdcard/DCIM/ScreenRecorder",
    "/sdcard/{}".format(_MOBILE_FOLDER_CAMERA),
    "/sdcard/{}".format(_MOBILE_FOLDER_CAMCORDER),
    "/mnt/shell/emulated/0/DCIM/Camera",
    "/mnt/shell/emulated/0/DCIM/100ANDRO",
    "/mnt/shell/emulated/0/{}".format(_MOBILE_FOLDER_CAMERA),
    "/storage/emulated/legacy/DCIM/Camera",
    "/storage/emulated/legacy/{}".format(_MOBILE_FOLDER_CAMERA),
    "/storage/emulated/0/DCIM/Camera",
)


@dataclass
class MobileShellCaps:
    """What the device shell can actually run (probed once per serial)."""

    serial: str = ""
    sdk: int = 0
    release: str = ""
    has_head: bool = True
    has_sed: bool = True
    has_find: bool = True
    has_ls_t: bool = True
    has_ls_1: bool = True
    has_printf: bool = True
    has_sort: bool = True
    has_cut: bool = True
    storage_root: str = "/sdcard"
    legacy: bool = False

    @property
    def needs_python_truncate(self) -> bool:
        return not self.has_head and not self.has_sed

    @property
    def can_pipe_sort_cut(self) -> bool:
        return bool(self.has_sort and self.has_cut and self.has_head)


def probe_mobile_shell_caps(
    client: Optional["AdbClient"] = None,
    serial: str = "",
    *,
    force: bool = False,
) -> MobileShellCaps:
    client = client or AdbClient()
    if not serial:
        return MobileShellCaps()
    if not force and serial in _SHELL_CAPS_CACHE:
        return _SHELL_CAPS_CACHE[serial]
    caps = MobileShellCaps(serial=serial)
    try:
        sdk_s = client.shell(serial, "getprop ro.build.version.sdk", timeout=10).strip()
        caps.sdk = int(re.sub(r"\D", "", sdk_s) or "0")
    except Exception:
        caps.sdk = 0
    try:
        caps.release = client.shell(
            serial, "getprop ro.build.version.release", timeout=10
        ).strip()
    except Exception:
        caps.release = ""

    def _tool_ok(probe_cmd: str, bad_markers: Tuple[str, ...]) -> bool:
        try:
            out = client.shell(serial, probe_cmd, timeout=12)
        except Exception:
            return False
        low = (out or "").lower()
        return not any(m in low for m in bad_markers)

    caps.has_head = _tool_ok(
        "echo ok | head -n 1",
        ("not found", "unknown", "no such file", "bad"),
    ) and "ok" in client.shell(serial, "echo ok | head -n 1", timeout=12)
    # Re-check head more carefully
    try:
        hout = client.shell(serial, "echo hello | head -n 1", timeout=10)
        caps.has_head = "hello" in (hout or "") and "not found" not in (hout or "").lower()
    except Exception:
        caps.has_head = False

    try:
        sout = client.shell(serial, "echo hello | sed -n '1p'", timeout=10)
        caps.has_sed = "hello" in (sout or "") and "not found" not in (sout or "").lower()
    except Exception:
        caps.has_sed = False

    try:
        sort_out = client.shell(serial, "echo b; echo a | sort 2>&1", timeout=10)
        # Some shells print errors to the same stream when sort is missing
        caps.has_sort = "not found" not in (sort_out or "").lower() and "unknown" not in (
            sort_out or ""
        ).lower()
        # Stronger probe: sorted order
        sort2 = client.shell(serial, "printf 'b\\na\\n' | sort 2>&1", timeout=10)
        if "not found" in (sort2 or "").lower():
            caps.has_sort = False
        elif caps.has_sort and "a" in (sort2 or "") and "b" in (sort2 or ""):
            caps.has_sort = True
    except Exception:
        caps.has_sort = False

    try:
        cut_out = client.shell(serial, "echo '1 2' | cut -d' ' -f2 2>&1", timeout=10)
        caps.has_cut = (
            "2" in (cut_out or "")
            and "not found" not in (cut_out or "").lower()
            and "unknown" not in (cut_out or "").lower()
        )
    except Exception:
        caps.has_cut = False

    try:
        fout = client.shell(serial, "find /sdcard -maxdepth 1 -type d 2>&1", timeout=15)
        low = (fout or "").lower()
        caps.has_find = "not found" not in low and "unknown" not in low
        if caps.has_find and "/sdcard" not in (fout or "") and "dcim" not in low:
            # empty or permission — still counts as find existing if no error
            caps.has_find = "not found" not in low
    except Exception:
        caps.has_find = False

    try:
        # find -printf is Toybox-only on many phones
        pf = client.shell(
            serial,
            "find /sdcard -maxdepth 0 -printf '%p\\n' 2>&1",
            timeout=12,
        )
        low = (pf or "").lower()
        caps.has_printf = (
            "bad option" not in low
            and "unknown primary" not in low
            and "not found" not in low
        )
    except Exception:
        caps.has_printf = False

    try:
        lt = client.shell(serial, "ls -lt /sdcard 2>&1", timeout=10)
        caps.has_ls_t = "unknown option" not in (lt or "").lower() and "abort" not in (
            lt or ""
        ).lower()
    except Exception:
        caps.has_ls_t = False
    try:
        l1 = client.shell(serial, "ls -1 /sdcard 2>&1", timeout=10)
        caps.has_ls_1 = "unknown option" not in (l1 or "").lower() and "abort" not in (
            l1 or ""
        ).lower()
    except Exception:
        caps.has_ls_1 = False

    # Prefer FUSE path that actually lists on old Vivo (legacy symlink quirks)
    for root in (
        "/mnt/shell/emulated/0",
        "/storage/emulated/legacy",
        "/sdcard",
        "/storage/emulated/0",
    ):
        try:
            out = client.shell(serial, "ls '{}' 2>&1".format(root), timeout=10)
        except Exception:
            continue
        low = (out or "").lower()
        if out and "no such" not in low and "permission denied" not in low:
            if "DCIM" in out or "dcim" in low or _MOBILE_FOLDER_CAMERA in out or "Pictures" in out:
                caps.storage_root = root
                break
            caps.storage_root = root

    caps.legacy = caps.sdk > 0 and caps.sdk < 26
    if (
        not caps.has_find
        or not caps.has_head
        or not caps.has_sort
        or not caps.has_cut
    ):
        caps.legacy = True
    _SHELL_CAPS_CACHE[serial] = caps
    _dbg(
        "Shell caps sdk={} head={} find={} sort={} cut={} printf={} ls_t={} root={} legacy={}".format(
            caps.sdk,
            caps.has_head,
            caps.has_find,
            caps.has_sort,
            caps.has_cut,
            caps.has_printf,
            caps.has_ls_t,
            caps.storage_root,
            caps.legacy,
        )
    )
    return caps


def is_plausible_android_path(path: str) -> bool:
    """
    Reject shell noise that starts with '/' (e.g. ``/system/bin/sh: cut: not found``)
    so it never becomes a fake RecoveredFile row.
    """
    p = (path or "").strip()
    if not p.startswith("/") or len(p) < 6:
        return False
    low = p.lower()
    noise = (
        ": not found",
        "not found",
        "unknown option",
        "unknown primary",
        "permission denied",
        "no such file",
        "syntax error",
        "bad option",
        "invalid argument",
        "aborting",
    )
    if any(m in low for m in noise):
        return False
    if re.search(r"/system/bin/[\w.-]+:", p):
        return False
    if "/system/bin/sh" in low:
        return False
    # Real media / trash paths live under shared storage
    if any(
        p.startswith(root)
        for root in (
            "/sdcard",
            "/storage/",
            "/mnt/",
            "/data/media/",
        )
    ):
        return True
    # Allow rare absolute paths with a filename + extension, no shell punctuation
    name = p.rsplit("/", 1)[-1]
    if ":" in p or ";" in p:
        return False
    if name and "." in name and " " not in p:
        return True
    return False


def _strip_head_pipes(cmd: str) -> str:
    """Remove `| head -n N` / `| head -N` so ancient shells do not abort."""
    cmd = re.sub(r"\s*\|\s*head\s+-n\s+\d+", "", cmd, flags=re.IGNORECASE)
    cmd = re.sub(r"\s*\|\s*head\s+-\d+", "", cmd, flags=re.IGNORECASE)
    cmd = re.sub(r"\s*\|\s*busybox\s+head\s+-n\s+\d+", "", cmd, flags=re.IGNORECASE)
    return cmd


def _strip_sort_cut_pipes(cmd: str) -> str:
    """Remove ``| sort ... | head ... | cut ...`` pipelines for legacy shells."""
    cmd = re.sub(
        r"\s*\|\s*sort\s+[^\|]*",
        "",
        cmd,
        flags=re.IGNORECASE,
    )
    cmd = re.sub(
        r"\s*\|\s*cut\s+[^\|]*",
        "",
        cmd,
        flags=re.IGNORECASE,
    )
    return _strip_head_pipes(cmd)


def adb_shell_lines(
    client: "AdbClient",
    serial: str,
    command: str,
    *,
    limit: Optional[int] = None,
    timeout: int = 60,
) -> List[str]:
    """
    Run a shell command and return stdout lines.
    On devices without ``head``/``sort``/``cut``, strips those pipes and truncates in Python.
    """
    caps = probe_mobile_shell_caps(client, serial)
    cmd = command
    if not caps.can_pipe_sort_cut:
        cmd = _strip_sort_cut_pipes(cmd)
    elif not caps.has_head:
        cmd = _strip_head_pipes(cmd)
    try:
        out = client.shell(serial, cmd, timeout=timeout)
    except Exception:
        return []
    lines: List[str] = []
    for ln in (out or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        low = s.lower()
        if "not found" in low and any(
            t in low for t in ("head:", "sed:", "find:", "cut:", "sort:", "sh:")
        ):
            continue
        if "unknown option" in low and "abort" in low:
            continue
        if s.startswith("/") and not is_plausible_android_path(s):
            # Keep non-path lines (content query rows); only drop fake paths
            if ": " in s or "not found" in low:
                continue
        lines.append(s)
    if limit is not None and limit > 0:
        lines = lines[: int(limit)]
    return lines


def _parse_ls_filenames(listing: str, directory: str) -> List[str]:
    """Parse `ls` or `ls -l` output into absolute file paths."""
    directory = (directory or "").rstrip("/")
    names: List[str] = []
    for ln in (listing or "").splitlines():
        ln = ln.strip()
        if not ln or ln in (".", ".."):
            continue
        low = ln.lower()
        if low.startswith("total ") or "no such" in low or "permission denied" in low:
            continue
        if "unknown option" in low or "abort" in low:
            continue
        if "not found" in low or re.search(r"/system/bin/[\w.-]+:", ln):
            continue
        name = ""
        if ln.startswith("/") and " " not in ln.strip():
            if is_plausible_android_path(ln):
                names.append(ln)
            continue
        # ls -l: permissions links owner group size date name
        parts = ln.split()
        if len(parts) >= 6 and (parts[0].startswith("-") or parts[0].startswith("d") or parts[0].startswith("l")):
            # skip directories for file listing callers — still return path; caller filters
            name = parts[-1]
            # long names with spaces: take everything after date fields (best-effort)
            if len(parts) > 8:
                name = " ".join(parts[7:])
        else:
            name = ln
        if not name or name in (".", ".."):
            continue
        if name.startswith("/"):
            if is_plausible_android_path(name):
                names.append(name)
        else:
            full = "{}/{}".format(directory, name)
            if is_plausible_android_path(full) or directory.startswith("/"):
                names.append(full)
    return names


def adb_list_dir(
    client: "AdbClient",
    serial: str,
    directory: str,
    *,
    files_only: bool = True,
) -> List[str]:
    """List entries under directory using toolbox-safe ``ls`` / ``ls -la``.

    Android 5 toolbox ``ls`` hides dotfiles (``.trashed*.png``, ``.pending*``).
    Always try ``ls -la`` / ``ls -a`` first so soft-deletes are visible.
    """
    directory = (directory or "").rstrip("/")
    if not directory.startswith("/"):
        return []
    q = directory.replace("'", "'\\''")
    out = ""
    for cmd in (
        "ls -la '{}' 2>/dev/null".format(q),
        "ls -a '{}' 2>/dev/null".format(q),
        "ls -l '{}' 2>/dev/null".format(q),
        "ls '{}' 2>/dev/null".format(q),
    ):
        try:
            out = client.shell(serial, cmd, timeout=30)
        except Exception:
            out = ""
        if out and "unknown option" not in out.lower() and "abort" not in out.lower():
            break
    paths = _parse_ls_filenames(out, directory)
    if not files_only:
        return paths
    # Filter to likely files (have extension or hidden trash names)
    files: List[str] = []
    for p in paths:
        name = p.rsplit("/", 1)[-1]
        lower = name.lower()
        if any(lower.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS | MEDIA_EXTS)):
            files.append(p)
        elif lower.startswith(".trashed") or lower.startswith(".pending"):
            files.append(p)
        elif (
            lower.startswith(".")
            and "." in lower[1:]
            and any(lower.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS | MEDIA_EXTS))
        ):
            files.append(p)
        elif "." in name and not name.startswith("."):
            # plain file with extension (e.g. note.txt) — keep for callers that want any file
            files.append(p)
    return files


def adb_list_dirs_batch(
    client: "AdbClient",
    serial: str,
    directories: Sequence[str],
    *,
    files_only: bool = True,
) -> List[str]:
    """List several directories in one ADB shell round-trip.

    Old Android toolbox startup/USB latency dominates scan time. A marker before
    each ``ls -la`` lets us parse all folders while paying that latency once.
    """
    dirs = _dedupe_paths(
        [(d or "").rstrip("/") for d in directories if (d or "").startswith("/")]
    )
    if not dirs:
        return []
    parts: List[str] = []
    for i, directory in enumerate(dirs):
        q = directory.replace("'", "'\\''")
        parts.append("echo __WD_DIR_{}__; ls -la '{}' 2>/dev/null".format(i, q))
    try:
        out = client.shell(serial, "; ".join(parts), timeout=30)
    except Exception:
        return []

    results: List[str] = []
    current = -1
    blocks: Dict[int, List[str]] = {}
    for line in (out or "").splitlines():
        marker = re.match(r"^__WD_DIR_(\d+)__$", line.strip())
        if marker:
            current = int(marker.group(1))
            blocks.setdefault(current, [])
            continue
        if current >= 0:
            blocks.setdefault(current, []).append(line)

    for i, directory in enumerate(dirs):
        parsed = _parse_ls_filenames("\n".join(blocks.get(i, [])), directory)
        if not files_only:
            results.extend(parsed)
            continue
        for path in parsed:
            name = path.rsplit("/", 1)[-1]
            low = name.lower()
            if any(low.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS | MEDIA_EXTS)):
                results.append(path)
            elif low.startswith(".trashed") or low.startswith(".pending"):
                results.append(path)
            elif "." in name and not name.startswith("."):
                results.append(path)
    return _dedupe_paths(results)


def adb_list_dir_names(
    client: "AdbClient",
    serial: str,
    directory: str,
) -> List[str]:
    """Return all entry names (files + dirs), including hidden, via ``ls -a``."""
    directory = (directory or "").rstrip("/")
    if not directory.startswith("/"):
        return []
    q = directory.replace("'", "'\\''")
    out = ""
    for cmd in (
        "ls -a '{}' 2>/dev/null".format(q),
        "ls -la '{}' 2>/dev/null".format(q),
        "ls '{}' 2>/dev/null".format(q),
    ):
        try:
            out = client.shell(serial, cmd, timeout=30)
        except Exception:
            out = ""
        if out and "unknown option" not in out.lower():
            break
    names: List[str] = []
    for p in _parse_ls_filenames(out, directory):
        name = p.rsplit("/", 1)[-1]
        if name and name not in (".", ".."):
            names.append(name)
    # Plain ls -a may print one name per line without paths
    if not names:
        for ln in (out or "").splitlines():
            s = ln.strip()
            if not s or s in (".", "..") or s.lower().startswith("total "):
                continue
            if " " in s and (s[0] in "-dl"):
                s = s.split()[-1]
            if s and s not in (".", ".."):
                names.append(s)
    return names


def adb_list_dir_recursive(
    client: "AdbClient",
    serial: str,
    root: str,
    *,
    limit: int = 400,
) -> List[str]:
    """
    Recursive file listing. Uses ``find`` when available, else ``ls -a`` BFS
    (Android 5 ``ls -R`` skips hidden dirs like ``.globalTrash`` / ``.trashed*``).
    """
    root = (root or "").rstrip("/")
    if not root.startswith("/"):
        return []
    caps = probe_mobile_shell_caps(client, serial)
    q = root.replace("'", "'\\''")
    if caps.has_find:
        lines = adb_shell_lines(
            client,
            serial,
            "find '{}' -type f 2>/dev/null".format(q),
            limit=limit,
            timeout=90,
        )
        return [ln for ln in lines if ln.startswith("/")][:limit]

    # Legacy: BFS with ls -a so hidden trash/shadow dirs are entered
    files: List[str] = []
    queue: List[str] = [root]
    seen_dirs: Set[str] = set()
    while queue and len(files) < limit:
        d = queue.pop(0)
        if d in seen_dirs:
            continue
        seen_dirs.add(d)
        if len(seen_dirs) > 250:
            break
        for name in adb_list_dir_names(client, serial, d):
            path = "{}/{}".format(d.rstrip("/"), name)
            low = name.lower()
            is_media = any(low.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS | MEDIA_EXTS))
            is_hidden_media = low.startswith(".trashed") or low.startswith(".pending")
            if is_media or is_hidden_media or (low.startswith(".") and "." in low[1:]):
                files.append(path)
                if len(files) >= limit:
                    break
                continue
            # Likely subdirectory (no media extension) — enqueue, including hidden
            if "." not in name or name.startswith("."):
                if name in (".", "..", ".nomedia"):
                    continue
                if path in seen_dirs:
                    continue
                path_l = path.lower()
                # Skip most app sandboxes; keep gallery/trash caches
                if "/android/data/" in path_l:
                    keep = any(
                        k in path_l
                        for k in ("gallery", "trash", "photo", "album", "imgcache")
                    )
                    if not keep:
                        continue
                queue.append(path)
    return files[:limit]


def protect_live_camera_now(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    max_files: int = 120,
    max_bytes_each: int = 500 * 1024 * 1024,
) -> Dict[str, Any]:
    """
    Immediately copy live photos/videos (Camera / 相机 / Screenshots / Download
    / Pictures / WeChat-like folders) into PC Hot Vault + on-phone Shadow.

    No age / minutes filter — critical when the phone clock is wrong (e.g. stuck
    in 2018). PNG is vaulted first. Call every ~1s while USB is connected.
    """
    client = client or AdbClient()
    out: Dict[str, Any] = {"vaulted": 0, "shadowed": 0, "seen": 0, "paths": []}
    if not client.available():
        return out
    caps = probe_mobile_shell_caps(client, serial)
    sr = (caps.storage_root or "/sdcard").rstrip("/")
    dirs = _dedupe_paths(
        list(mobile_camera_dirs_for_device(client, serial))
        + list(MOBILE_PHOTO_HUNT_DIRS)
        + [
            "{}/DCIM/Camera".format(sr),
            "{}/DCIM/100ANDRO".format(sr),
            "{}/{}".format(sr, _MOBILE_FOLDER_CAMERA),
            "{}/Pictures".format(sr),
            "{}/Pictures/Screenshots".format(sr),
            "{}/Pictures/Screenshot".format(sr),
            "{}/DCIM/Screenshots".format(sr),
            "{}/Download".format(sr),
            "{}/Pictures/WeiXin".format(sr),
            "{}/tencent/MicroMsg/WeiXin".format(sr),
            "{}/DCIM/Facebook".format(sr),
            "/sdcard/DCIM/Camera",
            "/sdcard/DCIM/100ANDRO",
            "/sdcard/{}".format(_MOBILE_FOLDER_CAMERA),
            "/sdcard/Pictures",
            "/sdcard/Pictures/Screenshots",
            "/sdcard/Download",
            "/mnt/shell/emulated/0/DCIM/Camera",
            "/mnt/shell/emulated/0/DCIM/100ANDRO",
            "/mnt/shell/emulated/0/{}".format(_MOBILE_FOLDER_CAMERA),
            "/mnt/shell/emulated/0/Pictures",
            "/mnt/shell/emulated/0/Pictures/Screenshots",
            "/mnt/shell/emulated/0/Download",
            "/mnt/shell/emulated/0/Pictures/WeiXin",
        ]
    )
    vault = hot_vault_root(serial)
    os.makedirs(vault, exist_ok=True)
    shadow = primary_phone_shadow_dir(client, serial)
    try:
        client.shell(
            serial,
            "mkdir -p '{d}' && touch '{d}/.nomedia'".format(
                d=shadow.replace("'", "'\\''")
            ),
            timeout=15,
        )
    except Exception:
        pass

    index_path = os.path.join(vault, "index.json")
    index: Dict[str, Any] = {}
    if os.path.isfile(index_path):
        try:
            import json

            with open(index_path, "r", encoding="utf-8") as fh:
                index = json.load(fh) or {}
        except Exception:
            index = {}

    # One batch ls -la: path + size, avoid per-file ADB stat (slow on USB).
    sized = adb_list_dirs_batch_sized(client, serial, dirs + [shadow])
    shadow_prefix = shadow.rstrip("/") + "/"
    shadow_names = {
        p.rsplit("/", 1)[-1].lower()
        for p, _sz in sized
        if p.startswith(shadow_prefix)
    }
    # Existing vault basenames for skip
    vault_by_name: Dict[str, Tuple[str, int]] = {}
    try:
        for fn in os.listdir(vault):
            if fn == "index.json":
                continue
            low = fn.lower()
            if not any(low.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS)):
                continue
            orig = (
                fn.split("_", 1)[1]
                if "_" in fn and len(fn.split("_", 1)[0]) >= 8
                else fn
            )
            fp = os.path.join(vault, fn)
            try:
                sz = int(os.path.getsize(fp))
            except OSError:
                continue
            key = orig.lower()
            prev = vault_by_name.get(key)
            if prev is None or sz >= prev[1]:
                vault_by_name[key] = (fp, sz)
    except OSError:
        pass

    candidates: List[Tuple[float, str, int, float]] = []  # score, path, size, mtime
    seen_p: Set[str] = set()
    for p, size in sized:
        if p.startswith(shadow_prefix) or p in seen_p:
            continue
        name = p.rsplit("/", 1)[-1]
        low = name.lower()
        if name.startswith(".") and not (
            low.startswith(".trashed") or low.startswith(".pending")
        ):
            continue
        if not any(low.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS)):
            if not (low.startswith(".trashed") or low.startswith(".pending")):
                continue
        if size <= 0 or size > max_bytes_each:
            continue
        seen_p.add(p)
        # Prefer PNG / Screenshots / Camera, then larger files
        score = float(size)
        if low.endswith(".png"):
            score += 5e12
        pl = p.lower()
        if "/camera" in pl or "/{}/".format(_MOBILE_FOLDER_CAMERA) in p or p.rstrip("/").endswith(
            "/{}".format(_MOBILE_FOLDER_CAMERA)
        ):
            score += 2e12
        if "screenshot" in pl:
            score += 1.5e12
        if "/download/" in pl:
            score += 5e11
        candidates.append((score, p, size, time.time()))
    candidates.sort(key=lambda t: t[0], reverse=True)
    out["seen"] = len(candidates)

    for _score, path, size, mtime in candidates[: max(1, int(max_files))]:
        name = path.rsplit("/", 1)[-1]
        low_name = name.lower()
        # --- Hot Vault ---
        local_name = _hot_vault_local_name(path, size)
        local_path = os.path.join(vault, local_name)
        prev = index.get(path) or {}
        need_pull = not (
            os.path.isfile(local_path)
            and int(prev.get("size") or 0) == size
            and abs(float(prev.get("mtime") or 0) - float(mtime)) < 1.5
        )
        if need_pull:
            already = False
            hit = vault_by_name.get(strip_mediastore_trash_prefix(name).lower())
            if hit and abs(hit[1] - size) < 64:
                local_path = hit[0]
                already = True
            if not already:
                ok = client.pull(
                    serial, path, local_path, timeout=_pull_timeout_for_size(size)
                )
                if ok and os.path.isfile(local_path):
                    index[path] = {
                        "local": local_path,
                        "size": size,
                        "mtime": mtime,
                        "pulled_at": time.time(),
                        "name": name,
                    }
                    vault_by_name[strip_mediastore_trash_prefix(name).lower()] = (
                        local_path,
                        size,
                    )
                    out["vaulted"] += 1
                    out["paths"].append(path)
        # --- Phone Shadow ---
        clean = strip_mediastore_trash_prefix(name)
        safe = re.sub(r"[^\w.\-]+", "_", clean) or "media"
        dest = "{}/{}".format(shadow.rstrip("/"), safe)
        try:
            exists_sz = size if safe.lower() in shadow_names else 0
            if exists_sz <= 0 or exists_sz < int(max(size, 1) * 0.95):
                src = path.replace("'", "'\\''")
                dst = dest.replace("'", "'\\''")
                cp_cmd = (
                    "cp '{}' '{}'".format(src, dst)
                    if caps.legacy
                    else "cp -f '{}' '{}'".format(src, dst)
                )
                client.shell(
                    serial,
                    "{}; echo DONE".format(cp_cmd),
                    timeout=max(30, min(180, size // (512 * 1024) + 20)),
                )
                # Assume success for speed; next cycle verifies via listing
                shadow_names.add(safe.lower())
                out["shadowed"] += 1
        except Exception as exc:
            _dbg("protect camera shadow {}: {}".format(path, exc))

    try:
        import json

        with open(index_path, "w", encoding="utf-8") as fh:
            json.dump(index, fh, ensure_ascii=False, indent=1)
    except Exception as exc:
        _dbg("protect camera index write: {}".format(exc))
    _dbg(
        "protect_live_camera_now: seen={} vaulted={} shadowed={}".format(
            out["seen"], out["vaulted"], out["shadowed"]
        )
    )
    return out


def adb_list_dirs_batch_sized(
    client: "AdbClient",
    serial: str,
    directories: Sequence[str],
) -> List[Tuple[str, int]]:
    """Batch ``ls -la`` returning (path, size) for media-like files."""
    dirs = _dedupe_paths(
        [(d or "").rstrip("/") for d in directories if (d or "").startswith("/")]
    )
    if not dirs:
        return []
    parts: List[str] = []
    for i, directory in enumerate(dirs):
        q = directory.replace("'", "'\\''")
        parts.append("echo __WD_DIR_{}__; ls -la '{}' 2>/dev/null".format(i, q))
    try:
        out = client.shell(serial, "; ".join(parts), timeout=45)
    except Exception:
        return []
    current = -1
    blocks: Dict[int, List[str]] = {}
    for line in (out or "").splitlines():
        marker = re.match(r"^__WD_DIR_(\d+)__$", line.strip())
        if marker:
            current = int(marker.group(1))
            blocks.setdefault(current, [])
            continue
        if current >= 0:
            blocks.setdefault(current, []).append(line)

    results: List[Tuple[str, int]] = []
    for i, directory in enumerate(dirs):
        for ln in blocks.get(i, []):
            s = ln.strip()
            if not s or s.lower().startswith("total "):
                continue
            parts_ln = s.split()
            if len(parts_ln) < 6 or parts_ln[0][0] not in "-l":
                continue
            # Skip directories
            if parts_ln[0].startswith("d"):
                continue
            try:
                size = int(parts_ln[3])
            except ValueError:
                # Some ls put size later; try first integer field after group
                size = 0
                for tok in parts_ln[3:6]:
                    if tok.isdigit():
                        size = int(tok)
                        break
            name = parts_ln[-1]
            if len(parts_ln) > 8:
                name = " ".join(parts_ln[7:])
            if not name or name in (".", ".."):
                continue
            path = (
                name
                if name.startswith("/")
                else "{}/{}".format(directory.rstrip("/"), name)
            )
            low = name.lower()
            if any(low.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS | MEDIA_EXTS)):
                results.append((path, size))
            elif low.startswith(".trashed") or low.startswith(".pending"):
                results.append((path, size))
    return results


def mobile_camera_dirs_for_device(
    client: "AdbClient", serial: str
) -> List[str]:
    """Return existing camera dirs (incl. localized Camera folder on old Vivo)."""
    caps = probe_mobile_shell_caps(client, serial)
    roots = list(MOBILE_CAMERA_DIRS)
    # Remap /sdcard → actual storage_root
    sr = caps.storage_root.rstrip("/")
    if sr and sr != "/sdcard":
        extras = [
            "{}/DCIM/Camera".format(sr),
            "{}/DCIM/100ANDRO".format(sr),
            "{}/{}".format(sr, _MOBILE_FOLDER_CAMERA),
            "{}/Pictures".format(sr),
        ]
        roots = extras + roots
    if caps.legacy:
        # Existence probing each alias costs one ADB round-trip. Legacy callers
        # already tolerate missing directories, so return candidates directly.
        return _dedupe_paths(roots)
    existing: List[str] = []
    for d in _dedupe_paths(roots):
        try:
            out = client.shell(
                serial,
                "ls '{}' 2>&1".format(d.replace("'", "'\\''")),
                timeout=10,
            )
        except Exception:
            continue
        low = (out or "").lower()
        if "no such" in low or "permission denied" in low:
            continue
        # Directory exists even if empty
        if "not a directory" in low:
            continue
        existing.append(d)
    return existing or ["/sdcard/DCIM/Camera"]


def _parse_media_name_epoch(name: str) -> float:
    """Best-effort epoch from IMG_YYYYMMDD_HHMMSS / video_YYYYMMDD / Screenshot names."""
    n = name or ""
    m = re.search(r"(20\d{2})(\d{2})(\d{2})[_-]?(\d{2})?(\d{2})?(\d{2})?", n)
    if not m:
        return 0.0
    try:
        y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
        hh = int(m.group(4) or 0)
        mm = int(m.group(5) or 0)
        ss = int(m.group(6) or 0)
        return datetime(y, mo, d, hh, mm, ss).timestamp()
    except (ValueError, OSError, OverflowError):
        return 0.0


def _path_belongs_to_usb_serial(path: str, serial: str) -> bool:
    """False when a PC/cache path is clearly under another ADB serial folder."""
    serial = (serial or "").strip()
    if not path or not serial:
        return True
    p = (path or "").replace("\\", "/").lower()
    safe = re.sub(r"[^\w\-]+", "_", serial).lower()
    serial_l = serial.lower()
    markers = (
        "/hotvault/",
        "/wise_data_phone_shadow/",
        "/wise_data_mobile_cache/",
        "/wise_data_just_deleted/",
        "/wise_data_today_png/",
        "/quick_mobile/",
        "/maximum_mobile/",
        "/just_deleted/",
        "/deep_mobile/",
    )
    for marker in markers:
        idx = p.find(marker)
        if idx < 0:
            continue
        rest = p[idx + len(marker) :]
        folder = rest.split("/", 1)[0]
        if not folder or folder in (
            "fallback",
            "phone_shadow",
            "today_png",
            "nobackup",
            "rescue_nobackup",
            "session",
        ):
            # Shared unscoped folder — treat as foreign unless serial appears later
            if safe in p or serial_l in p:
                return True
            # HotVault must always be serial-scoped
            if marker == "/hotvault/":
                return folder == safe or folder == serial_l
            return False
        if folder != safe and folder != serial_l:
            return False
    return True


def filter_mobile_hits_for_usb_serial(
    items: Sequence[RecoveredFile],
    serial: str,
    *,
    drop_cache: bool = True,
) -> List[RecoveredFile]:
    """Keep only hits for the currently connected USB phone; drop gallery caches."""
    serial = (serial or "").strip()
    out: List[RecoveredFile] = []
    for it in items:
        if serial and (it.device_id or "").strip() and it.device_id != serial:
            continue
        if drop_cache:
            klass = _classify_mobile_hit(it)
            sig = (it.signature or "").lower()
            if klass == "cache_or_thumbnail" or sig in (
                "media_cache",
                "deep_thumb_carve",
            ):
                continue
            meta = (it.meta_label or "").lower()
            if "gallery cache" in meta or "thumbnail only" in meta or "imgcache" in meta:
                continue
        lp = it.local_cache_path or ""
        op = it.original_path or ""
        if not _path_belongs_to_usb_serial(lp, serial):
            continue
        if op.startswith("pc-cache://") or op.startswith("hot-vault://"):
            if not _path_belongs_to_usb_serial(op, serial) and not _path_belongs_to_usb_serial(
                lp, serial
            ):
                continue
        elif lp and not _path_belongs_to_usb_serial(lp, serial):
            continue
        if serial and not it.device_id:
            it.device_id = serial
        out.append(it)
    return out


def mine_pc_mobile_scan_cache(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    days: int = 21,
    max_files: int = 150,
    min_bytes: int = 48 * 1024,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    seen: Optional[Set[str]] = None,
) -> List[RecoveredFile]:
    """
    Re-surface full-size photos already pulled to the PC during earlier scans
    for THIS USB serial only.

    Never walks shared ``WiseDataScanCache`` roots — those mix other phones'
    PNG/JPG pulls and caused cross-device pollution.
    """
    client = client or AdbClient()
    results: List[RecoveredFile] = []
    seen_keys: Set[str] = seen if seen is not None else set()
    safe_serial = re.sub(r"[^\w\-]+", "_", serial or "phone")
    roots: List[str] = []
    tmp = tempfile.gettempdir()
    # Strict serial folders only — do NOT include shared cache roots.
    for name in (
        "wise_data_mobile_cache",
        "wise_data_just_deleted",
        "wise_data_phone_shadow",
        "wise_data_vivo_imgcache",
        "wise_data_nobackup",
    ):
        roots.append(os.path.join(tmp, name, serial))
        if safe_serial != serial:
            roots.append(os.path.join(tmp, name, safe_serial))
    roots.append(os.path.join(tmp, "WiseDataScanCache", "quick_mobile", serial))
    roots.append(os.path.join(tmp, "WiseDataScanCache", "just_deleted", serial))
    roots.append(os.path.join(tmp, "WiseDataScanCache", "maximum_mobile", serial))
    try:
        roots.append(hot_vault_root(serial))
    except Exception:
        pass

    cutoff = time.time() - max(1, int(days)) * 86400
    today0 = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    candidates: List[Tuple[float, str, str, int]] = []  # score, path, name, size

    # Windows PC paths — do NOT use _dedupe_paths (Android-only, requires '/')
    walk_roots: List[str] = []
    seen_roots: Set[str] = set()
    for r in roots:
        if not r or not os.path.isdir(r):
            continue
        key = os.path.normcase(os.path.abspath(r))
        if key in seen_roots:
            continue
        seen_roots.add(key)
        walk_roots.append(r)

    for root in walk_roots:
        for dirpath, _dirs, files in os.walk(root):
            low_dir = dirpath.lower().replace("\\", "/")
            if any(x in low_dir for x in ("/node_modules/", "/.git/", "/__pycache__/")):
                continue
            if not _path_belongs_to_usb_serial(dirpath, serial):
                continue
            for fn in files:
                low = fn.lower()
                ext = low.rsplit(".", 1)[-1] if "." in low else ""
                if ext not in (IMAGE_EXTS | VIDEO_EXTS):
                    continue
                if low in ("journal", "imgcache.idx") or low.endswith(".idx"):
                    continue
                path = os.path.join(dirpath, fn)
                if not _path_belongs_to_usb_serial(path, serial):
                    continue
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                size = int(st.st_size or 0)
                if size < int(min_bytes) and ext != "png":
                    continue
                if size < 2048:
                    continue
                name_ep = _parse_media_name_epoch(fn)
                mtime = float(st.st_mtime or 0)
                recent = (name_ep >= cutoff) or (mtime >= cutoff)
                cam_like = bool(
                    re.match(
                        r"^(img_|vid_|video_|dsc_|screenshot|screen_|photo_|pix_)",
                        low,
                    )
                    or re.search(r"20\d{6}", low)
                )
                if not recent and not cam_like:
                    continue
                if not recent and name_ep <= 0 and mtime < today0 - 3 * 86400:
                    continue
                score = float(size)
                if name_ep >= today0:
                    score += 5e12
                elif name_ep >= today0 - 86400:
                    score += 4e12
                elif name_ep >= cutoff:
                    score += 2e12
                if mtime >= today0:
                    score += 1e11
                if ext == "png":
                    score += 5e10
                candidates.append((score, path, fn, size))

    candidates.sort(key=lambda t: t[0], reverse=True)

    # Probe a few live roots once (skip files still on phone)
    live_names: Set[str] = set()
    if client.available():
        try:
            caps = probe_mobile_shell_caps(client, serial)
            sr = (caps.storage_root or "/sdcard").rstrip("/")
            for d in _dedupe_paths(
                [
                    "{}/DCIM/Camera".format(sr),
                    "{}/{}".format(sr, _MOBILE_FOLDER_CAMERA),
                    "{}/Download".format(sr),
                    "{}/Pictures".format(sr),
                    "/sdcard/DCIM/Camera",
                    "/sdcard/Download",
                ]
            ):
                for p in adb_list_dir(client, serial, d, files_only=True)[:80]:
                    live_names.add(p.rsplit("/", 1)[-1].lower())
        except Exception as exc:
            _dbg("pc-cache live probe: {}".format(exc))

    for _score, path, fn, size in candidates:
        if len(results) >= max_files:
            break
        key = "{}:{}".format(fn.lower(), size)
        if key in seen_keys:
            continue
        if fn.lower() in live_names:
            continue
        if "vivo_imgcache_" in fn.lower() and size < 80 * 1024:
            continue
        seen_keys.add(key)
        ext = fn.rsplit(".", 1)[-1].lower() if "." in fn else ""
        rec = RecoveredFile(
            file_name=fn,
            extension=ext,
            size_bytes=size,
            source_kind="mobile",
            device_id=serial,
            original_path="pc-cache://{}".format(path.replace("\\", "/")),
            local_cache_path=path,
            signature="hot_vault",
            is_just_deleted=True,
            meta_label="PC scan cache copy — original gone from this USB phone",
        )
        name_ep = _parse_media_name_epoch(fn)
        if name_ep > 0:
            try:
                dt = datetime.fromtimestamp(name_ep)
                rec.taken_at = format_datetime_stamp(dt)
                rec.taken_at_epoch = name_ep
                rec.event_kind = "taken"
            except (OSError, OverflowError, ValueError):
                pass
        try:
            mt = os.path.getmtime(path)
            if mt > 0 and not rec.deleted_at_epoch:
                rec.deleted_at_epoch = float(mt)
                rec.deleted_at = format_datetime_stamp(datetime.fromtimestamp(mt))
                if not rec.event_kind:
                    rec.event_kind = "deleted"
        except OSError:
            pass
        apply_sniff_to_item(rec)
        _apply_mobile_truth_integrity(rec)
        if rec.local_cache_path and os.path.isfile(rec.local_cache_path):
            if int(rec.size_bytes or 0) >= min_bytes and not _is_tiny_image_thumbnail(rec):
                if normalize_integrity_tier(rec.integrity) != INTEGRITY_EXCELLENT:
                    if _image_max_edge(rec) >= 600 or int(rec.size_bytes or 0) >= 400 * 1024:
                        rec.integrity = INTEGRITY_EXCELLENT
                        rec.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
                        rec.integrity_score = 100
                        rec.integrity_reason = "Full local scan-cache copy available."
        results.append(rec)
        if found_cb:
            try:
                found_cb(rec)
            except Exception:
                pass
    _dbg(
        "PC mobile scan-cache mine (serial={}): {} file(s)".format(serial, len(results))
    )
    return results


def dig_vivo_imgcache(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    cache_dir: Optional[str] = None,
    max_files: int = 20,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    min_edge: int = 1,
    skip_tiny: bool = False,
) -> List[RecoveredFile]:
    """
    Carve JPEG frames from Vivo Gallery imgcache.0 / screennail blobs.
    Useful on old Android 5 Vivo when shared trash is empty after Gallery delete.

    Note: imgcache is usually list-thumbnails (~135x135). Prefer Phone Shadow /
    Hot Vault for full camera resolution. Tiny frames are labeled Partial only.
    """
    client = client or AdbClient()
    if not client.available():
        return []
    cache_dir = cache_dir or os.path.join(
        tempfile.gettempdir(), "wise_data_vivo_imgcache", serial
    )
    os.makedirs(cache_dir, exist_ok=True)
    caps = probe_mobile_shell_caps(client, serial)
    sr = caps.storage_root.rstrip("/")
    candidates = [
        "{}/Android/data/com.vivo.gallery/cache/imgcache.0".format(sr),
        "/sdcard/Android/data/com.vivo.gallery/cache/imgcache.0",
        "/mnt/shell/emulated/0/Android/data/com.vivo.gallery/cache/imgcache.0",
        "/storage/emulated/0/Android/data/com.vivo.gallery/cache/imgcache.0",
        "{}/Android/data/com.vivo.gallery/cache/screennailcache.0".format(sr),
        "/sdcard/Android/data/com.vivo.gallery/cache/screennailcache.0",
        "{}/Android/data/com.vivo.gallery/cache/imgcache.1".format(sr),
        "/sdcard/Android/data/com.vivo.gallery/cache/imgcache.1",
    ]
    results: List[RecoveredFile] = []
    # Also carve any imgcache blobs already on the PC (MediaStore may list
    # paths that adb pull can no longer open on locked Android/data).
    local_blobs: List[str] = []
    for root in (
        os.path.join(tempfile.gettempdir(), "WiseDataScanCache"),
        os.path.join(tempfile.gettempdir(), "wise_data_vivo_imgcache"),
        cache_dir,
    ):
        if not root or not os.path.isdir(root):
            continue
        for dirpath, _d, files in os.walk(root):
            for fn in files:
                fl = fn.lower()
                if fl.startswith("imgcache.") or "screennail" in fl:
                    local_blobs.append(os.path.join(dirpath, fn))
    for remote in candidates:
        if len(results) >= max_files:
            break
        local = os.path.join(cache_dir, remote.rsplit("/", 1)[-1])
        try:
            if not client.pull(serial, remote, local, timeout=60):
                continue
            if not os.path.isfile(local) or os.path.getsize(local) < 1000:
                continue
            with open(local, "rb") as fh:
                blob = fh.read()
        except Exception:
            continue
        # Carve JPEG SOI..EOI
        i = 0
        carved = 0
        while i < len(blob) - 100 and carved < max_files and len(results) < max_files:
            start = blob.find(b"\xff\xd8\xff", i)
            if start < 0:
                break
            end = blob.find(b"\xff\xd9", start + 3)
            if end < 0:
                break
            end += 2
            chunk = blob[start:end]
            i = end
            if len(chunk) < 2048:
                continue
            w, h = _read_jpeg_dimensions(chunk)
            edge = max(int(w or 0), int(h or 0))
            if edge and edge < max(1, int(min_edge)):
                continue
            if skip_tiny and edge and edge <= 400:
                continue
            out_name = "vivo_imgcache_{}_{}.jpg".format(
                remote.rsplit("/", 1)[-1].replace(".", "_"), carved
            )
            out_path = os.path.join(cache_dir, out_name)
            try:
                with open(out_path, "wb") as fh:
                    fh.write(chunk)
            except OSError:
                continue
            carved += 1
            dim_txt = "{}x{}".format(w, h) if w and h else "unknown"
            is_tiny = edge > 0 and edge <= 400
            rec = RecoveredFile(
                file_name=out_name,
                extension="jpg",
                source_kind="mobile",
                original_path=remote,
                device_id=serial,
                is_just_deleted=True,
                size_bytes=len(chunk),
                local_cache_path=out_path,
                signature="media_cache",
                width=int(w or 0),
                height=int(h or 0),
                meta_label=(
                    "Vivo gallery thumbnail cache {} — not camera original".format(dim_txt)
                    if is_tiny
                    else "Vivo imgcache carve {} — preview only, may not be original".format(dim_txt)
                ),
            )
            apply_sniff_to_item(rec)
            _apply_mobile_truth_integrity(rec)
            results.append(rec)
            if found_cb:
                try:
                    found_cb(rec)
                except Exception:
                    pass

    # Carve PC-local imgcache copies when remote pull is blocked
    for local in local_blobs:
        if len(results) >= max_files:
            break
        # de-dupe by abspath
        try:
            local = os.path.abspath(local)
        except OSError:
            pass
        if not os.path.isfile(local):
            continue
        try:
            if os.path.getsize(local) < 1000:
                continue
            with open(local, "rb") as fh:
                blob = fh.read()
        except Exception:
            continue
        i = 0
        carved = 0
        base = os.path.basename(local).replace(".", "_")
        while i < len(blob) - 100 and carved < max_files and len(results) < max_files:
            start = blob.find(b"\xff\xd8\xff", i)
            if start < 0:
                break
            end = blob.find(b"\xff\xd9", start + 3)
            if end < 0:
                break
            end += 2
            chunk = blob[start:end]
            i = end
            if len(chunk) < 2048:
                continue
            w, h = _read_jpeg_dimensions(chunk)
            edge = max(int(w or 0), int(h or 0))
            if edge and edge < max(1, int(min_edge)):
                continue
            if skip_tiny and edge and edge <= 400:
                continue
            out_name = "vivo_imgcache_{}_{}.jpg".format(base, carved)
            out_path = os.path.join(cache_dir, out_name)
            if os.path.isfile(out_path) and os.path.getsize(out_path) == len(chunk):
                carved += 1
                continue
            try:
                with open(out_path, "wb") as fh:
                    fh.write(chunk)
            except OSError:
                continue
            carved += 1
            dim_txt = "{}x{}".format(w, h) if w and h else "unknown"
            is_tiny = edge > 0 and edge <= 400
            rec = RecoveredFile(
                file_name=out_name,
                extension="jpg",
                source_kind="mobile",
                original_path="pc-cache://{}".format(local.replace("\\", "/")),
                device_id=serial,
                is_just_deleted=True,
                size_bytes=len(chunk),
                local_cache_path=out_path,
                signature="media_cache",
                width=int(w or 0),
                height=int(h or 0),
                meta_label=(
                    "Vivo gallery thumbnail cache {} — not camera original".format(dim_txt)
                    if is_tiny
                    else "Vivo imgcache carve {} — preview only, may not be original".format(dim_txt)
                ),
            )
            apply_sniff_to_item(rec)
            _apply_mobile_truth_integrity(rec)
            results.append(rec)
            if found_cb:
                try:
                    found_cb(rec)
                except Exception:
                    pass

    # Prefer larger frames first (screennail > list thumb)
    results.sort(
        key=lambda r: (_image_max_edge(r), int(r.size_bytes or 0)),
        reverse=True,
    )
    _dbg("Vivo imgcache carve: {} jpeg(s)".format(len(results)))
    return results


def _has_full_resolution_photo_hits(results: Sequence[RecoveredFile]) -> bool:
    """
    True when Just Deleted already has real camera-size photos from THIS session's
    soft-delete/recycle — NOT merely older Phone Shadow JPG backups.

    Old shadow hits must not suppress Vivo imgcache / remnant digs that may still
    hold previews of photos deleted today.
    """
    today0 = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    for r in results:
        meta = (r.meta_label or "").lower()
        sig = (r.signature or "").lower()
        # Older Phone Shadow / Hot Vault alone must not block remnant digs
        if "phone shadow" in meta or sig == "phone_shadow":
            ep = float(
                r.deleted_at_epoch or r.modified_at_epoch or r.taken_at_epoch or 0.0
            )
            if ep < today0:
                continue
        if "hot vault" in meta or sig == "hot_vault":
            ep = float(
                r.deleted_at_epoch or r.modified_at_epoch or r.taken_at_epoch or 0.0
            )
            if ep < today0:
                continue
        if (r.extension or "").lower() not in IMAGE_EXTS:
            continue
        if _classify_mobile_hit(r) == "cache_or_thumbnail":
            continue
        if _is_tiny_image_thumbnail(r):
            continue
        edge = _image_max_edge(r)
        if edge >= 800:
            return True
        if int(r.size_bytes or 0) >= 200000 and int(r.integrity_score or 0) >= 100:
            return True
    return False


# Per-serial OEM profile cache (populated on first probe / scan)
_OEM_PROFILE_CACHE: Dict[str, "MobileOemProfile"] = {}

# Known gallery package prefixes → human label
_OEM_GALLERY_PACKAGE_HINTS: Tuple[Tuple[str, str], ...] = (
    ("com.miui.gallery", "Xiaomi"),
    ("com.coloros.gallery3d", "ColorOS/Realme/OPPO"),
    ("com.oplus.gallery", "OPPO/OnePlus"),
    ("com.vivo.gallery", "Vivo"),
    ("com.sec.android.gallery3d", "Samsung"),
    ("com.huawei.photos", "Huawei"),
    ("com.hihonor.photos", "Honor"),
    ("com.google.android.apps.photos", "Google Photos"),
    ("com.oneplus.gallery", "OnePlus"),
    ("com.realme.gallery", "Realme"),
    ("com.motorola.gallery", "Motorola"),
    ("com.nothing.gallery", "Nothing"),
    ("com.android.gallery3d", "AOSP Gallery"),
)

# Extra trash/cache paths keyed by detected manufacturer/brand (lowercase)
_OEM_BRAND_EXTRA_TRASH: Dict[str, Tuple[str, ...]] = {
    "xiaomi": (
        "/sdcard/MIUI/Gallery/cloud/.trashBin",
        "/sdcard/DCIM/.globalTrash",
    ),
    "redmi": (
        "/sdcard/MIUI/Gallery/cloud/.trashBin",
        "/sdcard/DCIM/.globalTrash",
    ),
    "poco": (
        "/sdcard/MIUI/Gallery/cloud/.trashBin",
        "/sdcard/DCIM/.globalTrash",
    ),
    "vivo": (
        "/sdcard/Pictures/vivogallery/trash",
        "/storage/emulated/0/Pictures/vivogallery/trash",
        "/mnt/shell/emulated/0/Pictures/vivogallery/trash",
        "/sdcard/{}".format(_MOBILE_FOLDER_CAMERA),
        "/mnt/shell/emulated/0/{}".format(_MOBILE_FOLDER_CAMERA),
        "/sdcard/Android/data/com.vivo.gallery/cache",
        "/mnt/shell/emulated/0/Android/data/com.vivo.gallery/cache",
    ),
    "iqoo": (
        "/sdcard/Pictures/vivogallery/trash",
        "/sdcard/{}".format(_MOBILE_FOLDER_CAMERA),
    ),
    "oppo": (
        "/sdcard/Android/data/com.coloros.gallery3d/files/.trash",
    ),
    "realme": (
        "/sdcard/Android/data/com.coloros.gallery3d/files/.trash",
    ),
    "oneplus": (
        "/sdcard/Android/data/com.oplus.gallery/files/trash",
    ),
    "samsung": (
        "/sdcard/DCIM/.Trash",
        "/sdcard/Android/data/com.sec.android.gallery3d/files/Trash",
    ),
    "huawei": (
        "/sdcard/HWCamera/.trash",
        "/sdcard/Pictures/huawei/trash",
        "/sdcard/Pictures/.Gallery2/recycle",
        "/sdcard/Pictures/.Gallery2/recycle/bins",
        "/sdcard/Pictures/.Gallery2/recycle/bins/0",
        "/sdcard/.File_Recycle",
    ),
    "honor": (
        "/sdcard/Android/data/com.hihonor.photos/files/trash",
        "/sdcard/Pictures/.Gallery2/recycle",
        "/sdcard/Pictures/.Gallery2/recycle/bins",
        "/sdcard/Pictures/.Gallery2/recycle/bins/0",
        "/storage/emulated/0/Pictures/.Gallery2/recycle/bins/0",
        "/sdcard/Pictures/hiddenAlbum",
        "/sdcard/.File_Recycle",
        "/storage/emulated/0/.File_Recycle",
    ),
    "google": (
        "/sdcard/Android/data/com.google.android.apps.photos/files/trash",
    ),
    "motorola": (
        "/sdcard/Android/data/com.motorola.gallery/files/trash",
    ),
    "nothing": (
        "/sdcard/Android/data/com.nothing.gallery/files/trash",
    ),
}


@dataclass
class MobileOemProfile:
    """Auto-detected phone brand + gallery/trash paths for universal scanning."""

    serial: str = ""
    manufacturer: str = ""
    brand: str = ""
    model: str = ""
    android_release: str = ""
    crypto_type: str = ""
    gallery_packages: List[str] = field(default_factory=list)
    gallery_labels: List[str] = field(default_factory=list)
    trash_paths: List[str] = field(default_factory=list)
    cache_paths: List[str] = field(default_factory=list)
    hot_watch_dirs: List[str] = field(default_factory=list)
    discovered_notes: List[str] = field(default_factory=list)

    @property
    def display_brand(self) -> str:
        for cand in (self.brand, self.manufacturer, "Android"):
            c = (cand or "").strip()
            if c and c.lower() not in ("unknown", "android"):
                return c.title() if c.islower() else c
        if self.gallery_labels:
            return self.gallery_labels[0]
        return "Android"

    @property
    def trash_label(self) -> str:
        return "{} Gallery trash".format(self.display_brand)

    def summary(self) -> str:
        parts = [
            self.display_brand,
            self.model or "?",
            "pkgs={}".format(len(self.gallery_packages)),
            "trash_dirs={}".format(len(self.trash_paths)),
        ]
        return " | ".join(parts)


def _normalize_oem_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (value or "").lower())


def _dedupe_paths(paths: Iterable[str]) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for p in paths:
        p = (p or "").strip().rstrip("/")
        if not p or not p.startswith("/"):
            continue
        key = p.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
    return out


def _discover_dynamic_trash_dirs(
    client: "AdbClient", serial: str, limit: int = 80
) -> List[str]:
    """Runtime find of trash/recycle folders — works on unknown OEMs."""
    found: List[str] = []
    caps = probe_mobile_shell_caps(client, serial)
    if caps.has_find:
        cmds = (
            "find /sdcard/Android/data -maxdepth 4 -type d "
            "\\( -iname '*trash*' -o -iname '*recycle*' -o -iname '*recently*deleted*' \\) "
            "2>/dev/null",
            "find /sdcard/DCIM /sdcard/Pictures /sdcard/Movies /sdcard/Download "
            "-maxdepth 4 -type d "
            "\\( -iname '.trash' -o -iname 'trash' -o -iname '*trash*' "
            "-o -iname '*recycle*' -o -iname '*globaltrash*' -o -iname 'vivogallery' \\) "
            "2>/dev/null",
        )
        for cmd in cmds:
            for ln in adb_shell_lines(client, serial, cmd, limit=limit, timeout=45):
                p = ln.strip().rstrip("/")
                if p.startswith("/") and p not in found:
                    found.append(p)
        return found[:limit]

    # Legacy: walk known roots with ls -R and keep dirs whose name looks like trash
    roots = [
        caps.storage_root,
        "{}/Android/data".format(caps.storage_root),
        "{}/DCIM".format(caps.storage_root),
        "{}/Pictures".format(caps.storage_root),
        "/sdcard/Android/data",
        "/sdcard/DCIM",
        "/sdcard/Pictures",
    ]
    for root in _dedupe_paths(roots):
        for p in adb_list_dir_recursive(client, serial, root, limit=200):
            pl = p.lower()
            if any(x in pl for x in ("trash", "recycle", "vivogallery")):
                parent = p.rsplit("/", 1)[0]
                if parent not in found:
                    found.append(parent)
            if len(found) >= limit:
                return found[:limit]
    return found[:limit]


def _discover_gallery_packages(client: "AdbClient", serial: str) -> List[str]:
    try:
        out = client.shell(
            serial,
            "pm list packages 2>/dev/null | grep -iE "
            "'gallery|photos|album|miui\\.gallery|coloros\\.gallery|vivo\\.gallery|"
            "sec\\.android\\.gallery|huawei\\.photos|oplus\\.gallery|google\\.android\\.apps\\.photos'",
            timeout=30,
        )
    except Exception:
        return []
    pkgs: List[str] = []
    for ln in (out or "").splitlines():
        ln = ln.strip()
        if ln.startswith("package:"):
            pkgs.append(ln.split(":", 1)[-1].strip())
    return pkgs


def _gallery_labels_for_packages(packages: Sequence[str]) -> List[str]:
    labels: List[str] = []
    seen: Set[str] = set()
    for pkg in packages:
        pl = pkg.lower()
        for prefix, label in _OEM_GALLERY_PACKAGE_HINTS:
            if prefix in pl and label not in seen:
                seen.add(label)
                labels.append(label)
                break
    return labels


def _cache_paths_for_packages(packages: Sequence[str]) -> List[str]:
    paths: List[str] = list(MOBILE_MEDIA_CACHE_PATHS)
    paths.extend(MOBILE_GALLERY_DISK_CACHE_PATHS)
    for pkg in packages:
        base = "/sdcard/Android/data/{}/cache".format(pkg)
        files = "/sdcard/Android/data/{}/files".format(pkg)
        paths.append(base)
        paths.append(files)
        paths.append(base + "/preload")
        paths.append(files + "/trash")
        paths.append(files + "/Trash")
        paths.append(files + "/.trash")
    return _dedupe_paths(paths)


def detect_mobile_oem_profile(
    client: "AdbClient",
    serial: str,
    *,
    caps: Optional[MobileCapabilityReport] = None,
    force_refresh: bool = False,
) -> MobileOemProfile:
    """
    Build a per-phone OEM profile: brand, installed gallery apps, trash dirs.
    Cached per serial so every scan mode shares the same paths.
    """
    if not force_refresh and serial in _OEM_PROFILE_CACHE:
        return _OEM_PROFILE_CACHE[serial]

    prof = MobileOemProfile(serial=serial)
    try:
        props = client.shell(
            serial,
            "getprop ro.product.manufacturer; getprop ro.product.brand; "
            "getprop ro.product.model; getprop ro.build.version.release; "
            "getprop ro.crypto.type",
            timeout=15,
        )
        lines = [ln.strip() for ln in (props or "").splitlines() if ln.strip()]
        if len(lines) >= 1:
            prof.manufacturer = lines[0]
        if len(lines) >= 2:
            prof.brand = lines[1]
        if len(lines) >= 3:
            prof.model = lines[2]
        if len(lines) >= 4:
            prof.android_release = lines[3]
        if len(lines) >= 5:
            prof.crypto_type = lines[4]
    except Exception as exc:
        prof.discovered_notes.append("getprop: {}".format(exc))

    if caps:
        if not prof.android_release:
            prof.android_release = caps.android_release
        if not prof.crypto_type:
            prof.crypto_type = caps.crypto_type
        if not prof.manufacturer:
            prof.manufacturer = caps.manufacturer

    prof.gallery_packages = _discover_gallery_packages(client, serial)
    prof.gallery_labels = _gallery_labels_for_packages(prof.gallery_packages)

    trash: List[str] = list(MOBILE_TRASH_ONLY_PATHS)
    for key in (_normalize_oem_key(prof.brand), _normalize_oem_key(prof.manufacturer)):
        if key in _OEM_BRAND_EXTRA_TRASH:
            trash.extend(_OEM_BRAND_EXTRA_TRASH[key])
    for pkg in prof.gallery_packages:
        trash.extend(
            (
                "/sdcard/Android/data/{}/files/trash".format(pkg),
                "/sdcard/Android/data/{}/files/Trash".format(pkg),
                "/sdcard/Android/data/{}/files/.trash".format(pkg),
                "/sdcard/Android/data/{}/files/trashBin".format(pkg),
            )
        )
    trash.extend(_discover_dynamic_trash_dirs(client, serial))
    prof.trash_paths = _dedupe_paths(trash)

    prof.cache_paths = _cache_paths_for_packages(prof.gallery_packages)
    prof.hot_watch_dirs = _dedupe_paths(
        list(HOT_VAULT_WATCH_DIRS) + prof.trash_paths[:12]
    )

    _OEM_PROFILE_CACHE[serial] = prof
    _dbg("OEM profile: {}".format(prof.summary()))
    return prof


def get_mobile_oem_profile(
    serial: str,
    client: Optional["AdbClient"] = None,
    *,
    caps: Optional[MobileCapabilityReport] = None,
) -> MobileOemProfile:
    client = client or AdbClient()
    if serial in _OEM_PROFILE_CACHE:
        return _OEM_PROFILE_CACHE[serial]
    if not client.available():
        return MobileOemProfile(serial=serial)
    if caps is None:
        caps = probe_mobile_capabilities(client, serial)
    return detect_mobile_oem_profile(client, serial, caps=caps)


def oem_trash_paths_for_serial(
    serial: str,
    client: Optional["AdbClient"] = None,
) -> List[str]:
    return get_mobile_oem_profile(serial, client).trash_paths


def tag_oem_gallery_trash(
    rec: RecoveredFile,
    profile: Optional[MobileOemProfile] = None,
    *,
    serial: str = "",
    suffix: str = "",
) -> RecoveredFile:
    """Apply a brand-aware trash label instead of hard-coded Xiaomi/Vivo strings."""
    label = (profile.trash_label if profile else "OEM Gallery trash")
    if suffix:
        label = "{} · {}".format(label, suffix)
    if label not in (rec.meta_label or ""):
        rec.meta_label = ((rec.meta_label + ", ") if rec.meta_label else "") + label
    return rec


def mobile_oem_hint_text(profile: Optional[MobileOemProfile] = None) -> str:
    brand = profile.display_brand if profile else "All brands"
    extra = ""
    try:
        if profile and profile.serial:
            caps = _SHELL_CAPS_CACHE.get(profile.serial)
            if caps and caps.legacy:
                extra = (
                    "\n[Legacy Android {} detected] Compatibility mode enabled (no find/head). "
                    "Refresh first to build phone shadow, then delete photos."
                ).format(caps.release or caps.sdk or "?")
    except Exception:
        pass
    return (
        "[{} · General] USB debugging → Refresh (phone shadow) → delete → Just Deleted.\n"
        "Auto-scans gallery trash / .trashed / cache per brand; after private \"Recently deleted\" "
        "is emptied, only thumbnails may remain."
        "{}"
    ).format(brand, extra)



def sweep_oem_gallery_trash(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    cache_dir: str,
    max_files: int = 100,
    minutes: Optional[int] = None,
    preview_only: bool = True,
    profile: Optional[MobileOemProfile] = None,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    seen: Optional[Set[str]] = None,
    tag_suffix: str = "Just Deleted",
) -> List[RecoveredFile]:
    """
    Universal OEM trash sweep: profile trash dirs + .trashed/.pending + hidden dot-media.
    Works on Xiaomi, Vivo, OPPO/Realme, Samsung, Huawei, and unknown brands.
    """
    client = client or AdbClient()
    if not client.available():
        return []
    prof = profile or get_mobile_oem_profile(serial, client)
    results: List[RecoveredFile] = []
    seen_paths: Set[str] = seen if seen is not None else set()
    # Soft-delete often keeps the photo's original mtime (taken date), so -mmin
    # would miss files deleted minutes ago. Never age-filter trash dirs / .trashed*.
    paths_to_pull: List[str] = []

    # 1) List each known trash directory (newest files first when possible)
    caps = probe_mobile_shell_caps(client, serial)
    for tdir in prof.trash_paths[:60]:
        if len(paths_to_pull) >= max_files * 2:
            break
        if caps.has_find:
            quoted = "'{}'".format(tdir.replace("'", "'\\''"))
            try:
                cmd = "find {} -type f 2>/dev/null".format(quoted)
                for ln in adb_shell_lines(client, serial, cmd, limit=80, timeout=45):
                    p = ln.strip()
                    if p.startswith("/") and p not in seen_paths:
                        paths_to_pull.append(p)
            except Exception:
                pass
        else:
            for p in adb_list_dir(client, serial, tdir, files_only=True):
                if p not in seen_paths:
                    paths_to_pull.append(p)
            for p in adb_list_dir_recursive(client, serial, tdir, limit=80):
                if p not in seen_paths:
                    paths_to_pull.append(p)

    # 2) Universal MediaStore trash renames / legacy recursive DCIM walk
    #    (.trashed* / .pending* — no -mmin; rename does not always bump mtime)
    if caps.has_find:
        try:
            out_lines = adb_shell_lines(
                client,
                serial,
                (
                    "find /sdcard/DCIM /sdcard/Pictures /sdcard/Movies /sdcard/Download "
                    "/storage/emulated/0/DCIM /storage/emulated/0/Pictures "
                    "/mnt/shell/emulated/0/DCIM /mnt/shell/emulated/0/Pictures "
                    "/mnt/shell/emulated/0/{} "
                    "-type f \\( -name '.trashed*' -o -name '.pending*' "
                    "-o -name '.*.jpg' -o -name '.*.jpeg' -o -name '.*.png' "
                    "-o -name '.*.heic' -o -name '.*.mp4' -o -name '.*.mov' \\) "
                    "2>/dev/null"
                ).format(_MOBILE_FOLDER_CAMERA),
                limit=150,
                timeout=90,
            )
            for p in out_lines:
                if p.startswith("/") and p not in seen_paths:
                    paths_to_pull.append(p)
        except Exception as exc:
            _dbg("sweep_oem universal find: {}".format(exc))
    else:
        sr = caps.storage_root.rstrip("/")
        for root in _dedupe_paths(
            [
                "{}/DCIM".format(sr),
                "{}/Pictures".format(sr),
                "{}/{}".format(sr, _MOBILE_FOLDER_CAMERA),
                "/sdcard/DCIM",
                "/sdcard/Pictures",
            ]
        ):
            for p in adb_list_dir_recursive(client, serial, root, limit=150):
                if p not in seen_paths:
                    paths_to_pull.append(p)
    for remote_path in paths_to_pull:
        if len(results) >= max_files:
            break
        if remote_path in seen_paths:
            continue
        name = remote_path.rsplit("/", 1)[-1]
        if _is_restored_sync_artifact(remote_path, name):
            continue
        path_l = remote_path.lower()
        is_trash_hit = (
            name.startswith(".trashed")
            or name.startswith(".pending")
            or "/trash" in path_l
            or "/recycle" in path_l
            or "/globaltrash" in path_l
            or "/vivogallery/" in path_l
            or (
                name.startswith(".")
                and any(
                    name.lower().endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS)
                )
            )
        )
        if not is_trash_hit:
            continue
        rec = _mobile_pull_candidate(
            client,
            serial,
            remote_path,
            cache_dir,
            allow_cache=False,
            force_accept=True,
            preview_only=preview_only,
        )
        if not rec:
            continue
        clean = strip_mediastore_trash_prefix(name)
        if clean and clean != name:
            rec.file_name = clean
        tag_oem_gallery_trash(rec, prof, suffix=tag_suffix)
        _apply_mobile_truth_integrity(rec)
        seen_paths.add(remote_path)
        results.append(rec)
        if found_cb:
            try:
                found_cb(rec)
            except Exception:
                pass
    _dbg(
        "OEM trash sweep ({}): {} hit(s) from {} dirs".format(
            prof.display_brand, len(results), len(prof.trash_paths)
        )
    )
    return results


@dataclass
class MobileCapabilityReport:
    """Read-only probe of what ADB shell can actually see on this phone."""

    serial: str = ""
    android_release: str = ""
    sdk: str = ""
    crypto_type: str = ""
    manufacturer: str = ""
    brand: str = ""
    find_printf: bool = False
    android_data_readable: bool = False
    mediastore_ok: bool = False
    users_readable: List[str] = field(default_factory=list)
    users_denied: List[str] = field(default_factory=list)
    channel_notes: List[str] = field(default_factory=list)

    def summary(self) -> str:
        parts = [
            "Android {} sdk={} crypto={}".format(
                self.android_release or "?", self.sdk or "?", self.crypto_type or "?"
            ),
            "find -printf={}".format("yes" if self.find_printf else "no/fallback"),
            "Android/data={}".format("readable" if self.android_data_readable else "denied"),
            "MediaStore={}".format("ok" if self.mediastore_ok else "empty/denied"),
        ]
        if self.users_readable:
            parts.append("users=[" + ",".join(self.users_readable) + "]")
        if self.users_denied:
            parts.append("denied_users=[" + ",".join(self.users_denied) + "]")
        return " | ".join(parts)


def probe_mobile_capabilities(
    client: "AdbClient", serial: str
) -> MobileCapabilityReport:
    """Probe shell capabilities once so Maximum/Quick scans do not silently miss paths."""
    report = MobileCapabilityReport(serial=serial)
    try:
        props = client.shell(
            serial,
            "getprop ro.build.version.release; getprop ro.build.version.sdk; "
            "getprop ro.crypto.type; getprop ro.product.manufacturer; "
            "getprop ro.product.brand; getprop ro.product.model",
            timeout=15,
        )
        lines = [ln.strip() for ln in (props or "").splitlines() if ln.strip()]
        if len(lines) >= 1:
            report.android_release = lines[0]
        if len(lines) >= 2:
            report.sdk = lines[1]
        if len(lines) >= 3:
            report.crypto_type = lines[2]
        if len(lines) >= 4:
            report.manufacturer = lines[3]
        if len(lines) >= 5:
            report.brand = lines[4]
    except Exception as exc:
        report.channel_notes.append("getprop failed: {}".format(exc))

    try:
        out = client.shell(
            serial,
            "find /sdcard/DCIM/.globalTrash -type f -printf '%T@ %p\\n' 2>/dev/null | head -n 1",
            timeout=20,
        )
        report.find_printf = bool(out and out.strip() and not out.strip().lower().startswith("bad"))
        if not report.find_printf:
            # Empty dir also looks like failure — probe a known existing file if any.
            probe = client.shell(
                serial,
                "find /sdcard -maxdepth 2 -type f -printf '%p\\n' 2>&1 | head -n 3",
                timeout=20,
            )
            if probe and "/sdcard" in probe and "bad option" not in probe.lower() and "unknown" not in probe.lower():
                report.find_printf = True
            elif probe and ("bad option" in probe.lower() or "unknown primary" in probe.lower() or "printf" in probe.lower()):
                report.find_printf = False
                report.channel_notes.append("toybox find lacks -printf; using find+stat fallback")
    except Exception as exc:
        report.find_printf = False
        report.channel_notes.append("find probe failed: {}".format(exc))

    try:
        # Probe Android/data via any installed gallery app (not only Xiaomi)
        gallery_pkgs = _discover_gallery_packages(client, serial)
        probe_pkg = gallery_pkgs[0] if gallery_pkgs else "com.miui.gallery"
        ad_out = client.shell(
            serial,
            "ls /sdcard/Android/data/{} 2>&1 | head -n 3".format(probe_pkg),
            timeout=15,
        )
        low = (ad_out or "").lower()
        report.android_data_readable = bool(
            ad_out
            and "permission denied" not in low
            and "no such file" not in low
            and "opendir failed" not in low
        )
        if not report.android_data_readable:
            report.channel_notes.append(
                "Android/data/{} not readable via shell".format(probe_pkg)
            )
    except Exception:
        report.android_data_readable = False

    for uid in ("0", "999", "10"):
        path = "/storage/emulated/{}".format(uid)
        try:
            out = client.shell(serial, "ls -ld '{}' 2>&1".format(path), timeout=10)
        except Exception as exc:
            report.users_denied.append(uid)
            report.channel_notes.append("user {} probe err: {}".format(uid, exc))
            continue
        low = (out or "").lower()
        if out and "permission denied" not in low and "no such file" not in low:
            report.users_readable.append(uid)
        else:
            report.users_denied.append(uid)
            report.channel_notes.append(
                "user {} storage: {}".format(uid, (out or "denied").strip()[:80])
            )

    try:
        ms = client.shell(
            serial,
            'content query --user 0 --uri content://media/external/video/media '
            '--projection _id:_data --limit 1 2>&1',
            timeout=20,
        )
        report.mediastore_ok = bool(
            ms and "Row:" in ms and "Exception" not in ms and "Error while" not in ms
        )
        if not report.mediastore_ok:
            report.channel_notes.append("MediaStore shell query empty or denied")
    except Exception as exc:
        report.channel_notes.append("MediaStore probe failed: {}".format(exc))

    _dbg("Capability report: {}".format(report.summary()))
    try:
        detect_mobile_oem_profile(client, serial, caps=report)
    except Exception as exc:
        _dbg("OEM profile during probe: {}".format(exc))
    return report


def _shell_paths_mtime_sorted(
    client: "AdbClient",
    serial: str,
    root_expr: str,
    match_expr: str = "",
    limit: int = 80,
    prefer_printf: Optional[bool] = None,
) -> List[str]:
    """
    List files under root_expr newest-first without relying solely on find -printf.
    Falls back to plain find + per-path stat when Toybox lacks -printf.

    Soft-deleted .trashed/.pending keep the photo's taken-date mtime, so for those
    names we do NOT rank by mtime (that would hide just-deleted camera shots).

    Never pipes through sort|head|cut when the device lacks them — those errors
    used to become fake rows like ``/system/bin/sh: cut: not found``.
    """
    limit = max(1, int(limit))
    match_expr = (match_expr or "").strip()
    trash_name_query = (
        ".trashed" in match_expr
        or ".pending" in match_expr
        or "trashed" in match_expr.lower()
    )
    if trash_name_query:
        return _shell_paths_trash_listed(
            client, serial, root_expr, match_expr=match_expr, limit=limit
        )

    caps = probe_mobile_shell_caps(client, serial)
    paths: List[str] = []

    use_printf = prefer_printf
    if use_printf is None:
        use_printf = bool(caps.has_printf and caps.can_pipe_sort_cut)

    if use_printf and caps.can_pipe_sort_cut:
        cmd = (
            "find {} -type f {} -printf '%T@ %p\\n' 2>/dev/null "
            "| sort -nr | head -n {} | cut -d' ' -f2-"
        ).format(root_expr, match_expr, limit)
        try:
            out = client.shell(serial, cmd, timeout=60)
        except Exception:
            out = ""
        low = (out or "").lower()
        if (
            out
            and "bad option" not in low
            and "unknown primary" not in low
            and "not found" not in low
        ):
            for ln in out.splitlines():
                p = ln.strip()
                if is_plausible_android_path(p):
                    paths.append(p)
            if paths:
                return paths[:limit]

    # Plain find (no sort/cut/head pipe) — truncate + rank in Python
    fetch = max(limit * 3, limit)
    if caps.has_find:
        cmd = "find {} -type f {} 2>/dev/null".format(root_expr, match_expr)
        if caps.has_head:
            cmd = "{} | head -n {}".format(cmd, fetch)
        raw_lines = adb_shell_lines(client, serial, cmd, limit=fetch, timeout=90)
    else:
        # Legacy: walk known roots with ls
        raw_lines = []
        for token in root_expr.replace("'", " ").split():
            token = token.strip()
            if not token.startswith("/"):
                continue
            raw_lines.extend(
                adb_list_dir_recursive(client, serial, token, limit=max(40, limit))
            )

    candidates = [ln for ln in raw_lines if is_plausible_android_path(ln)]
    scored: List[Tuple[float, str]] = []
    for remote in candidates[:fetch]:
        _sz, mtime = _adb_remote_stat(client, serial, remote)
        if _sz <= 0 and mtime <= 0:
            # Path does not exist (shell noise / vanished) — skip
            continue
        scored.append((mtime or 0.0, remote))
    scored.sort(key=lambda t: t[0], reverse=True)
    for _mt, remote in scored[:limit]:
        paths.append(remote)
    return paths


def _shell_paths_trash_listed(
    client: "AdbClient",
    serial: str,
    root_expr: str,
    match_expr: str = "",
    limit: int = 300,
) -> List[str]:
    """
    List .trashed / .pending (and similar) without ranking by filesystem mtime.

    Gallery soft-delete usually keeps the original taken mtime, so "newest mtime"
    would bury a photo deleted today behind older files that were re-touched.
    """
    limit = max(1, int(limit))
    match_expr = (match_expr or "").strip()
    # Drop -mtime filters if callers accidentally included them for trash names
    match_clean = re.sub(r"-mtime\s+-\d+\s*", "", match_expr).strip()
    caps = probe_mobile_shell_caps(client, serial)
    fetch = max(limit * 2, limit)
    candidates: List[str] = []

    if caps.has_find:
        cmd = "find {} -type f {} 2>/dev/null".format(root_expr, match_clean)
        if caps.has_head:
            cmd = "{} | head -n {}".format(cmd, fetch)
        for ln in adb_shell_lines(client, serial, cmd, limit=fetch, timeout=90):
            if is_plausible_android_path(ln):
                candidates.append(ln)
    else:
        for token in root_expr.replace("'", " ").split():
            token = token.strip()
            if not token.startswith("/"):
                continue
            for p in adb_list_dir(client, serial, token, files_only=True):
                name = p.rsplit("/", 1)[-1].lower()
                if (
                    name.startswith(".trashed")
                    or name.startswith(".pending")
                    or (
                        name.startswith(".")
                        and any(name.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS))
                    )
                ):
                    if is_plausible_android_path(p):
                        candidates.append(p)
            for p in adb_list_dir_recursive(client, serial, token, limit=max(80, limit)):
                name = p.rsplit("/", 1)[-1].lower()
                if name.startswith(".trashed") or name.startswith(".pending"):
                    if is_plausible_android_path(p):
                        candidates.append(p)

    if not candidates:
        return []

    def _score(path: str) -> float:
        name = path.rsplit("/", 1)[-1]
        ep = _parse_trashed_filename_epoch(name)
        if ep > 0:
            return ep
        # No delete millis in name — still a live recycle entry; boost camera paths
        path_l = path.lower()
        boost = 2.0 if "/dcim/" in path_l or "/camera" in path_l else 1.0
        if name.startswith(".trashed") or name.startswith(".pending"):
            boost += 1.0
        # Prefer images (png/jpg) so photo deletes are not starved by other noise
        if any(name.lower().endswith("." + e) for e in IMAGE_EXTS):
            boost += 0.5
        return boost

    scored = sorted(((_score(p), p) for p in candidates), key=lambda t: t[0], reverse=True)
    out_paths: List[str] = []
    seen: Set[str] = set()
    for _sc, remote in scored:
        if remote in seen:
            continue
        seen.add(remote)
        out_paths.append(remote)
        if len(out_paths) >= limit:
            break
    return out_paths


def _mp4_head_looks_complete(head: bytes, declared_size: int = 0) -> Tuple[bool, str]:
    """
    Lightweight MP4 structure check on a head sample.
    Returns (ok_enough_for_preview_label, reason). Full-file Green still needs size match.
    """
    if not head or len(head) < 12:
        return False, "MP4 head too short"
    if head[4:8] != b"ftyp" and not (len(head) >= 8 and head[:4] == b"\x00\x00\x00"):
        # Accept size-prefixed ftyp at offset 0..4
        if not (len(head) >= 8 and head[4:8] == b"ftyp"):
            sniff, _ = sniff_payload_type(head)
            if sniff not in VIDEO_EXTS:
                return False, "No ftyp / not a video container"
    saw_mdat = b"mdat" in head
    saw_moov = b"moov" in head
    if saw_mdat or saw_moov:
        return True, "ftyp + {} present in sample".format(
            "mdat" if saw_mdat else "moov"
        )
    if declared_size and declared_size > len(head):
        return True, "ftyp present; full boxes expected beyond preview"
    return False, "ftyp present but no mdat/moov in sample"


def _image_max_edge(item: RecoveredFile) -> int:
    """Largest known pixel edge; 0 if unknown."""
    w = int(item.width or 0)
    h = int(item.height or 0)
    return max(w, h)


def _is_tiny_image_thumbnail(item: RecoveredFile, *, max_edge: int = 400) -> bool:
    """
    True for gallery-list thumbnails (e.g. Vivo imgcache 135x135).
    Unknown dimensions do not count as tiny.
    """
    if (item.extension or "").lower() not in IMAGE_EXTS:
        return False
    edge = _image_max_edge(item)
    return edge > 0 and edge <= max_edge


def _meta_looks_like_cache_remnant(meta: str) -> bool:
    """True only for real gallery cache/thumb labels — not scan-sample previews."""
    m = (meta or "").lower()
    if not m:
        return False
    # Scan-time head sample of a full trash original — still recoverable Green
    if "full on recover" in m or "scan sample" in m:
        return False
    if "thumbnail" in m or "imgcache" in m or "screennail" in m:
        return True
    if "cache remnant" in m or "not original" in m:
        return True
    if "gallery thumbnail" in m or "list thumb" in m:
        return True
    return False


def _is_recoverable_trash_original(item: RecoveredFile) -> bool:
    """
    Soft-deleted / recycle originals that still exist on shared storage.
    These must show Green even when scan only cached a head sample.
    """
    meta_l = (item.meta_label or "").lower()
    sig = (item.signature or "").lower()
    # MediaStore soft-delete may keep the original camera path (no .trashed rename)
    if (
        ("just deleted" in meta_l or "mediastore" in meta_l)
        and sig not in ("media_cache", "deep_thumb_carve")
        and not _is_tiny_image_thumbnail(item)
        and not _meta_looks_like_cache_remnant(meta_l)
    ):
        return True
    klass = _classify_mobile_hit(item)
    if klass in (
        "mediastore_trash_file",
        "hidden_gallery_trash",
        "phone_shadow_or_vault",
    ):
        return True
    if sig in ("mobile_trash", "mobile_video_orphan", "hot_vault", "phone_shadow"):
        # Still require trash-like path/name so live camera pulls stay honest
        name = (item.file_name or "").lower()
        path = (item.original_path or "").lower().replace("\\", "/")
        if (
            name.startswith(".trashed")
            or name.startswith(".pending")
            or any(
                m in path
                for m in (
                    "/.globaltrash/",
                    "/globaltrash/",
                    "/vivogallery/trash",
                    "/trash/",
                    "/.trash/",
                    "/recently_deleted",
                    "/recycle",
                )
            )
            or "just deleted" in meta_l
            or "hot vault" in meta_l
            or "phone shadow" in meta_l
        ):
            return True
        if sig in ("hot_vault", "phone_shadow"):
            return True
        return False
    name = (item.file_name or "").lower()
    if name.startswith(".trashed") or name.startswith(".pending"):
        return True
    path = (item.original_path or "").lower().replace("\\", "/")
    if any(
        m in path
        for m in (
            "/.globaltrash/",
            "/globaltrash/",
            "/vivogallery/trash",
            "/trash/",
            "/.trash/",
            "/recently_deleted",
        )
    ):
        return not _is_tiny_image_thumbnail(item)
    return False


def _classify_mobile_hit(item: RecoveredFile) -> str:
    """Return a recovery-truth class label for UI sorting/tooltips."""
    path = (item.original_path or "").lower().replace("\\", "/")
    name = (item.file_name or "").lower()
    meta = (item.meta_label or "").lower()
    sig = (item.signature or "").lower()
    if _is_restored_sync_artifact(item.original_path or "", item.file_name or ""):
        return "previous_recover_sync"
    if (
        "/.globaltrash/" in path
        or "/globaltrash/" in path
        or "/trashbin/" in path
        or "/.filesbygoogletrash/" in path
        or "/vivogallery/trash" in path
        or (
            "/com.vivo.gallery/" in path
            and ("/trash" in path or "/.trash" in path)
        )
    ):
        return "hidden_gallery_trash"
    if name.startswith(".trashed") or name.startswith(".pending"):
        return "mediastore_trash_file"
    # Vivo / Xiaomi style: ".IMG_xxx.jpg" under a trash folder
    if name.startswith(".") and any(
        name.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS)
    ):
        if "/trash" in path or "/recycle" in path:
            return "hidden_gallery_trash"
    if (
        "/gallery_disk_cache/" in path
        or "/.thumbnails/" in path
        or "/thumbnails/" in path
        or "imgcache" in path
        or "screennail" in path
        or "imgcache" in name
        or sig in ("media_cache", "deep_thumb_carve")
        or _meta_looks_like_cache_remnant(meta)
    ):
        return "cache_or_thumbnail"
    if _is_tiny_image_thumbnail(item):
        return "cache_or_thumbnail"
    if (
        "preview stub" in meta or "preview-only" in meta
    ) and (item.extension or "").lower() not in VIDEO_EXTS:
        if "/android/data/" in path or "/cache/" in path:
            return "cache_or_thumbnail"
    if "phone shadow" in meta or "hot vault" in meta:
        return "phone_shadow_or_vault"
    if (item.extension or "").lower() in VIDEO_EXTS:
        return "existing_video_copy"
    return "existing_file"


def local_is_partial(item: RecoveredFile) -> bool:
    declared = int(item.size_bytes or 0)
    if not item.local_cache_path or not os.path.isfile(item.local_cache_path):
        return declared > 0
    try:
        local_sz = os.path.getsize(item.local_cache_path)
    except OSError:
        return True
    return declared > 0 and local_sz < int(declared * 0.9)


def _apply_mobile_truth_integrity(item: RecoveredFile) -> RecoveredFile:
    """
    Cap integrity honestly: real cache / thumbnail never Green.
    Soft-deleted originals still on the phone are Green (Recover pulls full bytes),
    even when the scan only kept a head sample for listing speed.
    """
    local_sz = 0
    if item.local_cache_path and os.path.isfile(item.local_cache_path):
        try:
            local_sz = os.path.getsize(item.local_cache_path)
        except OSError:
            local_sz = 0
    declared = int(item.size_bytes or 0)
    meta = item.meta_label or ""
    klass = _classify_mobile_hit(item)
    is_scan_sample = (
        "full on recover" in meta.lower()
        or "scan sample" in meta.lower()
        or ("Preview (full on Recover)" in meta)
    )
    is_preview = (not is_scan_sample) and (
        "Preview" in meta
        or (declared > 0 and local_sz > 0 and local_sz < int(declared * 0.9))
    )
    # Scan sample of a still-present trash original is NOT a failed partial
    if is_scan_sample and declared > 0 and local_sz > 0 and local_sz < int(declared * 0.9):
        is_preview = False
    is_cache = klass in ("cache_or_thumbnail", "preview_stub")

    if is_cache or _is_tiny_image_thumbnail(item):
        item.integrity = INTEGRITY_PARTIAL
        item.integrity_label = INTEGRITY_LABELS[INTEGRITY_PARTIAL]
        item.integrity_score = 50
        edge = _image_max_edge(item)
        if _is_tiny_image_thumbnail(item):
            item.integrity_reason = (
                "Gallery thumbnail cache only (~{}x{}), not original camera resolution.".format(
                    item.width or "?", item.height or "?"
                )
            )
            if "Thumbnail" not in (item.meta_label or "") and "thumbnail" not in (item.meta_label or "").lower():
                item.meta_label = (
                    ((item.meta_label + ", ") if item.meta_label else "")
                    + "Thumbnail {}x{} — not original".format(
                        item.width or "?", item.height or "?"
                    )
                )
        else:
            item.integrity_reason = (
                "Gallery/cache remnant — may be a thumbnail or preview, not the original."
            )
        if "Cache remnant" not in (item.meta_label or "") and is_cache and edge <= 0:
            item.meta_label = (
                ((item.meta_label + ", ") if item.meta_label else "")
                + "Cache remnant / not original"
            )
        return item

    # Soft-deleted / recycle original still on phone → Green (recoverable)
    if _is_recoverable_trash_original(item) and declared > 0 and not is_cache:
        if local_sz <= 0 and not (item.original_path or "").startswith("/"):
            pass  # fall through
        else:
            item.integrity = INTEGRITY_EXCELLENT
            item.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
            item.integrity_score = 100
            if local_sz > 0 and local_sz >= int(declared * 0.9):
                item.integrity_reason = (
                    "Full accessible file in phone recycle/trash; bytes match declared size."
                )
            else:
                item.integrity_reason = (
                    "Original still in phone recycle/trash — Recover pulls the full file."
                )
            if "Full original" not in (item.meta_label or "") and klass in (
                "hidden_gallery_trash",
                "mediastore_trash_file",
                "existing_video_copy",
                "existing_file",
                "phone_shadow_or_vault",
            ):
                item.meta_label = (
                    ((item.meta_label + ", ") if item.meta_label else "")
                    + "Complete existing file"
                )
            return item

    if is_preview:
        item.integrity = INTEGRITY_PARTIAL
        item.integrity_label = INTEGRITY_LABELS[INTEGRITY_PARTIAL]
        item.integrity_score = 50
        item.integrity_reason = (
            "Scan kept a preview sample only — full original is pulled on Recover."
        )
        return item

    if local_sz > 0 and (declared <= 0 or local_sz >= int(declared * 0.9)):
        head = b""
        try:
            with open(item.local_cache_path, "rb") as fh:
                head = fh.read(65536)
        except OSError:
            head = b""
        ext = (item.extension or "").lower()
        if ext in VIDEO_EXTS or sniff_payload_type(head)[0] in VIDEO_EXTS:
            ok, reason = _mp4_head_looks_complete(head, declared)
            if not ok and ext in VIDEO_EXTS:
                item.integrity = INTEGRITY_PARTIAL
                item.integrity_label = INTEGRITY_LABELS[INTEGRITY_PARTIAL]
                item.integrity_score = 50
                item.integrity_reason = "Video bytes present but structure incomplete: " + reason
                return item
        item.integrity = INTEGRITY_EXCELLENT
        item.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
        item.integrity_score = 100
        item.integrity_reason = (
            "Full accessible file on shared storage; bytes match declared size."
        )
        if "Full original" not in (item.meta_label or "") and klass in (
            "hidden_gallery_trash",
            "mediastore_trash_file",
            "existing_video_copy",
            "existing_file",
        ):
            item.meta_label = (
                ((item.meta_label + ", ") if item.meta_label else "")
                + "Complete existing file"
            )
        return item

    assess_recovery_integrity(item)
    return item


def _dbg(msg: str) -> None:
    """Console debug line (WISE_DEBUG=1 only)."""
    if not _DEBUG_VERBOSE:
        return
    line = "[WiseData][DEBUG] {}".format(msg)
    print(line, flush=True)
    log(msg)


def _mobile_is_deleted_orphan(name: str, remote_path: str, allow_cache: bool = False) -> bool:
    """
    True for permanently-deleted / trash / pending / (optional) media-cache artifacts.
    Live DCIM Camera library files still return False unless under trash/cache paths.
    """
    lower = (name or "").lower()
    path_l = (remote_path or "").lower().replace("\\", "/")
    # Android 11+ MediaStore trash rename: .trashed-<epochMs>-IMG_xxx.jpg
    if lower.startswith(".trashed") or ".trashed_" in lower or ".trashed-" in lower:
        return True
    if lower.startswith(".trash") or lower.startswith(".pending-") or lower.startswith(".pending_"):
        return True
    # Avoid matching live filenames that merely contain "pending"
    if lower.startswith(".pending") and ("-" in lower or "_" in lower):
        return True
    if "_trashed" in lower or lower.endswith(".trash"):
        return True
    if ".thumbdata" in lower or lower.startswith(".thumbdata"):
        return True
    trash_markers = (
        "/.trash/",
        "/trash/",
        "/trashbin/",
        "/.trashed",
        "/recycle",
        "/recently_deleted",
        "/recyclebin",
        "/lost+found/",
        "/files/.trash",
        "/files/trash",
        "/.trash/files/",
        # Xiaomi / HyperOS gallery recycle (hidden .OriginalName.ext)
        "/.globaltrash/",
        "/globaltrash/",
        # Vivo Gallery recently-deleted (Pictures/vivogallery/trash/.IMG_xxx.jpg)
        "/vivogallery/trash",
        "/vivogallery/Trash",
        "/com.vivo.gallery/",
    )
    if any(m in path_l for m in trash_markers):
        return True
    # Xiaomi globalTrash / Vivo vivogallery trash: ".IMG_....jpg" / ".VID_....mp4"
    if (
        "/.globaltrash/" in path_l
        or "/globaltrash/" in path_l
        or "/vivogallery/trash" in path_l
    ):
        if lower.startswith(".") and any(
            lower.endswith("." + e) for e in (IMAGE_EXTS | MEDIA_EXTS | VIDEO_EXTS)
        ):
            return True
    # Any hidden media file sitting directly in a *trash* directory
    if "/trash" in path_l and lower.startswith(".") and any(
        lower.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS)
    ):
        return True
    if allow_cache:
        cache_markers = (
            "/.thumbnails/",
            "/thumbnails/",
            "/cache/",
            "/com.miui.gallery/",
            "/com.android.gallery3d/",
            "/com.google.android.apps.photos/",
            "/com.sec.android.gallery3d/",
            "/com.oplus.gallery/",
            "/com.huawei.photos/",
            "/com.vivo.gallery/",
        )
        if any(m in path_l for m in cache_markers):
            return True
    return False


def _is_restored_sync_artifact(path: str, name: str) -> bool:
    """True for Pictures/Restored copies created by our own Recover→phone sync."""
    path_l = (path or "").lower().replace("\\", "/")
    if "/pictures/restored/" in path_l:
        return True
    return False


def _mobile_sort_epoch(item: "RecoveredFile") -> float:
    """Newest-first key; demote Restored sync leftovers so real trash floats up."""
    path = item.original_path or ""
    name = item.file_name or ""
    name_l = name.lower()
    base = float(
        item.deleted_at_epoch
        or item.modified_at_epoch
        or item.taken_at_epoch
        or 0.0
    )
    path_l = path.lower().replace("\\", "/")
    # MediaStore just-deleted (.trashed / .pending in original folder) MUST float
    # above legacy Xiaomi .globalTrash (often years-old screen recordings).
    if name_l.startswith(".trashed") or name_l.startswith(".pending"):
        if not _is_restored_sync_artifact(path, name):
            return base + (90 * 86400)
        return max(0.0, base - (30 * 86400))
    # Soft-delete PNG / today photos above older Phone Shadow backups
    if (item.extension or "").lower() == "png" and item.is_just_deleted:
        return base + (80 * 86400)
    if (item.signature or "") == "phone_shadow":
        # Keep recoverable, but do not outrank real soft-deletes
        return base + (2 * 86400)
    # Legacy OEM trash: keep chronological, do NOT invent a "recent" boost
    if "/.globaltrash/" in path_l or "/globaltrash/" in path_l:
        return base + (1 * 86400)
    if "/trashbin/" in path_l:
        return base + (60 * 86400)
    # Demote our previous Recover→Restored pushes (not the user's just-deleted clip)
    if _is_restored_sync_artifact(path, name):
        return max(0.0, base - (30 * 86400))
    return base


def _mobile_hit_is_recent(item: "RecoveredFile", days: int = MOBILE_RECENT_DELETE_DAYS) -> bool:
    cutoff = time.time() - (max(1, int(days)) * 86400)
    epoch = float(
        item.deleted_at_epoch
        or item.modified_at_epoch
        or item.taken_at_epoch
        or 0.0
    )
    return epoch >= cutoff


def _parse_trashed_filename_epoch(name: str) -> float:
    """
    Extract deletion epoch from MediaStore trash names when the middle token is
    a real timestamp (13+ digit millis).

    On Android 11+ / HyperOS the common form is:
      .trashed-<mediaStoreId>-original.ext
      .pending-<mediaStoreId>-original.ext
    where mediaStoreId is NOT unix time — never treat 10-digit IDs as epochs.
    """
    lower = (name or "").lower()
    if lower.startswith(".pending"):
        return 0.0
    m = re.match(r"^\.trashed[-_](\d{10,16})[-_].+", lower, re.IGNORECASE)
    if not m:
        return 0.0
    try:
        raw = int(m.group(1))
        # Only 13+ digit millis are plausible trash timestamps.
        if raw <= 10_000_000_000:
            return 0.0
        epoch = raw / 1000.0
        now = datetime.now().timestamp()
        if (now - 5 * 365 * 86400) <= epoch <= now + 86400:
            return epoch
        return 0.0
    except ValueError:
        return 0.0


def strip_mediastore_trash_prefix(name: str) -> str:
    """
    Restore the human filename from MediaStore / Xiaomi trash names.

      .trashed-<id>-VID_001.mp4  -> VID_001.mp4
      .pending-<id>-IMG_001.jpg  -> IMG_001.jpg
      .Screenrecorder-....mp4    -> Screenrecorder-....mp4  (globalTrash)
    """
    name = (name or "").strip()
    if not name:
        return name
    m = re.match(
        r"^\.(?:trashed|pending)[-_](\d+)[-_](.+)$",
        name,
        re.IGNORECASE,
    )
    if m:
        return m.group(2)
    # Xiaomi .globalTrash: leading-dot + original name
    if name.startswith(".") and not name.startswith(".trashed") and not name.startswith(
        ".pending"
    ):
        rest = name[1:]
        lower = rest.lower()
        if any(lower.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS | MEDIA_EXTS)):
            return rest
    return name


def undelete_mobile_mediastore_path(
    client: "AdbClient",
    serial: str,
    remote_path: str,
) -> Optional[str]:
    """
    Rename a shared-storage .trashed- / .pending- / .globalTrash file back to a
    visible gallery name in the same folder. Returns the new remote path or None.
    """
    remote_path = (remote_path or "").strip()
    if not remote_path.startswith("/"):
        return None
    parent, name = remote_path.rsplit("/", 1)
    clean = strip_mediastore_trash_prefix(name)
    if not clean or clean == name:
        return None
    parent = parent.rstrip("/")
    dest = "{}/{}".format(parent, clean)

    def _exists(path: str) -> bool:
        out = client.shell(
            serial,
            "if [ -e '{}' ]; then echo YES; fi".format(path.replace("'", "'\\''")),
            timeout=10,
        )
        return "YES" in out

    if not _exists(remote_path):
        return None
    if _exists(dest):
        base, ext = os.path.splitext(clean)
        dest = None
        for i in range(1, 50):
            cand = "{}/{}_{}{}".format(parent, base, i, ext)
            if not _exists(cand):
                dest = cand
                break
        if not dest:
            return None
    mv = client.shell(
        serial,
        "mv '{}' '{}' && echo OK".format(
            remote_path.replace("'", "'\\''"),
            dest.replace("'", "'\\''"),
        ),
        timeout=30,
    )
    if "OK" not in mv:
        _dbg("undelete mv failed: {} -> {} ({})".format(remote_path, dest, mv[:120]))
        return None
    _dbg("Undeleted on phone: {} -> {}".format(remote_path, dest))
    # Clear MediaStore trash/pending flags so the OS does not immediately
    # rename the file back to .trashed-*.
    try:
        for uri in (
            "content://media/external/file",
            "content://media/external/video/media",
            "content://media/external/images/media",
        ):
            for data_path in (dest, remote_path):
                q = client.shell(
                    serial,
                    "content query --uri {} --projection _id:_data:is_trashed:is_pending "
                    "--where \"_data='{}'\"".format(uri, data_path.replace("'", "''")),
                    timeout=20,
                )
                mid = None
                for part in q.replace(",", " ").split():
                    if part.startswith("_id="):
                        mid = part.split("=", 1)[1]
                        break
                if not mid:
                    continue
                client.shell(
                    serial,
                    "content update --uri {}/{} --bind is_trashed:i:0 --bind is_pending:i:0".format(
                        uri, mid
                    ),
                    timeout=20,
                )
                _dbg("cleared trash flags on {} id={}".format(uri, mid))
    except Exception as exc:
        _dbg("clear trash flags: {}".format(exc))
    try:
        client.shell(
            serial,
            "am broadcast -a android.intent.action.MEDIA_SCANNER_SCAN_FILE -d file://{}".format(
                dest
            ),
            timeout=15,
        )
    except Exception:
        pass
    return dest


def _mark_mediastore_trash_times(rec: "RecoveredFile", name: str, remote_mtime: float) -> None:
    """Force Just-Deleted semantics for .trashed/.pending using filesystem mtime."""
    name_l = (name or "").lower()
    is_trashed = name_l.startswith(".trashed")
    is_pending = name_l.startswith(".pending")
    if not (is_trashed or is_pending):
        return
    rec.is_just_deleted = True
    if remote_mtime and remote_mtime > 0:
        try:
            dt = datetime.fromtimestamp(remote_mtime)
            rec.modified_at = format_datetime_stamp(dt)
            rec.modified_at_epoch = remote_mtime
            rec.deleted_at = format_datetime_stamp(dt)
            rec.deleted_at_epoch = remote_mtime
        except (OSError, OverflowError, ValueError):
            pass
    name_epoch = _parse_trashed_filename_epoch(name)
    if name_epoch > 0:
        try:
            dt = datetime.fromtimestamp(name_epoch)
            apply_datetime_fields(rec, mft_changed=dt, deleted_hint=True)
            rec.deleted_at_epoch = name_epoch
            rec.deleted_at = format_datetime_stamp(dt)
        except (OSError, OverflowError, ValueError):
            pass
    if is_trashed:
        rec.event_kind = "deleted"
        tag = "Just Deleted (MediaStore trash)"
    else:
        rec.event_kind = "pending"
        tag = "Just Deleted (MediaStore pending)"
    if tag not in (rec.meta_label or ""):
        rec.meta_label = ((rec.meta_label + ", ") if rec.meta_label else "") + tag


def _adb_remote_stat(
    client: "AdbClient", serial: str, remote_path: str
) -> Tuple[int, float]:
    """Return (size_bytes, mtime_epoch) from device; (0, 0) on failure.

    Tries ``stat -c`` (modern), then ``ls -l`` parse (Android 5 toolbox).
    """
    q = remote_path.replace("'", "'\\''")
    try:
        out = client.shell(
            serial,
            "stat -c '%s %Y' '{}' 2>/dev/null".format(q),
            timeout=15,
        ).strip()
        if out and "not found" not in out.lower():
            parts = out.split()
            if len(parts) >= 2:
                return int(parts[0]), float(parts[1])
            if len(parts) == 1 and parts[0].isdigit():
                return int(parts[0]), 0.0
    except Exception:
        pass
    # Toolbox ls -l: -rw-rw---- root sdcard_r 3478436 2026-07-16 11:14 name.jpg
    try:
        out = client.shell(serial, "ls -l '{}' 2>/dev/null".format(q), timeout=15).strip()
        if not out or "no such" in out.lower() or "not found" in out.lower():
            return 0, 0.0
        # If path is a file, one line; take first non-empty
        line = out.splitlines()[0].strip()
        parts = line.split()
        size = 0
        mtime = 0.0
        for i, tok in enumerate(parts):
            if tok.isdigit() and int(tok) >= 0 and i >= 3:
                # Prefer the token before a YYYY-MM-DD date field
                if i + 1 < len(parts) and re.match(r"\d{4}-\d{2}-\d{2}", parts[i + 1]):
                    size = int(tok)
                    try:
                        date_s = parts[i + 1]
                        time_s = parts[i + 2] if i + 2 < len(parts) else "00:00"
                        dt = datetime.strptime(
                            "{} {}".format(date_s, time_s[:5]), "%Y-%m-%d %H:%M"
                        )
                        mtime = dt.timestamp()
                    except Exception:
                        mtime = 0.0
                    break
        if size <= 0:
            # Fallback: any integer that looks like a size (not link count 1/2)
            for tok in parts[3:]:
                if tok.isdigit() and int(tok) > 32:
                    size = int(tok)
                    break
        return size, mtime
    except Exception:
        pass
    # Existence-only probe — treat as size 1 so callers do not skip the path
    try:
        exists = client.shell(
            serial,
            "if [ -f '{}' ]; then echo YES; fi".format(q),
            timeout=10,
        )
        if "YES" in exists:
            return 1, time.time()
    except Exception:
        pass
    return 0, 0.0


def _pull_timeout_for_size(size_bytes: int) -> int:
    """ADB pull timeout scaled for large pending videos (e.g. 661MB)."""
    if size_bytes <= 0:
        return 120
    # Assume ~2 MB/s worst-case USB + 90s slack
    return int(max(180, min(3600, (size_bytes / (2 * 1024 * 1024)) + 90)))


def _parse_content_query_paths(text: str) -> List[str]:
    """Extract absolute _data paths from ``content query`` row output."""
    paths: List[str] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line:
            continue
        matched = False
        for key in ("_data=", " data="):
            if key not in line and not line.startswith("data="):
                # also allow leading data=
                if key.strip() == "data=" and "data=" in line:
                    pass
                else:
                    continue
            idx = line.find("_data=")
            if idx < 0:
                idx = line.find("data=")
                if idx < 0:
                    continue
                key_len = 5
            else:
                key_len = 6
            part = line[idx + key_len :]
            val = part.split(",", 1)[0].strip().strip("'\"")
            if val.startswith("/") and val not in paths and is_plausible_android_path(val):
                paths.append(val)
            matched = True
            break
        if not matched:
            for token in re.findall(r"(/storage/[^\s,]+|/sdcard/[^\s,]+)", line):
                if token not in paths and is_plausible_android_path(token):
                    paths.append(token)
    return paths


def _mediastore_trashed_paths(client: "AdbClient", serial: str) -> List[str]:
    """
    Query MediaStore for is_trashed=1 / is_pending=1 — where just-deleted
    gallery photos/videos live on Android 11+ until permanently purged.

    Tries with and without ``--user 0`` (some OEMs reject --user).
    Always includes images (png/jpg/heic) — not video-only.
    """
    found: List[str] = []
    seen: Set[str] = set()
    projections = (
        "_id:_data:date_modified:date_added:_size:is_trashed:is_pending:title",
        "_id:_data:is_trashed:is_pending:_size",
        "_id:_data:_size",
        "_id:_data",
    )
    queries = [
        ("content://media/external/images/media", "is_trashed=1"),
        ("content://media/external/images/media", "is_pending=1"),
        ("content://media/external/images/media", "is_trashed=1 OR is_pending=1"),
        ("content://media/external/images/media", "date_expires>0"),
        ("content://media/external/video/media", "is_trashed=1"),
        ("content://media/external/video/media", "is_pending=1"),
        ("content://media/external/video/media", "is_trashed=1 OR is_pending=1"),
        ("content://media/external/video/media", "date_expires>0"),
        ("content://media/external/file", "is_trashed=1"),
        ("content://media/external/file", "is_pending=1"),
        ("content://media/external/file", "media_type=1 AND is_trashed=1"),
        ("content://media/external/file", "media_type=3 AND is_trashed=1"),
        ("content://media/external/file", "media_type=1 AND is_pending=1"),
        ("content://media/external/file", "media_type=3 AND is_pending=1"),
    ]
    cmd_templates = (
        'content query --user 0 --uri {uri} --projection {proj} --where "{where}" 2>/dev/null',
        'content query --uri {uri} --projection {proj} --where "{where}" 2>/dev/null',
    )
    for uri, where in queries:
        for projection in projections:
            for tmpl in cmd_templates:
                cmd = tmpl.format(
                    uri=uri,
                    proj=projection,
                    where=where.replace('"', '\\"'),
                )
                try:
                    out = client.shell(serial, cmd, timeout=25)
                except Exception as exc:
                    _dbg("MediaStore query failed {}: {}".format(uri, exc))
                    continue
                if not out or "No result" in out or "Exception" in out or "Error while" in out:
                    continue
                for p in _parse_content_query_paths(out):
                    if is_plausible_android_path(p) and p not in seen:
                        seen.add(p)
                        found.append(p)
                if found:
                    break
            if len(found) >= 20:
                break
        if len(found) >= 80:
            break
    # Also grab recent image rows and keep only trash-looking names/paths
    for tmpl in (
        'content query --uri content://media/external/images/media '
        '--projection _id:_data:_size:is_trashed --sort "date_modified DESC" 2>/dev/null',
        'content query --user 0 --uri content://media/external/images/media '
        '--projection _id:_data:_size:is_trashed --sort "date_modified DESC" 2>/dev/null',
    ):
        try:
            out = client.shell(serial, tmpl, timeout=30)
        except Exception:
            continue
        if not out or "Exception" in out:
            continue
        for p in _parse_content_query_paths(out)[:400]:
            if not is_plausible_android_path(p) or p in seen:
                continue
            name = p.rsplit("/", 1)[-1]
            if (
                name.startswith(".trashed")
                or name.startswith(".pending")
                or _mobile_is_deleted_orphan(name, p, allow_cache=False)
            ):
                seen.add(p)
                found.append(p)
        break
    _dbg("MediaStore trashed/pending paths: {}".format(len(found)))
    return found


def enumerate_mobile_orphan_paths(
    client: "AdbClient",
    serial: str,
    *,
    limit: int = 400,
) -> List[str]:
    """
    Toolbox-safe enumeration of recoverable photo/video paths.

    Never uses ``sort|cut|head`` pipes. Works when find is missing.
    Covers: MediaStore trash, .trashed/.pending, OEM trash dirs, hidden media.
    """
    caps = probe_mobile_shell_caps(client, serial)
    oem = get_mobile_oem_profile(serial, client)
    out: List[str] = []
    seen: Set[str] = set()

    def _add(path: str) -> None:
        path = (path or "").strip()
        if not is_plausible_android_path(path) or path in seen:
            return
        name = path.rsplit("/", 1)[-1]
        low = name.lower()
        path_l = path.lower()
        is_media = any(low.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS | MEDIA_EXTS))
        is_trash = (
            low.startswith(".trashed")
            or low.startswith(".pending")
            or _mobile_is_deleted_orphan(name, path, allow_cache=False)
            or "/trash" in path_l
            or "globaltrash" in path_l
        )
        if not (is_trash or (is_media and name.startswith("."))):
            return
        seen.add(path)
        out.append(path)

    for p in _mediastore_trashed_paths(client, serial):
        _add(p)
        if len(out) >= limit:
            return out

    roots = list(MOBILE_PHOTO_HUNT_DIRS)
    roots.extend(list(mobile_camera_dirs_for_device(client, serial)))
    roots.extend(list(oem.trash_paths or [])[:30])
    sr = (caps.storage_root or "/sdcard").rstrip("/")
    roots.extend(
        [
            "{}/Pictures/Screenshots".format(sr),
            "{}/DCIM/Screenshots".format(sr),
            "{}/DCIM".format(sr),
            "{}/Pictures".format(sr),
            "{}/Download".format(sr),
            "{}/Movies".format(sr),
            "/sdcard/DCIM",
            "/sdcard/Pictures",
            "/sdcard/Download",
            "/sdcard/Movies",
            "/sdcard/DCIM/Camera",
            "/sdcard/DCIM/.globalTrash",
            "/storage/emulated/0/DCIM",
            "/storage/emulated/0/Pictures",
            "/storage/emulated/0/DCIM/Camera",
            "/storage/emulated/0/DCIM/.globalTrash",
        ]
    )
    for d in _dedupe_paths(roots):
        if len(out) >= limit:
            break
        for p in adb_list_dir(client, serial, d, files_only=True):
            _add(p)
        for p in adb_list_dir_recursive(client, serial, d, limit=150):
            _add(p)
            if len(out) >= limit:
                break

    if caps.has_find and len(out) < limit:
        cmd = (
            "find /sdcard/DCIM /sdcard/Pictures /sdcard/Download /sdcard/Movies "
            "/storage/emulated/0/DCIM /storage/emulated/0/Pictures "
            "-type f \\( -name '.trashed*' -o -name '.pending*' "
            "-o -name '.*.png' -o -name '.*.jpg' -o -name '.*.jpeg' "
            "-o -name '.*.webp' -o -name '.*.heic' -o -name '.*.mp4' \\) "
            "2>/dev/null"
        )
        for p in adb_shell_lines(client, serial, cmd, limit=limit, timeout=90):
            _add(p)
            if len(out) >= limit:
                break

    _dbg("enumerate_mobile_orphan_paths: {} path(s)".format(len(out)))
    return out[:limit]


def _path_looks_like_image(path: str) -> bool:
    name = (path or "").rsplit("/", 1)[-1].lower()
    if any(name.endswith("." + e) for e in IMAGE_EXTS):
        return True
    # .trashed-<id>-foo.png / .pending-<id>-bar.png
    if name.startswith(".trashed") or name.startswith(".pending"):
        return any(name.endswith("." + e) for e in IMAGE_EXTS)
    return False


def hunt_today_deleted_images(
    client: "AdbClient",
    serial: str,
    *,
    cache_dir: str,
    max_files: int = 120,
    prefer_png: bool = True,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
) -> List[RecoveredFile]:
    """
    Dedicated pass for photos deleted today / still in Gallery recycle.

    PNG screenshots usually live under Pictures/Screenshots — a shallow recursive
    walk of /Pictures often never reaches that folder (hit limit first). This
    function lists Screenshots and other photo dirs explicitly, then MediaStore.
    """
    os.makedirs(cache_dir, exist_ok=True)
    results: List[RecoveredFile] = []
    seen: Set[str] = set()
    caps = probe_mobile_shell_caps(client, serial)
    oem = get_mobile_oem_profile(serial, client)
    today0 = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()

    def _emit(rec: RecoveredFile) -> None:
        key = rec.original_path or rec.local_cache_path or rec.file_name
        if not key or key in seen:
            return
        seen.add(key)
        if "Just Deleted" not in (rec.meta_label or ""):
            rec.meta_label = (
                (rec.meta_label + ", ") if rec.meta_label else ""
            ) + "Just Deleted (today photo hunt)"
        rec.is_just_deleted = True
        _apply_mobile_truth_integrity(rec)
        results.append(rec)
        if found_cb:
            try:
                found_cb(rec)
            except Exception:
                pass

    def _pull(path: str) -> None:
        if len(results) >= max_files:
            return
        if not is_plausible_android_path(path) or path in seen:
            return
        if not _path_looks_like_image(path) and not _mobile_is_deleted_orphan(
            path.rsplit("/", 1)[-1], path, allow_cache=False
        ):
            # still allow trash-dir media without extension sniff
            name = path.rsplit("/", 1)[-1].lower()
            if not (
                name.startswith(".trashed")
                or name.startswith(".pending")
                or "/trash" in path.lower()
            ):
                return
        rec = _mobile_pull_candidate(
            client,
            serial,
            path,
            cache_dir,
            allow_cache=False,
            force_accept=True,
            preview_only=False,  # full-pull photos so they show Green
        )
        if not rec:
            return
        # Prefer png when requested — still keep jpg/heic
        ext = (rec.extension or "").lower()
        if prefer_png and ext and ext not in IMAGE_EXTS:
            return
        # Stamp today when mtime/delete epoch is today OR unknown (still in recycle)
        ep = float(rec.deleted_at_epoch or rec.modified_at_epoch or 0.0)
        if ep <= 0 or ep >= today0 - 3600:
            if "Today" not in (rec.meta_label or ""):
                rec.meta_label = (
                    (rec.meta_label + ", ") if rec.meta_label else ""
                ) + "Deleted today / in recycle"
        _emit(rec)

    # 1) Explicit photo/screenshot folders first (png soft-deletes land here)
    hunt_dirs = list(MOBILE_PHOTO_HUNT_DIRS)
    sr = (caps.storage_root or "/sdcard").rstrip("/")
    hunt_dirs.extend(
        [
            "{}/Pictures/Screenshots".format(sr),
            "{}/Pictures/Screenshot".format(sr),
            "{}/DCIM/Screenshots".format(sr),
            "{}/Pictures".format(sr),
            "{}/Download".format(sr),
        ]
    )
    hunt_dirs.extend(list(oem.trash_paths or [])[:40])
    hunt_dirs.extend(
        [
            "/sdcard/DCIM/.globalTrash",
            "/sdcard/Pictures/.globalTrash",
            "/sdcard/Pictures/vivogallery/trash",
            "/storage/emulated/0/Pictures/vivogallery/trash",
        ]
    )

    for d in _dedupe_paths(hunt_dirs):
        if len(results) >= max_files:
            break
        # Direct ls of this folder (catches .trashed*.png immediately)
        for p in adb_list_dir(client, serial, d, files_only=True):
            name = p.rsplit("/", 1)[-1]
            low = name.lower()
            if (
                low.endswith(".png")
                or low.endswith(".jpg")
                or low.endswith(".jpeg")
                or low.endswith(".webp")
                or low.endswith(".heic")
                or low.startswith(".trashed")
                or low.startswith(".pending")
                or _mobile_is_deleted_orphan(name, p, allow_cache=False)
            ):
                _pull(p)
        # One-level children (Screenshots subfolders etc.)
        try:
            listing = client.shell(
                serial, "ls -l '{}' 2>/dev/null".format(d.replace("'", "'\\''")), timeout=20
            )
        except Exception:
            listing = ""
        for ln in (listing or "").splitlines():
            parts = ln.split()
            if not parts or not parts[0].startswith("d"):
                continue
            sub = parts[-1]
            if not sub or sub in (".", ".."):
                continue
            sub_path = "{}/{}".format(d.rstrip("/"), sub)
            for p in adb_list_dir(client, serial, sub_path, files_only=True):
                name = p.rsplit("/", 1)[-1].lower()
                if (
                    name.endswith(".png")
                    or name.startswith(".trashed")
                    or name.startswith(".pending")
                    or any(name.endswith("." + e) for e in IMAGE_EXTS)
                ):
                    if name.startswith(".trashed") or name.startswith(".pending") or "/trash" in p.lower():
                        _pull(p)
                    elif name.endswith(".png") and name.startswith("."):
                        _pull(p)

    # 2) MediaStore images (is_trashed) — all image MIME including png
    for p in _mediastore_trashed_paths(client, serial):
        if _path_looks_like_image(p) or p.lower().endswith(".png"):
            _pull(p)
        elif _mobile_is_deleted_orphan(p.rsplit("/", 1)[-1], p, allow_cache=False):
            _pull(p)

    # 3) Targeted find for png trash names (no sort/cut)
    if caps.has_find:
        cmd = (
            "find /sdcard/Pictures /sdcard/DCIM /sdcard/Download "
            "/storage/emulated/0/Pictures /storage/emulated/0/DCIM "
            "/storage/emulated/0/Download "
            "-type f \\( "
            "-name '.trashed*.png' -o -name '.pending*.png' "
            "-o -name '.trashed*.PNG' -o -name '.pending*.PNG' "
            "-o -name '.trashed*.jpg' -o -name '.pending*.jpg' "
            "-o -name '.trashed*.jpeg' -o -name '.pending*.jpeg' "
            "-o -name '.*.png' -o -name '.*.PNG' "
            "\\) 2>/dev/null"
        )
        for p in adb_shell_lines(client, serial, cmd, limit=300, timeout=90):
            _pull(p)

    # Prefer png rows first in the returned list
    results.sort(
        key=lambda r: (
            1 if (r.extension or "").lower() == "png" else 0,
            float(r.deleted_at_epoch or r.modified_at_epoch or 0.0),
        ),
        reverse=True,
    )
    _dbg("hunt_today_deleted_images: {} hit(s)".format(len(results)))
    return results[:max_files]


def _promote_cache_hit(item: RecoveredFile) -> RecoveredFile:
    """Treat trash/cache hits as deleted; integrity is capped honestly for previews."""
    item.is_just_deleted = True
    item.event_kind = item.event_kind or "deleted"
    if item.signature in ("", "unknown", None):
        # Only stamp media_cache when this really came from a cache path
        path_l = (item.original_path or "").lower()
        if any(
            m in path_l
            for m in ("/cache/", "/.thumbnails/", "/thumbnails/", "imgcache", "gallery_disk_cache")
        ):
            item.signature = "media_cache"
        else:
            item.signature = "mobile_trash"
    epoch = _parse_trashed_filename_epoch(item.file_name or "")
    if epoch > 0:
        try:
            dt = datetime.fromtimestamp(epoch)
            apply_datetime_fields(item, mft_changed=dt, deleted_hint=True)
            item.deleted_at_epoch = epoch
            item.deleted_at = format_datetime_stamp(dt)
        except (OSError, OverflowError, ValueError):
            pass
        item.is_just_deleted = True
        if "Just Deleted" not in (item.meta_label or ""):
            item.meta_label = ((item.meta_label + ", ") if item.meta_label else "") + "Just Deleted"
    return _apply_mobile_truth_integrity(item)


def list_adb_devices(client: Optional[AdbClient] = None) -> List[AdbDevice]:
    """Convenience wrapper: list connected/authorized Android devices using a fresh (or given) AdbClient."""
    client = client or AdbClient()
    if not client.available():
        try:
            client.adb_path = ensure_local_adb()
        except Exception:
            return []
    return client.list_devices()


def refresh_adb_devices_robust(
    *,
    restart_server: bool = False,
) -> List[AdbDevice]:
    """
    List ADB devices; optionally restart the daemon first.
    When the list is empty, always try one restart + relist (USB race on Windows).
    """
    client = AdbClient()
    if not client.available():
        try:
            client.adb_path = ensure_local_adb()
        except Exception:
            return []
    if restart_server:
        client.restart_server()
    devices = client.list_devices()
    if not devices:
        client.restart_server()
        devices = client.list_devices()
    return devices


QUICK_PREVIEW_BYTES = 2 * 1024 * 1024  # sniff / list without full multi-GB pulls
QUICK_FULL_PULL_MAX = 24 * 1024 * 1024  # still pull small media fully during scan
QUICK_FULL_PULL_IMAGE_MAX = 48 * 1024 * 1024  # camera photos — avoid gray-bottom stubs


def _mobile_pull_candidate(
    client: "AdbClient",
    serial: str,
    remote_path: str,
    cache_dir: str,
    allow_cache: bool,
    force_accept: bool = False,
    preview_only: bool = False,
) -> Optional[RecoveredFile]:
    remote_path = (remote_path or "").strip()
    if not is_plausible_android_path(remote_path):
        _dbg("skip shell-noise / invalid path: {!r}".format(remote_path[:160]))
        return None
    name = remote_path.rsplit("/", 1)[-1]
    path_l = (remote_path or "").lower().replace("\\", "/")
    if not force_accept and not _mobile_is_deleted_orphan(
        name, remote_path, allow_cache=allow_cache
    ):
        return None

    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    # Soft-delete names: .trashed-<id>-original.png  /  .pending-<id>-x.jpg
    if name.startswith(".trashed") or name.startswith(".pending"):
        m = re.search(
            r"\.(png|jpe?g|webp|heic|gif|bmp|mp4|mov|mkv|pdf|txt)$",
            name,
            re.IGNORECASE,
        )
        if m:
            ext = m.group(1).lower()
            if ext == "jpeg":
                ext = "jpg"
        else:
            parts = re.split(r"[-_]", name, maxsplit=2)
            if len(parts) >= 3 and "." in parts[-1]:
                ext = parts[-1].rsplit(".", 1)[-1].lower()
    elif name.startswith(".trashed-") or name.startswith(".trashed_") or name.startswith(".pending-"):
        parts = re.split(r"[-_]", name, maxsplit=2)
        if len(parts) >= 3 and "." in parts[-1]:
            ext = parts[-1].rsplit(".", 1)[-1].lower()
        elif "." in name:
            ext = name.rsplit(".", 1)[-1].lower()

    is_video = ext in VIDEO_EXTS or ext in ("mp4", "mov", "mkv", "avi", "webm", "3gp")
    is_image = ext in IMAGE_EXTS or ext in ("jpg", "jpeg", "png", "webp", "heic", "gif", "bmp")
    remote_size, remote_mtime = _adb_remote_stat(client, serial, remote_path)
    # Photos: always full-pull up to 48MB so preview is not a gray-bottom stub.
    if is_image and remote_size > 0 and remote_size <= QUICK_FULL_PULL_IMAGE_MAX:
        use_preview = False
    else:
        use_preview = preview_only or (remote_size > QUICK_FULL_PULL_MAX)
    pull_timeout = 45 if use_preview else _pull_timeout_for_size(remote_size)

    rec = RecoveredFile(
        file_name=name,
        extension=ext,
        source_kind="mobile",
        original_path=remote_path,
        device_id=serial,
        is_just_deleted=True,
        size_bytes=remote_size,
        signature="mobile_video_orphan" if is_video else (
            "media_cache" if allow_cache else "mobile_trash"
        ),
    )
    safe_local = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name) or "mobile_deleted"
    local_path = os.path.join(cache_dir, "fallback", safe_local)
    try:
        _dbg(
            "ADB {} (timeout={}s, size={}): {}".format(
                "preview" if use_preview else "pull", pull_timeout, remote_size, remote_path
            )
        )
        got_bytes = False
        # When size unknown (no stat), still try a small dd sample then full pull
        if use_preview or remote_size <= 0:
            head = client.exec_out_binary(
                serial,
                "dd if='{}' bs=4096 count={} 2>/dev/null".format(
                    remote_path.replace("'", "'\\''"),
                    max(1, QUICK_PREVIEW_BYTES // 4096),
                ),
                timeout=pull_timeout,
            )
            if head and len(head) >= 64:
                os.makedirs(os.path.dirname(local_path) or ".", exist_ok=True)
                with open(local_path, "wb") as fh:
                    fh.write(head)
                rec.local_cache_path = local_path
                if remote_size > 0:
                    rec.size_bytes = remote_size
                else:
                    rec.size_bytes = len(head)
                rec.checksum = hashlib.sha256(head[: min(len(head), 1 << 20)]).hexdigest()
                sniff_ext, sniff_mime = sniff_payload_type(head)
                rec.mime_type = sniff_mime
                if sniff_ext != "bin" and (not rec.extension or rec.extension not in MEDIA_EXTS):
                    rec.extension = sniff_ext
                apply_sniff_to_item(rec)
                if remote_size > len(head):
                    if "Scan sample" not in (rec.meta_label or "") and "Preview (full on Recover)" not in (rec.meta_label or ""):
                        rec.meta_label = (
                            (rec.meta_label + ", ") if rec.meta_label else ""
                        ) + "Scan sample (full on Recover)"
                if remote_size > 0 and remote_size <= SCAN_PRECACHE_MAX_BYTES and len(head) >= remote_size:
                    _maybe_store_cached_data(rec, head[:remote_size], limit=SCAN_PRECACHE_MAX_BYTES)
                got_bytes = True
        if not got_bytes and client.pull(serial, remote_path, local_path, timeout=pull_timeout):
            rec.local_cache_path = local_path
            rec.size_bytes = os.path.getsize(local_path)
            with open(local_path, "rb") as fh:
                head = fh.read(1 << 20)
            rec.checksum = hashlib.sha256(head).hexdigest()
            sniff_ext, sniff_mime = sniff_payload_type(head)
            rec.mime_type = sniff_mime
            if sniff_ext != "bin" and (not rec.extension or rec.extension not in MEDIA_EXTS):
                rec.extension = sniff_ext
            if (
                allow_cache
                and sniff_ext == "bin"
                and rec.extension not in MEDIA_EXTS
                and not name.startswith(".trashed")
                and not name.startswith(".pending")
            ):
                if rec.size_bytes < 64:
                    return None
            if rec.size_bytes > 0 and rec.size_bytes <= SCAN_PRECACHE_MAX_BYTES:
                _maybe_store_cached_data(
                    rec,
                    _safe_read_file_bytes(local_path, max_bytes=SCAN_PRECACHE_MAX_BYTES + 1),
                    limit=SCAN_PRECACHE_MAX_BYTES,
                )
            apply_sniff_to_item(rec)
            got_bytes = True
            # Mark truncated camera photos honestly (missing JPEG EOI / PNG IEND)
            if is_image and rec.local_cache_path and os.path.isfile(rec.local_cache_path):
                try:
                    blob = _safe_read_file_bytes(
                        rec.local_cache_path, max_bytes=PREVIEW_CACHE_MAX_BYTES + 1
                    )
                    if int(rec.size_bytes or 0) <= PREVIEW_CACHE_MAX_BYTES:
                        blob = _safe_read_file_bytes(rec.local_cache_path)
                    if blob and not image_payload_complete(blob, rec.extension):
                        if "Incomplete photo" not in (rec.meta_label or ""):
                            rec.meta_label = (
                                (rec.meta_label + ", ") if rec.meta_label else ""
                            ) + "Incomplete photo (truncated)"
                except Exception:
                    pass

        if got_bytes:
            name_epoch = _parse_trashed_filename_epoch(name)
            remote_dt = None
            if remote_mtime and remote_mtime > 0:
                try:
                    remote_dt = datetime.fromtimestamp(remote_mtime)
                except (OSError, OverflowError, ValueError):
                    remote_dt = None

            if name.startswith(".trashed") or name.startswith(".pending"):
                _mark_mediastore_trash_times(rec, name, remote_mtime)
            elif rec.taken_at_epoch and rec.taken_at_epoch > 0:
                rec.event_kind = "taken"
            elif name_epoch > 0:
                try:
                    dt = datetime.fromtimestamp(name_epoch)
                    apply_datetime_fields(rec, mft_changed=dt, deleted_hint=True)
                    rec.deleted_at_epoch = name_epoch
                    rec.deleted_at = format_datetime_stamp(dt)
                    rec.event_kind = "deleted"
                except (OSError, OverflowError, ValueError):
                    pass
            elif remote_dt is not None:
                rec.modified_at = format_datetime_stamp(remote_dt)
                rec.modified_at_epoch = remote_mtime
                if not rec.taken_at:
                    rec.event_kind = "modified"
                    if "Cached" not in (rec.meta_label or ""):
                        rec.meta_label = (
                            (rec.meta_label + ", ") if rec.meta_label else ""
                        ) + "Cached copy"
            if "/.globaltrash/" in path_l or "/globaltrash/" in path_l:
                rec.event_kind = rec.event_kind or "deleted"
                tag_oem_gallery_trash(
                    rec,
                    get_mobile_oem_profile(serial, client),
                    suffix="legacy — often old",
                )
            elif is_video and name.startswith(".") and not (
                name.startswith(".trashed") or name.startswith(".pending")
            ):
                if "Recent Hidden Video" not in (rec.meta_label or ""):
                    rec.meta_label = (
                        (rec.meta_label + ", ") if rec.meta_label else ""
                    ) + "Recent Hidden Video"
            return _promote_cache_hit(rec)
        _dbg("ADB pull DENIED/failed: {}".format(remote_path))
    except Exception as exc:
        _dbg("ADB access denied for {}: {}".format(remote_path, exc))
    # Never invent 0-byte Unrecoverable rows from shell noise or missing paths
    if remote_size <= 0:
        return None
    if remote_size > 0:
        rec.size_bytes = remote_size
    if name.startswith(".trashed") or name.startswith(".pending"):
        _mark_mediastore_trash_times(rec, name, remote_mtime)
    elif remote_mtime > 0 and not rec.deleted_at_epoch:
        try:
            dt = datetime.fromtimestamp(remote_mtime)
            rec.modified_at = format_datetime_stamp(dt)
            rec.modified_at_epoch = remote_mtime
            rec.event_kind = "modified"
        except (OSError, OverflowError, ValueError):
            pass
        name_epoch = _parse_trashed_filename_epoch(name)
        if name_epoch > 0:
            try:
                dt = datetime.fromtimestamp(name_epoch)
                rec.deleted_at = format_datetime_stamp(dt)
                rec.deleted_at_epoch = name_epoch
                rec.event_kind = "deleted"
            except (OSError, OverflowError, ValueError):
                pass
    rec.integrity = INTEGRITY_PARTIAL
    rec.integrity_label = INTEGRITY_LABELS[INTEGRITY_PARTIAL]
    rec.integrity_score = 50
    rec.integrity_reason = (
        "Orphan path located but ADB preview/pull failed — still listed for Recover retry."
    )
    return _promote_cache_hit(rec)


def scan_mobile(
    serial: str,
    client: Optional[AdbClient] = None,
    deep: bool = False,
    cache_dir: Optional[str] = None,
    max_files: int = 1500,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    force_fallback: bool = False,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
) -> List[RecoveredFile]:
    """
    Mobile QUICK recovery — fast MediaStore / .trashed / .pending index.

    Large videos are listed via a 2MB preview during scan; full bytes are
    pulled only when the user clicks Recover (avoids multi-minute stalls).
    """
    del deep
    client = client or AdbClient()
    if not client.available():
        _dbg("adb is not available; cannot scan mobile device.")
        return []

    cache_dir = cache_dir or os.path.join(tempfile.gettempdir(), "wise_data_mobile_cache", serial)
    os.makedirs(cache_dir, exist_ok=True)
    results: List[RecoveredFile] = []
    seen_paths: set = set()
    # Dedup near-identical Restored copies: name stem without _1/_2 suffix + size
    seen_keys: set = set()
    phases = 5
    phase = 0
    # Raise early so _ingest / later passes share one cap (not the low default 200)
    limit = max(800, int(max_files or 800))

    def _phase(done_frac: float, label: str) -> None:
        if progress_cb:
            # Map phases into 5..95 so UI does not look stuck at 3/5000
            pct_units = int(5 + (phase + done_frac) / phases * 90)
            progress_cb(pct_units, 100)

    def _dedup_key(path: str, size: int) -> str:
        name = path.rsplit("/", 1)[-1]
        stem = re.sub(r"_\d+(\.[^.]+)$", r"\1", name)
        return "{}:{}".format(stem.lower(), size)

    def _ingest(remote_path: str, allow_cache: bool, force_accept: bool = False) -> None:
        nonlocal results
        if len(results) >= limit:
            return
        remote_path = (remote_path or "").strip()
        if not remote_path or remote_path in seen_paths:
            return
        if not is_plausible_android_path(remote_path):
            return
        seen_paths.add(remote_path)
        rec = _mobile_pull_candidate(
            client,
            serial,
            remote_path,
            cache_dir,
            allow_cache=allow_cache,
            force_accept=force_accept,
            preview_only=True,
        )
        if not rec:
            return
        key = _dedup_key(remote_path, int(rec.size_bytes or 0))
        if key in seen_keys:
            return
        seen_keys.add(key)
        results.append(rec)
        if found_cb:
            try:
                found_cb(rec)
            except Exception:
                pass
        _phase(min(0.99, len(results) / max(1, limit)), "found")

    def _run_find(label: str, cmd: str, allow_cache: bool) -> None:
        _dbg("Looking into (ADB find): {} | cmd={!r}".format(label, cmd[:180]))
        for remote_path in adb_shell_lines(client, serial, cmd, limit=400, timeout=60):
            if is_plausible_android_path(remote_path):
                _ingest(remote_path, allow_cache, force_accept=not allow_cache)

    def _list_newest(root_expr: str, match_expr: str, list_n: int) -> List[str]:
        return _shell_paths_mtime_sorted(
            client,
            serial,
            root_expr,
            match_expr=match_expr,
            limit=list_n,
            prefer_printf=caps.find_printf if caps else None,
        )

    # Fresh shell probe — detect missing cut/head/sort before find pipelines run
    shell_caps = probe_mobile_shell_caps(client, serial, force=True)
    # Modern capability probing runs many commands (~9s on Android 5) and none
    # of its results are used by the legacy fast path.
    caps = (
        None
        if shell_caps.legacy
        else probe_mobile_capabilities(client, serial)
    )

    # Pass -4 — BEFORE orphan scan: vault live media twice (catch just-shot PNG/JPG)
    phase = 0
    _phase(0.0, "protect-camera")
    try:
        for round_i in range(2):
            prot = protect_live_camera_now(
                serial,
                client=client,
                max_files=160 if round_i == 0 else 80,
                max_bytes_each=2 * 1024 * 1024 * 1024,
            )
            _dbg(
                "QUICK pre-scan protect round{}: seen={} vaulted={} shadowed={}".format(
                    round_i + 1,
                    prot.get("seen"),
                    prot.get("vaulted"),
                    prot.get("shadowed"),
                )
            )
            if int(prot.get("vaulted") or 0) == 0 and int(prot.get("shadowed") or 0) == 0:
                break
    except Exception as exc:
        _dbg("QUICK pre-scan camera protect: {}".format(exc))

    # One live-name snapshot shared by Vault and Shadow orphan checks.
    try:
        live_names = _collect_live_media_basenames(client, serial)
    except Exception as exc:
        _dbg("QUICK live-name snapshot: {}".format(exc))
        live_names = set()

    # Pass -3 — Hot Vault disk orphans for THIS USB serial (1–10 min deletes land here)
    phase = 0
    _phase(0.0, "hot-vault")
    try:
        for rec in scan_hot_vault_disk_orphans(
            serial,
            client=client,
            max_files=min(limit, 1200),
            minutes=max(MOBILE_JUST_DELETED_MINUTES, 30 * 24 * 60),
            found_cb=found_cb,
            live_names=live_names,
        ):
            key = rec.original_path or rec.local_cache_path or rec.file_name
            if not key or key in seen_paths:
                continue
            seen_paths.add(key)
            dk = _dedup_key(rec.file_name or "", int(rec.size_bytes or 0))
            if dk in seen_keys:
                continue
            seen_keys.add(dk)
            results.append(rec)
            _phase(min(0.99, len(results) / max(1, limit)), "hot-vault")
    except Exception as exc:
        _dbg("QUICK hot-vault disk: {}".format(exc))

    # Pass -2 — Phone Shadow orphans (original gone)
    # On legacy Android 5, skip live shadow sync during scan (auto-protect already
    # does it). Sync here blocks for minutes and leaves the UI with a partial list.
    phase = 0
    _phase(0.0, "phone-shadow")
    if not shell_caps.legacy:
        try:
            n = sync_phone_shadow_once(
                serial, client=client, minutes=max(180, MOBILE_JUST_DELETED_MINUTES), max_files=80
            )
            _dbg("QUICK phone shadow synced {}".format(n))
        except Exception as exc:
            _dbg("QUICK phone shadow sync: {}".format(exc))
    try:
        for rec in scan_phone_shadow_orphans(
            serial,
            client=client,
            cache_dir=os.path.join(cache_dir, "phone_shadow"),
            max_files=min(limit, 900),
            found_cb=found_cb,
            orphans_only=True,
            live_names=live_names,
        ):
            key = rec.original_path or rec.local_cache_path or rec.file_name
            if not key or key in seen_paths:
                continue
            seen_paths.add(key)
            dk = _dedup_key(rec.file_name or "", int(rec.size_bytes or 0))
            if dk in seen_keys:
                continue
            seen_keys.add(dk)
            results.append(rec)
            _phase(min(0.99, len(results) / max(1, limit)), "phone-shadow")
    except Exception as exc:
        _dbg("QUICK phone shadow orphans: {}".format(exc))

    # Legacy Android 5/toolbox: Hot Vault + Phone Shadow already hold recoverable
    # deletes. find|sort|cut / MediaStore pipelines hang or return nothing — finish
    # after a short ls trash walk so the UI gets the FULL vault/shadow set.
    if shell_caps.legacy or not shell_caps.has_find or not shell_caps.can_pipe_sort_cut:
        _dbg(
            "Legacy fast-complete after vault/shadow: {} hit(s) find={} sort={} cut={}".format(
                len(results),
                shell_caps.has_find,
                shell_caps.has_sort,
                shell_caps.has_cut,
            )
        )
        try:
            walk_dirs = list(mobile_camera_dirs_for_device(client, serial))
            # Avoid the full OEM/package probe (~10s on Android 5). These
            # static paths include Vivo plus common legacy trash locations.
            walk_dirs.extend(list(MOBILE_TRASH_ONLY_PATHS)[:25])
            walk_dirs.extend(
                [
                    "{}/DCIM".format(shell_caps.storage_root.rstrip("/")),
                    "{}/Pictures".format(shell_caps.storage_root.rstrip("/")),
                    "{}/Download".format(shell_caps.storage_root.rstrip("/")),
                    "{}/{}".format(shell_caps.storage_root.rstrip("/"), _MOBILE_FOLDER_CAMERA),
                    "/sdcard/DCIM",
                    "/sdcard/Pictures",
                    "/sdcard/Download",
                    "/sdcard/DCIM/.globalTrash",
                    "/mnt/shell/emulated/0/DCIM",
                    "/mnt/shell/emulated/0/Pictures",
                    "/mnt/shell/emulated/0/{}".format(_MOBILE_FOLDER_CAMERA),
                    "/mnt/shell/emulated/0/Pictures/vivogallery/trash",
                    "/sdcard/Pictures/vivogallery/trash",
                ]
            )
            for p in adb_list_dirs_batch(
                client, serial, walk_dirs, files_only=True
            ):
                name = p.rsplit("/", 1)[-1]
                low = name.lower()
                if (
                    low.startswith(".trashed")
                    or low.startswith(".pending")
                    or _mobile_is_deleted_orphan(name, p, allow_cache=False)
                ):
                    _ingest(p, allow_cache=False, force_accept=True)
        except Exception as exc:
            _dbg("legacy camera/trash walk: {}".format(exc))
        for rec in results:
            if _is_restored_sync_artifact(rec.original_path or "", rec.file_name or ""):
                if "Previous Recover Sync" not in (rec.meta_label or ""):
                    rec.meta_label = (
                        (rec.meta_label + ", ") if rec.meta_label else ""
                    ) + "Previous Recover Sync (not a new delete)"
            _apply_mobile_truth_integrity(rec)
        results.sort(key=_mobile_sort_epoch, reverse=True)
        if progress_cb:
            progress_cb(100, 100)
        results = filter_mobile_hits_for_usb_serial(results, serial, drop_cache=True)
        _dbg(
            "Mobile QUICK legacy total: {} orphan(s) | caps={}".format(
                len(results), caps.summary() if caps else "?"
            )
        )
        return results

    # Pass -1 — TODAY deleted photos (all image types, not PNG-only)
    phase = 0
    _phase(0.0, "today-png")
    try:
        for rec in hunt_today_deleted_images(
            client,
            serial,
            cache_dir=os.path.join(cache_dir, "today_png"),
            max_files=min(limit, 400),
            prefer_png=False,
            found_cb=found_cb,
        ):
            key = rec.original_path or rec.local_cache_path or rec.file_name
            if not key or key in seen_paths:
                continue
            seen_paths.add(key)
            dk = _dedup_key(rec.original_path or "", int(rec.size_bytes or 0))
            if dk in seen_keys:
                continue
            seen_keys.add(dk)
            results.append(rec)
            _phase(min(0.99, len(results) / max(1, limit)), "today-png")
    except Exception as exc:
        _dbg("today png hunt: {}".format(exc))

    # Pass -1b — toolbox-safe orphan enumeration (png/jpg/mp4 + MediaStore trash)
    _phase(0.1, "enumerate")
    try:
        for p in enumerate_mobile_orphan_paths(client, serial, limit=max(400, limit)):
            name = p.rsplit("/", 1)[-1]
            if _is_restored_sync_artifact(p, name):
                continue
            _ingest(p, allow_cache=False, force_accept=True)
    except Exception as exc:
        _dbg("enumerate orphans: {}".format(exc))

    # Intentionally NO PC scan-cache mine here — shared WiseDataScanCache mixes
    # other USB phones' PNG/JPG pulls. Recoverables come from this serial's
    # Hot Vault + Phone Shadow only.

    # Pass 0 — JUST-DELETED: .trashed / .pending in Camera & media roots
    # Do NOT use -mtime here: soft-delete keeps the photo's taken-date mtime.
    _phase(0.2, "just-deleted")

    # Legacy / broken-toolbox phones: never rely on find|sort|cut — walk with ls
    if shell_caps.legacy or not shell_caps.has_find or not shell_caps.can_pipe_sort_cut:
        _dbg(
            "Legacy/safe mobile list: find={} sort={} cut={} head={}".format(
                shell_caps.has_find,
                shell_caps.has_sort,
                shell_caps.has_cut,
                shell_caps.has_head,
            )
        )
        try:
            oem = get_mobile_oem_profile(serial, client)
            walk_dirs = list(mobile_camera_dirs_for_device(client, serial))
            walk_dirs.extend(list(oem.trash_paths or [])[:25])
            walk_dirs.extend(
                [
                    "{}/DCIM".format(shell_caps.storage_root.rstrip("/")),
                    "{}/Pictures".format(shell_caps.storage_root.rstrip("/")),
                    "{}/Download".format(shell_caps.storage_root.rstrip("/")),
                    "/sdcard/DCIM",
                    "/sdcard/Pictures",
                    "/sdcard/Download",
                    "/sdcard/DCIM/.globalTrash",
                    "/storage/emulated/0/DCIM",
                    "/storage/emulated/0/Pictures",
                ]
            )
            seen_walk: Set[str] = set()
            for d in walk_dirs:
                if not d or d in seen_walk:
                    continue
                seen_walk.add(d)
                for p in adb_list_dir(client, serial, d, files_only=True):
                    name = p.rsplit("/", 1)[-1]
                    low = name.lower()
                    if (
                        low.startswith(".trashed")
                        or low.startswith(".pending")
                        or _mobile_is_deleted_orphan(name, p, allow_cache=False)
                    ):
                        _ingest(p, allow_cache=False, force_accept=True)
                for p in adb_list_dir_recursive(client, serial, d, limit=120):
                    name = p.rsplit("/", 1)[-1]
                    low = name.lower()
                    if low.startswith(".trashed") or low.startswith(".pending"):
                        _ingest(p, allow_cache=False, force_accept=True)
                    elif any(low.endswith("." + e) for e in IMAGE_EXTS) and (
                        "/trash" in p.lower() or "/globaltrash" in p.lower()
                    ):
                        _ingest(p, allow_cache=False, force_accept=True)
        except Exception as exc:
            _dbg("legacy camera/trash walk: {}".format(exc))

    for root_expr, match_expr, list_n in (
        (
            "/sdcard/DCIM/Camera /sdcard/DCIM/Screenrecorder /sdcard/DCIM/ScreenRecorder "
            "/sdcard/Movies /sdcard/DCIM /sdcard/Pictures /sdcard/Download "
            "/storage/emulated/0/DCIM/Camera /storage/emulated/0/DCIM "
            "/storage/emulated/0/Pictures /storage/emulated/0/Movies "
            "/storage/emulated/999/DCIM/Camera /storage/emulated/999/Pictures",
            "\\( -name '.pending*' -o -name '.trashed*' \\)",
            400,
        ),
        (
            "/sdcard/DCIM /sdcard/Pictures /sdcard/Movies /sdcard/Download "
            "/storage/emulated/0/DCIM /storage/emulated/0/Pictures "
            "/storage/emulated/999/DCIM /storage/emulated/999/Pictures",
            "\\( -name '.pending*' -o -name '.trashed*' \\)",
            300,
        ),
    ):
        for p in _list_newest(root_expr, match_expr, list_n):
            name = p.rsplit("/", 1)[-1]
            if name.startswith(".trashed") or name.startswith(".pending"):
                if _is_restored_sync_artifact(p, name):
                    continue  # Restored scanned last
                _ingest(p, allow_cache=False, force_accept=True)

    # Pass 1 — MediaStore is_trashed / is_pending (may be empty on HyperOS shell)
    phase = 1
    _phase(0.0, "mediastore")
    before_ms = len(results)
    for remote_path in _mediastore_trashed_paths(client, serial):
        _ingest(remote_path, allow_cache=False, force_accept=True)
    for rec in results[before_ms:]:
        if "Just Deleted" not in (rec.meta_label or "") and "MediaStore" not in (rec.meta_label or ""):
            rec.meta_label = (
                (rec.meta_label + ", ") if rec.meta_label else ""
            ) + "Just Deleted (MediaStore)"
        _apply_mobile_truth_integrity(rec)

    # Pass 2 — Xiaomi legacy .globalTrash (often years-old; still recoverable)
    phase = 2
    _phase(0.0, "globalTrash")
    for gpath in (
        "/sdcard/DCIM/.globalTrash",
        "/storage/emulated/0/DCIM/.globalTrash",
        "/storage/emulated/999/DCIM/.globalTrash",
        "/sdcard/Pictures/.globalTrash",
    ):
        if len(results) >= limit:
            break
        for remote_path in _list_newest("'{}'".format(gpath), "", 240):
            _ingest(remote_path, allow_cache=False, force_accept=True)

    # Pass 3 — other known trash folders
    phase = 3
    _phase(0.0, "trash-dirs")
    for gpath in MOBILE_TRASH_ONLY_PATHS:
        if len(results) >= limit:
            break
        if "globaltrash" in gpath.lower():
            continue  # already scanned
        if "android/data" in gpath.lower() and caps and not caps.android_data_readable:
            continue
        for remote_path in _list_newest("'{}'".format(gpath), "", 80):
            _ingest(remote_path, allow_cache=False, force_accept=True)

    # Pass 4 — Restored folder LAST (often filled by our own Recover→phone sync)
    phase = 4
    _phase(0.0, "restored")
    if len(results) < limit:
        for cmd in (
            "ls -1 /sdcard/Pictures/Restored/.pending* 2>/dev/null",
            "ls -1 /sdcard/Pictures/Restored/.trashed* 2>/dev/null",
            "find /sdcard/Pictures/Restored -type f "
            "\\( -name '.pending*' -o -name '.trashed*' \\) 2>/dev/null | head -n 40",
        ):
            try:
                out = client.shell(serial, cmd, timeout=30)
            except Exception:
                continue
            for ln in out.splitlines():
                p = ln.strip()
                if not p:
                    continue
                if not p.startswith("/"):
                    p = "/sdcard/Pictures/Restored/{}".format(p)
                _ingest(p, allow_cache=False, force_accept=True)

    # Pass 5 — cache fallback when there is no recent real hit. On Xiaomi, a
    # permanently deleted video may leave only a recent gallery preview/cache.
    phase = 4  # reuse last progress band
    _phase(0.5, "cache")
    real_hits = [
        r
        for r in results
        if not _is_restored_sync_artifact(r.original_path or "", r.file_name or "")
    ]
    recent_real_hits = [r for r in real_hits if _mobile_hit_is_recent(r)]
    if ((not recent_real_hits) or force_fallback) and (
        not caps or caps.android_data_readable
    ):
        for cpath in MOBILE_GALLERY_DISK_CACHE_PATHS + (
            "/sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/full_size",
            "/sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/micro_size",
            "/sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/tiny_size",
        ) + MOBILE_MEDIA_CACHE_PATHS[:8]:
            if len(results) >= limit:
                break
            for remote_path in _list_newest(
                "'{}'".format(cpath),
                "-mtime -{} -size +64c".format(MOBILE_RECENT_DELETE_DAYS),
                60,
            ):
                _ingest(remote_path, allow_cache=True, force_accept=False)

    # Tag Restored sync leftovers so the UI does not look like "just deleted"
    for rec in results:
        if _is_restored_sync_artifact(rec.original_path or "", rec.file_name or ""):
            if "Previous Recover Sync" not in (rec.meta_label or ""):
                rec.meta_label = (
                    (rec.meta_label + ", ") if rec.meta_label else ""
                ) + "Previous Recover Sync (not a new delete)"
        _apply_mobile_truth_integrity(rec)

    # Empty rescue OR always dig remnants when no *today* PNG/soft-delete hit —
    # older Phone Shadow JPGs must not stop remnant/imgcache digs.
    today0 = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0).timestamp()

    def _is_today_real_hit(r: RecoveredFile) -> bool:
        name = (r.file_name or "").lower()
        path = (r.original_path or "").lower()
        if name.startswith(".trashed") or name.startswith(".pending"):
            return True
        if "/trash" in path or "globaltrash" in path:
            return True
        sig = (r.signature or "").lower()
        if sig in ("hot_vault", "phone_shadow") and r.is_just_deleted:
            return True
        if (r.extension or "").lower() == "png":
            ep = float(r.deleted_at_epoch or r.modified_at_epoch or r.taken_at_epoch or 0)
            return ep >= today0 - 3600
        ep = float(r.deleted_at_epoch or 0)
        return bool(r.is_just_deleted and ep >= today0)

    has_today = any(_is_today_real_hit(r) for r in results)
    if len(results) == 0 or not has_today:
        _dbg(
            "QUICK remnant dig — results={} today_hit={}".format(len(results), has_today)
        )
        try:
            for p in enumerate_mobile_orphan_paths(client, serial, limit=300):
                _ingest(p, allow_cache=False, force_accept=True)
        except Exception as exc:
            _dbg("rescue enumerate: {}".format(exc))
        try:
            seen_keys_r: Set[str] = {
                (r.original_path or r.local_cache_path or r.file_name) for r in results
            }
            for r in dig_mobile_nobackup_remnants(
                serial,
                client=client,
                cache_dir=os.path.join(cache_dir, "rescue_nobackup"),
                minutes=MOBILE_RECENT_DELETE_DAYS * 24 * 60,
                days=MOBILE_RECENT_DELETE_DAYS,
                max_files=max(40, limit - len(results)),
                found_cb=found_cb,
                seen=seen_keys_r,
            ):
                key = r.original_path or r.local_cache_path or r.file_name
                if key in seen_keys_r:
                    continue
                seen_keys_r.add(key)
                results.append(r)
        except Exception as exc:
            _dbg("rescue nobackup: {}".format(exc))
        for rec in results:
            _apply_mobile_truth_integrity(rec)

    results.sort(key=_mobile_sort_epoch, reverse=True)
    if progress_cb:
        progress_cb(100, 100)
    _dbg(
        "Mobile QUICK scan total: {} orphan(s) | caps={}".format(
            len(results), caps.summary() if caps else "?"
        )
    )
    return results


def scan_mobile_maximum(
    serial: str,
    client: Optional[AdbClient] = None,
    cache_dir: Optional[str] = None,
    max_files: int = 300,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    recent_days: int = MOBILE_MAXIMUM_RECENT_DAYS,
    name_hint: str = "",
) -> List[RecoveredFile]:
    """
    Maximum Non-Root scan — every realistic shared-storage avenue without root:

      1) Capability probe (MediaStore / Android/data / users / find -printf)
      2) JUST-DELETED .trashed/.pending (file-manager recycle) first
      3) Hardened MediaStore is_trashed / is_pending
      4) Xiaomi .globalTrash + legacy trash bins (owner + XSpace 999)
      5) Recent video copies / WhatsApp / exports
      6) NO-BACKUP remnant dig: gallery photo cache + hidden dotted media
         + exhaustive .trashed/.pending hunt (FBE cannot revive wiped video bytes)
      7) Restored sync leftovers last (demoted)

    Never unlocks bootloader, never installs apps, never clears caches.
    """
    client = client or AdbClient()
    if not client.available():
        return []
    cache_dir = cache_dir or os.path.join(
        tempfile.gettempdir(), "wise_data_mobile_max", serial
    )
    os.makedirs(cache_dir, exist_ok=True)
    caps = probe_mobile_capabilities(client, serial)
    oem = get_mobile_oem_profile(serial, client, caps=caps)
    results: List[RecoveredFile] = []
    seen_paths: Set[str] = set()
    seen_keys: Set[str] = set()
    phases = 8
    phase = 0
    hint = (name_hint or "").strip().lower()
    days = max(1, int(recent_days or MOBILE_MAXIMUM_RECENT_DAYS))

    def _phase(done_frac: float) -> None:
        if progress_cb:
            pct = int(5 + (phase + done_frac) / phases * 90)
            progress_cb(max(5, min(99, pct)), 100)

    def _dedup_key(path: str, size: int) -> str:
        name = path.rsplit("/", 1)[-1]
        stem = re.sub(r"_\d+(\.[^.]+)$", r"\1", name)
        return "{}:{}".format(stem.lower(), size)

    def _ingest(remote_path: str, allow_cache: bool, force_accept: bool = False) -> None:
        nonlocal results
        if len(results) >= max_files:
            return
        remote_path = (remote_path or "").strip()
        if not remote_path or remote_path in seen_paths:
            return
        if hint and hint not in remote_path.lower():
            # Still accept trash dirs even when hint mismatches path stem
            name = remote_path.rsplit("/", 1)[-1].lower()
            if hint not in name and not force_accept:
                return
        seen_paths.add(remote_path)
        rec = _mobile_pull_candidate(
            client,
            serial,
            remote_path,
            cache_dir,
            allow_cache=allow_cache,
            force_accept=force_accept,
            preview_only=True,
        )
        if not rec:
            return
        key = _dedup_key(remote_path, int(rec.size_bytes or 0))
        if key in seen_keys:
            return
        seen_keys.add(key)
        klass = _classify_mobile_hit(rec)
        if klass == "previous_recover_sync" and "Previous Recover Sync" not in (
            rec.meta_label or ""
        ):
            rec.meta_label = (
                (rec.meta_label + ", ") if rec.meta_label else ""
            ) + "Previous Recover Sync (not a new delete)"
        if klass == "hidden_gallery_trash":
            tag_oem_gallery_trash(rec, oem)
        _apply_mobile_truth_integrity(rec)
        results.append(rec)
        if found_cb:
            try:
                found_cb(rec)
            except Exception:
                pass
        _phase(min(0.99, len(results) / max(1, max_files)))

    def _list_newest(root_expr: str, match_expr: str, limit: int) -> List[str]:
        return _shell_paths_mtime_sorted(
            client,
            serial,
            root_expr,
            match_expr=match_expr,
            limit=limit,
            prefer_printf=caps.find_printf,
        )

    # 0 — Phone shadow sync + JUST-DELETED MediaStore .trashed/.pending
    try:
        sync_phone_shadow_once(
            serial, client=client, minutes=max(days * 24 * 60, 180), max_files=25
        )
    except Exception as exc:
        _dbg("maximum phone shadow sync: {}".format(exc))

    phase = 0
    _phase(0.0)
    roots = " ".join(
        "'{}'".format(r)
        for r in MOBILE_RECENT_VIDEO_ROOTS
        if not r.startswith("/storage/emulated/10")
    )
    for p in _list_newest(
        roots,
        "\\( -name '.pending*' -o -name '.trashed*' \\)",
        220,
    ):
        name = p.rsplit("/", 1)[-1]
        if name.startswith(".trashed") or name.startswith(".pending"):
            if not _is_restored_sync_artifact(p, name):
                _ingest(p, allow_cache=False, force_accept=True)
    for p in _list_newest(
        roots,
        "-mtime -{} \\( -name '.pending*' -o -name '.trashed*' \\)".format(days),
        200,
    ):
        if not _is_restored_sync_artifact(p, p.rsplit("/", 1)[-1]):
            _ingest(p, allow_cache=False, force_accept=True)

    # 1 — MediaStore queries (often empty under adb shell on HyperOS)
    phase = 1
    _phase(0.0)
    if caps.mediastore_ok or True:
        for p in _mediastore_trashed_paths(client, serial):
            _ingest(p, allow_cache=False, force_accept=True)

    # 2 — OEM legacy trash (.globalTrash often years-old)
    phase = 2
    _phase(0.0)
    for gpath in (
        "/sdcard/DCIM/.globalTrash",
        "/storage/emulated/0/DCIM/.globalTrash",
        "/storage/emulated/999/DCIM/.globalTrash",
        "/sdcard/Pictures/.globalTrash",
        "/sdcard/MIUI/Gallery/cloud/.trashBin",
        "/storage/emulated/0/MIUI/Gallery/cloud/.trashBin",
        "/sdcard/.FilesByGoogleTrash",
        "/storage/emulated/0/.FilesByGoogleTrash",
        "/sdcard/Android/data/com.miui.gallery/files/trashBin",
    ):
        for p in _list_newest("'{}'".format(gpath), "", 200):
            _ingest(p, allow_cache=False, force_accept=True)

    # 3 — OEM trash folders (auto-detected per brand + dynamic discovery)
    phase = 3
    _phase(0.0)
    for gpath in oem.trash_paths:
        if "android/data" in gpath.lower() and not caps.android_data_readable:
            continue
        for p in _list_newest("'{}'".format(gpath.replace("'", "'\\''")), "", 80):
            _ingest(p, allow_cache=False, force_accept=True)
    # Universal OEM sweep (hidden dot-media + .trashed anywhere)
    for r in sweep_oem_gallery_trash(
        serial,
        client=client,
        cache_dir=os.path.join(cache_dir, "oem_trash"),
        max_files=max(40, max_files - len(results)),
        minutes=max(days * 24 * 60, 180),
        profile=oem,
        found_cb=found_cb,
        seen=seen_paths,
        tag_suffix="Maximum scan",
    ):
        if len(results) >= max_files:
            break
        key = r.original_path or r.local_cache_path or r.file_name
        if key in seen_keys:
            continue
        seen_keys.add(_dedup_key(r.original_path or "", int(r.size_bytes or 0)))
        results.append(r)

    # 4 — recent video copies (duplicates / exports) — tagged as copies not deletes
    phase = 4
    _phase(0.0)
    for p in _list_newest(
        roots,
        "-mtime -{} \\( -name '*.mp4' -o -name '*.mov' -o -name '*.mkv' "
        "-o -name '*.3gp' -o -name '*.webm' \\)".format(days),
        120,
    ):
        # Skip live Camera library unless name looks deleted/hidden
        name = p.rsplit("/", 1)[-1]
        path_l = p.lower()
        if "/dcim/camera/" in path_l and not name.startswith("."):
            # Still list very recent short clips as "existing copy" candidates
            pass
        rec_before = len(results)
        _ingest(p, allow_cache=False, force_accept=True)
        if len(results) > rec_before:
            last = results[-1]
            if "Full copy" not in (last.meta_label or "") and not _is_restored_sync_artifact(
                last.original_path or "", last.file_name or ""
            ):
                if "/.globaltrash/" not in path_l and not name.startswith(".trashed"):
                    last.meta_label = (
                        (last.meta_label + ", ") if last.meta_label else ""
                    ) + "Full copy / existing video copy"
                    last.signature = last.signature or "mobile_video_orphan"

    # 5 — WhatsApp / messaging media trash if readable
    phase = 5
    _phase(0.0)
    for gpath in (
        "/sdcard/Android/media/com.whatsapp/WhatsApp/.trash",
        "/sdcard/WhatsApp/.trash",
        "/sdcard/Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Video",
        "/sdcard/Pictures/WeiXin",
        "/sdcard/Download",
    ):
        for p in _list_newest(
            "'{}'".format(gpath),
            "-mtime -{} \\( -name '*.mp4' -o -name '*.mov' -o -name '.trashed*' "
            "-o -name '.pending*' \\)".format(days),
            60,
        ):
            _ingest(p, allow_cache=False, force_accept=True)

    # 6 — NO-BACKUP remnant dig (always): gallery caches + dotted orphans + leftover trash
    # Full original video is usually gone after trash purge on FBE; photo caches may remain.
    phase = 6
    _phase(0.0)
    try:
        rem = dig_mobile_nobackup_remnants(
            serial,
            client=client,
            cache_dir=os.path.join(cache_dir, "nobackup"),
            minutes=max(days * 24 * 60, 7 * 24 * 60),
            days=max(days, 30),
            max_files=max(60, max_files - len(results)),
            progress_cb=None,
            found_cb=found_cb,
            seen=seen_paths,
        )
        for r in rem:
            if len(results) >= max_files:
                break
            results.append(r)
            _phase(min(0.99, len(results) / max(1, max_files)))
    except Exception as exc:
        _dbg("maximum nobackup dig: {}".format(exc))

    # Exhaustive .trashed/.pending anywhere under /sdcard (no mtime filter)
    try:
        out = client.shell(
            serial,
            "find /sdcard /storage/emulated/0 -type f "
            "\\( -name '.trashed*' -o -name '.pending*' \\) 2>/dev/null | head -n 250",
            timeout=90,
        )
        for ln in out.splitlines():
            p = ln.strip()
            if p.startswith("/"):
                _ingest(p, allow_cache=False, force_accept=True)
    except Exception as exc:
        _dbg("exhaustive trashed find: {}".format(exc))

    # 7 — Restored last
    phase = 7
    _phase(0.0)
    for p in _list_newest(
        "'/sdcard/Pictures/Restored'",
        "\\( -name '.pending*' -o -name '.trashed*' -o -name '*.mp4' \\)",
        40,
    ):
        _ingest(p, allow_cache=False, force_accept=True)

    for rec in results:
        _apply_mobile_truth_integrity(rec)

    # Prefer recent MediaStore trash over legacy .globalTrash / Restored
    def _max_sort_key(it: RecoveredFile) -> float:
        base = _mobile_sort_epoch(it)
        klass = _classify_mobile_hit(it)
        if klass == "mediastore_trash_file":
            base += 40 * 86400
        elif klass == "hidden_gallery_trash":
            base += 10 * 86400
        elif klass == "existing_video_copy":
            base += 5 * 86400
        elif klass == "previous_recover_sync":
            # Sync leftovers often have "today" mtime — force them below real trash
            base = 1.0
        elif klass == "cache_or_thumbnail":
            # Recent gallery thumbs must never outrank real trash videos from 2024
            base = min(base, time.time()) - (400 * 86400)
        if hint and hint in (it.file_name or "").lower():
            base += 10 * 86400
        # Prefer videos over image thumbs when otherwise equal
        if (it.extension or "").lower() in VIDEO_EXTS:
            base += 86400
        return base

    results.sort(key=_max_sort_key, reverse=True)
    if progress_cb:
        progress_cb(100, 100)
    _dbg(
        "Mobile MAXIMUM scan total={} | {}".format(len(results), caps.summary())
    )
    # Stash capability notes on first item meta for UI (non-destructive)
    if results and caps.channel_notes:
        note = "Caps: " + "; ".join(caps.channel_notes[:4])
        if note not in (results[0].meta_label or ""):
            results[0].meta_label = (
                ((results[0].meta_label + ", ") if results[0].meta_label else "")
                + note
            )
    return results


def snapshot_mobile_trash_paths(client: "AdbClient", serial: str) -> Dict[str, int]:
    """Map of .trashed/.pending/globalTrash paths -> size for delete-guard diffs."""
    out: Dict[str, int] = {}
    prof = get_mobile_oem_profile(serial, client)
    trash_roots = " ".join(
        "'{}'".format(p.replace("'", "'\\''")) for p in prof.trash_paths[:40]
    )
    cmd = (
        "find /sdcard/DCIM /sdcard/Pictures /sdcard/Movies /sdcard/Download "
        "/storage/emulated/0/DCIM /storage/emulated/999/DCIM "
        "-type f \\( -name '.trashed*' -o -name '.pending*' \\) 2>/dev/null; "
        "find {} -type f 2>/dev/null".format(trash_roots or "'/sdcard/DCIM/.globalTrash'")
    )
    try:
        text = client.shell(serial, cmd, timeout=60)
    except Exception:
        return out
    for line in text.splitlines():
        path = line.strip()
        if not path.startswith("/"):
            continue
        size, _mtime = _adb_remote_stat(client, serial, path)
        out[path] = size
    return out


# ---------------------------------------------------------------------------
# Hot Vault — the only non-root way to guarantee "deleted 1 minute ago" recovery
# ---------------------------------------------------------------------------

HOT_VAULT_WATCH_DIRS: Tuple[str, ...] = (
    "/sdcard/DCIM/Camera",
    "/sdcard/DCIM/Screenrecorder",
    "/sdcard/DCIM/ScreenRecorder",
    "/sdcard/Movies",
    "/sdcard/Pictures",
    "/sdcard/Pictures/vivogallery/trash",
    "/storage/emulated/0/DCIM/Camera",
    "/storage/emulated/0/DCIM/Screenrecorder",
    "/storage/emulated/0/Pictures/vivogallery/trash",
)

HOT_VAULT_MEDIA_GLOB = (
    "\\( -name '*.mp4' -o -name '*.mov' -o -name '*.mkv' -o -name '*.3gp' "
    "-o -name '*.webm' -o -name '*.jpg' -o -name '*.jpeg' -o -name '*.png' "
    "-o -name '*.heic' -o -name '*.webp' "
    "-o -name '.trashed*' -o -name '.pending*' \\)"
)


def hot_vault_root(serial: str = "") -> str:
    """PC folder that mirrors recent phone media before the user deletes it."""
    base = choose_safe_recovery_dir("adb:hotvault")
    root = os.path.join(base, "HotVault", re.sub(r"[^\w\-]+", "_", serial or "phone"))
    os.makedirs(root, exist_ok=True)
    return root


def _collect_live_media_basenames(
    client: "AdbClient", serial: str, *, limit_per_dir: int = 800
) -> Set[str]:
    """Fast set of live media filenames on the phone (for orphan matching)."""
    names: Set[str] = set()
    caps = probe_mobile_shell_caps(client, serial)
    sr = (caps.storage_root or "/sdcard").rstrip("/")
    dirs = _dedupe_paths(
        list(mobile_camera_dirs_for_device(client, serial))
        + list(MOBILE_PHOTO_HUNT_DIRS)
        + [
            "{}/DCIM/Camera".format(sr),
            "{}/DCIM".format(sr),
            "{}/DCIM/100ANDRO".format(sr),
            "{}/{}".format(sr, _MOBILE_FOLDER_CAMERA),
            "{}/Pictures".format(sr),
            "{}/Pictures/Screenshots".format(sr),
            "{}/Pictures/WeiXin".format(sr),
            "{}/Download".format(sr),
            "{}/Download/X".format(sr),
            "{}/DCIM/Facebook".format(sr),
            "{}/Movies".format(sr),
            "{}/Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Images".format(sr),
            "/sdcard/DCIM/Camera",
            "/sdcard/Pictures",
            "/sdcard/Pictures/Screenshots",
            "/sdcard/Download",
            "/mnt/shell/emulated/0/DCIM/Camera",
            "/mnt/shell/emulated/0/{}".format(_MOBILE_FOLDER_CAMERA),
            "/mnt/shell/emulated/0/Pictures",
            "/mnt/shell/emulated/0/Download",
        ]
    )
    if caps.legacy:
        paths = adb_list_dirs_batch(client, serial, dirs, files_only=True)
        for p in paths:
            names.add(p.rsplit("/", 1)[-1].lower())
        return names
    for d in dirs:
        try:
            for p in adb_list_dir(client, serial, d, files_only=True)[:limit_per_dir]:
                names.add(p.rsplit("/", 1)[-1].lower())
        except Exception:
            continue
    return names


def scan_hot_vault_disk_orphans(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    max_files: int = 400,
    minutes: int = MOBILE_JUST_DELETED_MINUTES,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    seen: Optional[Set[str]] = None,
    live_names: Optional[Set[str]] = None,
) -> List[RecoveredFile]:
    """
    List PC Hot Vault files whose originals are gone from the connected phone.

    Works even when ``index.json`` is missing/corrupt — critical for the
    automatic-protection copies that already landed on disk.
    """
    client = client or AdbClient()
    vault = hot_vault_root(serial)
    if not os.path.isdir(vault):
        return []
    results: List[RecoveredFile] = []
    seen_keys: Set[str] = seen if seen is not None else set()
    live = set(live_names or ())
    if live_names is None and client.available():
        try:
            live = _collect_live_media_basenames(client, serial)
        except Exception as exc:
            _dbg("vault-disk live names: {}".format(exc))
    cutoff = time.time() - max(1, int(minutes)) * 60
    # Prefer recent vault copies (last window / today) but keep older gone originals
    entries: List[Tuple[float, str, str, int]] = []
    try:
        for fn in os.listdir(vault):
            if fn in ("index.json", ".", ".."):
                continue
            low = fn.lower()
            ext = low.rsplit(".", 1)[-1] if "." in low else ""
            if ext not in (IMAGE_EXTS | VIDEO_EXTS):
                continue
            path = os.path.join(vault, fn)
            if not os.path.isfile(path):
                continue
            try:
                size = int(os.path.getsize(path))
                mtime = float(os.path.getmtime(path))
            except OSError:
                continue
            # Allow tiny PNGs (screenshots / test pulls); keep a floor for other media
            if size < 2048 and ext != "png":
                continue
            if ext == "png" and size < 32:
                continue
            # Local name is usually "{10hex}_{original}"
            orig = fn.split("_", 1)[1] if "_" in fn and len(fn.split("_", 1)[0]) >= 8 else fn
            if orig.lower() in live:
                continue
            score = mtime
            name_ep = _parse_media_name_epoch(orig)
            if name_ep >= cutoff:
                score += 1e12
            if mtime >= cutoff:
                score += 5e11
            # Prefer PNG so screenshot deletes are not buried under old JPGs
            if ext == "png":
                score += 2e11
            entries.append((score, path, orig, size))
    except OSError as exc:
        _dbg("vault-disk list: {}".format(exc))
        return []
    entries.sort(key=lambda t: t[0], reverse=True)
    for _score, path, orig, size in entries:
        if len(results) >= max_files:
            break
        key = "{}:{}".format(orig.lower(), size)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        ext = orig.rsplit(".", 1)[-1].lower() if "." in orig else ""
        rec = RecoveredFile(
            file_name=orig,
            extension=ext,
            size_bytes=size,
            source_kind="mobile",
            device_id=serial,
            original_path="hot-vault://{}".format(path.replace("\\", "/")),
            local_cache_path=path,
            signature="hot_vault",
            is_just_deleted=True,
            meta_label="Hot Vault — original gone from this USB phone (full PC copy)",
        )
        name_ep = _parse_media_name_epoch(orig)
        if name_ep > 0:
            try:
                dt = datetime.fromtimestamp(name_ep)
                rec.taken_at = format_datetime_stamp(dt)
                rec.taken_at_epoch = name_ep
            except (OSError, OverflowError, ValueError):
                pass
        try:
            mt = os.path.getmtime(path)
            rec.deleted_at_epoch = float(mt)
            rec.deleted_at = format_datetime_stamp(datetime.fromtimestamp(mt))
        except OSError:
            pass
        # Always treat vault orphans as deleted hits (not EXIF-taken display)
        rec.event_kind = "deleted"
        apply_sniff_to_item(rec)
        # Re-assert after sniff — sniff may overwrite event_kind from EXIF
        rec.event_kind = "deleted"
        rec.signature = "hot_vault"
        rec.is_just_deleted = True
        _apply_mobile_truth_integrity(rec)
        if int(rec.size_bytes or 0) >= 48 * 1024 and not _is_tiny_image_thumbnail(rec):
            rec.integrity = INTEGRITY_EXCELLENT
            rec.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
            rec.integrity_score = 100
            rec.integrity_reason = "Full Hot Vault copy for this USB phone."
        elif ext == "png" and int(rec.size_bytes or 0) >= 32:
            # Small PNG may still be the only surviving screenshot copy
            if int(rec.size_bytes or 0) >= 8 * 1024:
                rec.integrity = INTEGRITY_EXCELLENT
                rec.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
                rec.integrity_score = 100
                rec.integrity_reason = "Hot Vault PNG copy for this USB phone."
            else:
                rec.integrity = INTEGRITY_PARTIAL
                rec.integrity_label = INTEGRITY_LABELS.get(
                    INTEGRITY_PARTIAL, "Partial Recovery (50%)"
                )
                rec.integrity_score = 50
                rec.integrity_reason = "Very small PNG in Hot Vault — may be incomplete."
        results.append(rec)
        if found_cb:
            try:
                found_cb(rec)
            except Exception:
                pass
    _dbg("hot vault disk orphans: {} (live names={})".format(len(results), len(live)))
    return results


# On-phone shadow (NOT PC backup): survives Gallery delete of Camera path.
# Uses on-device `cp` into a hidden folder so empties/recycle of Camera do not
# remove the bytes. This is the strongest no-PC-backup path when USB was
# plugged in while the clip still existed (or during Just Deleted / Guard).
PHONE_SHADOW_DIR = "/sdcard/DCIM/.WiseDataShadow"
_PHONE_SHADOW_SYNC_LOCK = threading.Lock()
_HOT_VAULT_SYNC_LOCK = threading.Lock()


def phone_shadow_dirs_for_device(
    client: Optional["AdbClient"] = None, serial: str = ""
) -> List[str]:
    """All plausible on-phone shadow folders (legacy /sdcard + real storage_root)."""
    client = client or AdbClient()
    caps = probe_mobile_shell_caps(client, serial) if serial else MobileShellCaps()
    sr = (caps.storage_root or "/sdcard").rstrip("/")
    return _dedupe_paths(
        [
            "{}/DCIM/.WiseDataShadow".format(sr),
            "/sdcard/DCIM/.WiseDataShadow",
            "/storage/emulated/0/DCIM/.WiseDataShadow",
            "/mnt/shell/emulated/0/DCIM/.WiseDataShadow",
            "/storage/emulated/legacy/DCIM/.WiseDataShadow",
        ]
    )


def primary_phone_shadow_dir(client: Optional["AdbClient"] = None, serial: str = "") -> str:
    dirs = phone_shadow_dirs_for_device(client, serial)
    return dirs[0] if dirs else PHONE_SHADOW_DIR


def media_index_path(serial: str = "", kind: str = "videos") -> str:
    base = choose_safe_recovery_dir("adb:mediaindex")
    root = os.path.join(base, "MediaIndex")
    os.makedirs(root, exist_ok=True)
    safe = re.sub(r"[^\w\-]+", "_", serial or "phone")
    return os.path.join(root, "{}_{}.json".format(safe, kind or "videos"))


def snapshot_mediastore_videos(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    Tiny PC index of MediaStore videos (id/path/size) — not a file backup.
    Used later to detect vanished clips and dig leftover covers.
    """
    return _snapshot_mediastore_collection(
        serial,
        client=client,
        uri="content://media/external/video/media",
        kind="videos",
    )


def snapshot_mediastore_images(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
) -> Dict[str, Dict[str, Any]]:
    """Tiny PC index of MediaStore images — detect Gallery deletes on Realme/Vivo/OPPO."""
    return _snapshot_mediastore_collection(
        serial,
        client=client,
        uri="content://media/external/images/media",
        kind="images",
    )


def _snapshot_mediastore_collection(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    uri: str,
    kind: str,
) -> Dict[str, Dict[str, Any]]:
    client = client or AdbClient()
    out: Dict[str, Dict[str, Any]] = {}
    try:
        text = client.shell(
            serial,
            "content query --uri {} "
            "--projection _id:_data:_size:date_modified:date_added "
            "--sort \"date_modified DESC\" 2>/dev/null | head -n 250".format(uri),
            timeout=60,
        )
    except Exception:
        text = ""
    for line in (text or "").splitlines():
        if "_data=" not in line:
            continue
        fields: Dict[str, str] = {}
        cleaned = re.sub(r"^Row:\s*\d+\s*", "", line.strip())
        for part in cleaned.split(","):
            part = part.strip()
            if "=" in part:
                k, v = part.split("=", 1)
                fields[k.strip()] = v.strip()
        path = fields.get("_data") or ""
        mid = fields.get("_id") or ""
        if not path or not mid:
            continue
        try:
            size = int(fields.get("_size") or 0)
        except ValueError:
            size = 0
        try:
            mtime = float(fields.get("date_modified") or fields.get("date_added") or 0)
        except ValueError:
            mtime = 0.0
        out[mid] = {
            "id": mid,
            "path": path,
            "name": path.rsplit("/", 1)[-1],
            "size": size,
            "mtime": mtime,
            "snap_at": time.time(),
        }
    path = media_index_path(serial, kind=kind)
    try:
        import json

        prev: Dict[str, Any] = {}
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as fh:
                prev = json.load(fh) or {}
        merged = dict(prev.get("items") or {})
        for mid, meta in out.items():
            merged[mid] = meta
        cutoff = time.time() - 14 * 86400
        merged = {
            k: v
            for k, v in merged.items()
            if float((v or {}).get("snap_at") or 0) >= cutoff or k in out
        }
        payload = {"items": merged, "live_ids": list(out.keys()), "updated": time.time()}
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=0)
    except Exception as exc:
        _dbg("media index write ({}): {}".format(kind, exc))
    return out


def load_mediastore_video_index(serial: str) -> Dict[str, Any]:
    return load_mediastore_index(serial, kind="videos")


def load_mediastore_index(serial: str, kind: str = "videos") -> Dict[str, Any]:
    path = media_index_path(serial, kind=kind)
    if not os.path.isfile(path):
        return {}
    try:
        import json

        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh) or {}
    except Exception:
        return {}


def _sync_phone_shadow_once_impl(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    minutes: int = 180,
    max_files: int = 40,
    max_bytes_each: int = 200 * 1024 * 1024,
) -> int:
    """
    Copy recent photos/videos (incl. PNG in Pictures/Download) into
    ``.WiseDataShadow`` on the phone itself. Required on Android 5–10 where
    Gallery has no MediaStore recycle (is_trashed) — without a shadow copy,
    a delete is permanent to non-root ADB.
    """
    client = client or AdbClient()
    if not client.available():
        return 0
    caps = probe_mobile_shell_caps(client, serial)
    shadow = primary_phone_shadow_dir(client, serial)
    # Also ensure classic /sdcard path exists when it is a different mount
    shadow_dirs = phone_shadow_dirs_for_device(client, serial)
    for d in shadow_dirs[:3]:
        try:
            client.shell(
                serial,
                "mkdir -p '{d}' && touch '{d}/.nomedia'".format(d=d.replace("'", "'\\''")),
                timeout=15,
            )
        except Exception as exc:
            _dbg("phone shadow mkdir {}: {}".format(d, exc))

    # Refresh MediaStore index alongside shadow (tiny metadata only)
    try:
        snapshot_mediastore_videos(serial, client=client)
        snapshot_mediastore_images(serial, client=client)
    except Exception as exc:
        _dbg("media snapshot: {}".format(exc))

    rows = list_mobile_hot_media(client, serial, minutes=max(minutes, 180))
    # Also ls-walk photo dirs on legacy (list_mobile_hot_media may miss PNG)
    sr = caps.storage_root.rstrip("/")
    extra_dirs = _dedupe_paths(
        list(MOBILE_PHOTO_HUNT_DIRS)
        + [
            "{}/DCIM/Camera".format(sr),
            "{}/DCIM/100ANDRO".format(sr),
            "{}/Pictures".format(sr),
            "{}/Download".format(sr),
            "{}/{}".format(sr, _MOBILE_FOLDER_CAMERA),
            "{}/DCIM".format(sr),
        ]
    )
    seen_paths = {p for p, _s, _m in rows}
    for d in extra_dirs:
        for p in adb_list_dir(client, serial, d, files_only=True):
            if p in seen_paths:
                continue
            name = p.rsplit("/", 1)[-1]
            low = name.lower()
            if name.startswith("."):
                continue
            if not any(low.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS)):
                continue
            size, mtime = _adb_remote_stat(client, serial, p)
            if size <= 0:
                size = 1
            rows.append((p, size, mtime or time.time()))
            seen_paths.add(p)

    prefer: List[Tuple[str, int, float]] = []
    png_first: List[Tuple[str, int, float]] = []
    for path, size, mtime in rows:
        name = path.rsplit("/", 1)[-1]
        if name.startswith(".trashed") or name.startswith(".pending"):
            continue
        if name.startswith("."):
            continue
        pl = path.lower().replace("\\", "/")
        if "/.thumbnails/" in pl or "/thumbnails/" in pl or "/.wisedatashadow/" in pl:
            continue
        low_name = name.lower()
        is_img = any(low_name.endswith("." + e) for e in IMAGE_EXTS)
        is_vid = any(low_name.endswith("." + e) for e in VIDEO_EXTS)
        if not (is_img or is_vid):
            continue
        in_photo_area = (
            "/dcim/" in pl
            or "/pictures/" in pl
            or "/download/" in pl
            or "/screenshot" in pl
            or "/{}/".format(_MOBILE_FOLDER_CAMERA) in path
            or path.rstrip("/").endswith("/{}".format(_MOBILE_FOLDER_CAMERA))
        )
        if not in_photo_area:
            continue
        item = (path, size, mtime)
        if low_name.endswith(".png"):
            png_first.append(item)
        else:
            prefer.append(item)

    # PNG first (user's today-deleted screenshots), then other camera media
    ordered = png_first + prefer
    created = 0
    for path, size, _mtime in ordered:
        if created >= max_files:
            break
        if size <= 0 or size > max_bytes_each:
            continue
        name = path.rsplit("/", 1)[-1]
        clean = strip_mediastore_trash_prefix(name)
        safe = re.sub(r"[^\w.\-]+", "_", clean) or "media"
        dest = "{}/{}".format(shadow, safe)
        exists_sz, _ = _adb_remote_stat(client, serial, dest)
        # Already shadowed with matching size (include tiny PNG screenshots)
        if exists_sz > 0 and size > 0 and exists_sz >= int(max(size, 1) * 0.95):
            continue
        src = path.replace("'", "'\\''")
        dst = dest.replace("'", "'\\''")
        try:
            cp_cmd = "cp -f '{}' '{}'".format(src, dst)
            if caps.legacy:
                cp_cmd = "cp '{}' '{}'".format(src, dst)
            client.shell(
                serial,
                "{}; echo DONE".format(cp_cmd),
                timeout=max(30, min(300, max(size, 1) // (512 * 1024) + 30)),
            )
            new_sz, _ = _adb_remote_stat(client, serial, dest)
            if new_sz <= 0:
                probe = client.shell(
                    serial,
                    "if [ -f '{}' ]; then echo YES; fi".format(dst),
                    timeout=10,
                )
                if "YES" in probe:
                    new_sz = size if size > 0 else 1
            # Accept full copies; for tiny PNG (<=4KB) any positive size counts
            ok = new_sz >= int(max(size, 1) * 0.9) or (
                size <= 4096 and new_sz > 0 and low_name.endswith(".png")
            )
            if ok:
                created += 1
                _dbg("Phone shadow saved {} -> {} ({} bytes)".format(path, dest, new_sz))
        except Exception as exc:
            _dbg("phone shadow cp {}: {}".format(path, exc))
    return created


def sync_phone_shadow_once(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    minutes: int = 180,
    max_files: int = 40,
    max_bytes_each: int = 200 * 1024 * 1024,
) -> int:
    """Serialize background/foreground shadow writes and index refreshes."""
    with _PHONE_SHADOW_SYNC_LOCK:
        return _sync_phone_shadow_once_impl(
            serial,
            client=client,
            minutes=minutes,
            max_files=max_files,
            max_bytes_each=max_bytes_each,
        )


def scan_phone_shadow_orphans(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    cache_dir: Optional[str] = None,
    max_files: int = 80,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    orphans_only: bool = True,
    live_names: Optional[Set[str]] = None,
) -> List[RecoveredFile]:
    """
    Find files in on-phone ``.WiseDataShadow`` whose originals are gone.
    Includes PNG — critical when Gallery delete is permanent / recycle emptied.

    Prefers an existing PC Hot Vault copy when present so legacy phones do not
    stall on multi-megabyte ``adb pull`` for every shadow file.
    """
    client = client or AdbClient()
    if not client.available():
        return []
    cache_dir = cache_dir or os.path.join(
        tempfile.gettempdir(), "wise_data_phone_shadow", serial
    )
    os.makedirs(cache_dir, exist_ok=True)
    results: List[RecoveredFile] = []
    seen: Set[str] = set()
    live_names = (
        set(live_names)
        if live_names is not None
        else _collect_live_media_basenames(client, serial)
    )
    vault_dir = hot_vault_root(serial)
    vault_by_name: Dict[str, str] = {}
    if os.path.isdir(vault_dir):
        try:
            for fn in os.listdir(vault_dir):
                if fn in ("index.json", ".", ".."):
                    continue
                low = fn.lower()
                if not any(low.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS)):
                    continue
                orig = (
                    fn.split("_", 1)[1]
                    if "_" in fn and len(fn.split("_", 1)[0]) >= 8
                    else fn
                )
                path = os.path.join(vault_dir, fn)
                if not os.path.isfile(path):
                    continue
                key = orig.lower()
                # Keep the largest copy when duplicates exist
                prev = vault_by_name.get(key)
                if prev is None or os.path.getsize(path) >= os.path.getsize(prev):
                    vault_by_name[key] = path
        except OSError:
            pass

    # One logical shadow listing — multiple mount aliases point at the same files
    listed_names: Set[str] = set()
    for shadow_dir in phone_shadow_dirs_for_device(client, serial):
        try:
            listing = client.shell(
                serial,
                "ls -la '{}' 2>/dev/null".format(shadow_dir.replace("'", "'\\''")),
                timeout=30,
            )
        except Exception:
            listing = ""
        if not listing or "No such" in listing:
            try:
                listing = client.shell(
                    serial,
                    "ls -a '{}' 2>/dev/null".format(shadow_dir.replace("'", "'\\''")),
                    timeout=30,
                )
            except Exception:
                listing = ""
        if not listing or "No such" in listing:
            continue
        for entry in _parse_ls_filenames(listing, shadow_dir):
            if len(results) >= max_files:
                break
            name = entry.rsplit("/", 1)[-1]
            if not name or name in (".", "..", ".nomedia"):
                continue
            low = name.lower()
            if low in listed_names or name in seen:
                continue
            if not any(low.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS)):
                continue
            listed_names.add(low)
            still_live = low in live_names
            if orphans_only and still_live:
                continue
            shadow_path = "{}/{}".format(shadow_dir.rstrip("/"), name)
            rec: Optional[RecoveredFile] = None
            vault_local = vault_by_name.get(low)
            if vault_local and os.path.isfile(vault_local):
                try:
                    size = int(os.path.getsize(vault_local))
                except OSError:
                    size = 0
                ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
                rec = RecoveredFile(
                    file_name=name,
                    extension=ext,
                    size_bytes=size,
                    source_kind="mobile",
                    device_id=serial,
                    original_path=shadow_path,
                    local_cache_path=vault_local,
                    signature="phone_shadow",
                    is_just_deleted=not still_live,
                    meta_label="Phone Shadow — original gone (PC Hot Vault copy)",
                )
                try:
                    mt = os.path.getmtime(vault_local)
                    rec.deleted_at_epoch = float(mt)
                    rec.deleted_at = format_datetime_stamp(datetime.fromtimestamp(mt))
                    rec.event_kind = "deleted"
                except OSError:
                    rec.event_kind = "deleted"
                apply_sniff_to_item(rec)
                rec.signature = "phone_shadow"
                rec.event_kind = "deleted"
                rec.is_just_deleted = not still_live
                if size >= 48 * 1024 and not _is_tiny_image_thumbnail(rec):
                    rec.integrity = INTEGRITY_EXCELLENT
                    rec.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
                    rec.integrity_score = 100
                    rec.integrity_reason = "Phone Shadow via Hot Vault PC copy."
            if not rec:
                rec = _mobile_pull_candidate(
                    client,
                    serial,
                    shadow_path,
                    cache_dir,
                    allow_cache=False,
                    force_accept=True,
                    preview_only=False,
                )
            if not rec:
                continue
            seen.add(name)
            rec.signature = "phone_shadow"
            rec.is_just_deleted = not still_live
            if still_live:
                tag = "Phone Shadow backup (original still on phone)"
                rec.is_just_deleted = False
            else:
                tag = "Phone Shadow — original gone (recoverable copy)"
                if not rec.deleted_at_epoch and rec.modified_at_epoch > 0:
                    rec.deleted_at_epoch = float(rec.modified_at_epoch)
                    rec.deleted_at = rec.modified_at
                rec.event_kind = "deleted"
            if tag not in (rec.meta_label or ""):
                rec.meta_label = ((rec.meta_label + ", ") if rec.meta_label else "") + tag
            if (rec.extension or "").lower() == "png" and "PNG" not in (rec.meta_label or ""):
                rec.meta_label = ((rec.meta_label + ", ") if rec.meta_label else "") + "PNG"
            _apply_mobile_truth_integrity(rec)
            results.append(rec)
            if found_cb:
                try:
                    found_cb(rec)
                except Exception:
                    pass
        if len(results) >= max_files:
            break
        # First successful shadow dir is enough (aliases are the same volume)
        if listed_names:
            break
    _dbg("phone shadow orphans: {} (live names={})".format(len(results), len(live_names)))
    return results


def dig_vanished_video_covers(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    cache_dir: Optional[str] = None,
    max_files: int = 30,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    seen: Optional[Set[str]] = None,
) -> List[RecoveredFile]:
    """
    Compare MediaStore snapshot vs live list; pull leftover thumbnails for
    vanished videos AND photos (Movies/.thumbnails + Pictures/.thumbnails +
    ColorOS gallery preload caches).
    """
    client = client or AdbClient()
    if not client.available():
        return []
    cache_dir = cache_dir or os.path.join(
        tempfile.gettempdir(), "wise_data_media_covers", serial
    )
    os.makedirs(cache_dir, exist_ok=True)
    live_v = snapshot_mediastore_videos(serial, client=client)
    live_i = snapshot_mediastore_images(serial, client=client)
    live_ids = set(live_v.keys()) | set(live_i.keys())
    items: Dict[str, Any] = {}
    for kind in ("videos", "images"):
        idx = load_mediastore_index(serial, kind=kind)
        items.update(dict(idx.get("items") or {}))
    results: List[RecoveredFile] = []
    seen_paths: Set[str] = seen if seen is not None else set()

    thumb_dirs = (
        "/sdcard/Movies/.thumbnails",
        "/sdcard/Pictures/.thumbnails",
        "/sdcard/DCIM/.thumbnails",
    )
    thumb_ids: List[str] = []
    for td in thumb_dirs:
        try:
            thumb_ls = client.shell(
                serial, "ls -1 '{}' 2>/dev/null | head -n 300".format(td), timeout=30
            )
        except Exception:
            thumb_ls = ""
        for ln in thumb_ls.splitlines():
            n = ln.strip()
            if n.endswith(".jpg") and n[:-4].isdigit():
                thumb_ids.append(n[:-4])

    for mid in thumb_ids:
        if mid in live_ids:
            continue
        if mid not in items:
            items[mid] = {
                "id": mid,
                "name": "vanished_media_{}".format(mid),
                "path": "",
                "size": 0,
            }

    def _try_thumb(mid: str, meta: Dict[str, Any], thumb: str) -> None:
        if len(results) >= max_files or thumb in seen_paths:
            return
        exists = "YES" in client.shell(
            serial,
            "if [ -f '{}' ]; then echo YES; fi".format(thumb.replace("'", "'\\''")),
            timeout=10,
        )
        if not exists:
            return
        rec = _mobile_pull_candidate(
            client,
            serial,
            thumb,
            cache_dir,
            allow_cache=True,
            force_accept=True,
            preview_only=False,
        )
        if not rec:
            return
        orig_name = str((meta or {}).get("name") or "vanished_media")
        stem = re.sub(r"[^\w.\-]+", "_", orig_name.rsplit(".", 1)[0])[:80]
        rec.file_name = "COVER_{}.jpg".format(stem or mid)
        rec.is_just_deleted = True
        rec.signature = "media_cache"
        rec.meta_label = (
            ((rec.meta_label + ", ") if rec.meta_label else "")
            + "Vanished media cover (id {}) — not original".format(mid)
        )
        if orig_name:
            rec.meta_label += " · was {}".format(orig_name)
        _apply_mobile_truth_integrity(rec)
        seen_paths.add(thumb)
        results.append(rec)
        if found_cb:
            try:
                found_cb(rec)
            except Exception:
                pass

    for mid, meta in list(items.items()):
        if len(results) >= max_files:
            break
        if mid in live_ids:
            continue
        for td in thumb_dirs:
            _try_thumb(mid, meta or {}, "{}/{}.jpg".format(td, mid))
        # ColorOS / Realme gallery preload: {id}_256_{mtime}.jpg
        try:
            matches = client.shell(
                serial,
                "ls -1 /sdcard/Android/data/com.coloros.gallery3d/cache/preload/"
                "{}_* 2>/dev/null | head -n 5".format(mid),
                timeout=15,
            )
            for ln in matches.splitlines():
                p = ln.strip()
                if p.startswith("/"):
                    _try_thumb(mid, meta or {}, p)
                elif p:
                    _try_thumb(
                        mid,
                        meta or {},
                        "/sdcard/Android/data/com.coloros.gallery3d/cache/preload/{}".format(
                            p
                        ),
                    )
        except Exception:
            pass

    results.sort(
        key=lambda r: float(getattr(r, "modified_at_epoch", 0) or 0), reverse=True
    )
    _dbg("Vanished media covers: {}".format(len(results)))
    return results


def _hot_vault_local_name(remote_path: str, size: int) -> str:
    name = remote_path.rsplit("/", 1)[-1]
    clean = strip_mediastore_trash_prefix(name)
    digest = hashlib.sha1(
        "{}:{}".format(remote_path, size).encode("utf-8", errors="replace")
    ).hexdigest()[:10]
    safe = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", clean) or "media"
    return "{}_{}".format(digest, safe)


def list_mobile_hot_media(
    client: "AdbClient",
    serial: str,
    *,
    minutes: int = 60,
    include_trash_names: bool = True,
) -> List[Tuple[str, int, float]]:
    """
    Return (remote_path, size, mtime) for recent media.

    Modern devices: find -mmin + ls -1t.
    Legacy (Android 5 / no find/head): plain ls of camera dirs + trash dirs.
    """
    mins = max(1, int(minutes))
    caps = probe_mobile_shell_caps(client, serial)
    prof = get_mobile_oem_profile(serial, client)
    rows: List[Tuple[str, int, float]] = []
    seen: Set[str] = set()
    cutoff = time.time() - mins * 60
    trash_path_markers = tuple(
        p.lower().replace("\\", "/").rstrip("/")
        for p in (prof.trash_paths or [])
        if p
    )

    def _in_trash_dir(path_l: str) -> bool:
        if any(
            m in path_l
            for m in (
                "/trash/",
                "/.trash/",
                "/globaltrash/",
                "/.globaltrash/",
                "/recycle",
                "/recently_deleted",
                "/vivogallery/trash",
            )
        ):
            return True
        for tp in trash_path_markers:
            if tp and (path_l == tp or path_l.startswith(tp + "/")):
                return True
        return False

    def _accept(path: str, *, force_trash: bool = False) -> None:
        if path in seen or not path.startswith("/"):
            return
        name = path.rsplit("/", 1)[-1]
        lower = name.lower()
        path_l = path.lower().replace("\\", "/")
        if "/.thumbnails/" in path_l or "/thumbnails/" in path_l:
            return
        if "/cache/" in path_l and "imgcache" not in path_l:
            # allow gallery imgcache files to be listed separately; skip generic cache
            if "/preload/" in path_l:
                return
        is_trash_name = (
            lower.startswith(".trashed")
            or lower.startswith(".pending")
            or (
                lower.startswith(".")
                and any(lower.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS))
                and _in_trash_dir(path_l)
            )
        )
        if not (
            any(lower.endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS))
            or is_trash_name
        ):
            return
        seen.add(path)
        size, mtime = _adb_remote_stat(client, serial, path)
        if size <= 0:
            return
        # Soft-delete keeps original taken-mtime — never age-drop trash / .trashed*
        keep_despite_age = (
            force_trash
            or is_trash_name
            or name.startswith(".trashed")
            or name.startswith(".pending")
            or _in_trash_dir(path_l)
            or include_trash_names
            and (name.startswith(".trashed") or name.startswith(".pending"))
        )
        if not caps.legacy and mtime > 0 and mtime < cutoff - 3600 and not keep_despite_age:
            if (
                "/dcim/camera" not in path_l
                and "/{}".format(_MOBILE_FOLDER_CAMERA) not in path
            ):
                return
        rows.append((path, size, mtime or time.time()))

    # Always list camera dirs first (works without find/head)
    for cam in mobile_camera_dirs_for_device(client, serial):
        for p in adb_list_dir(client, serial, cam, files_only=True):
            _accept(p)

    # OEM trash dirs — list ALL files (ignore mtime; delete may not bump mtime)
    for tdir in (prof.trash_paths or [])[:20]:
        for p in adb_list_dir(client, serial, tdir, files_only=True):
            _accept(p, force_trash=True)
        # Also recursive one level via ls -R when find missing
        if not caps.has_find:
            for p in adb_list_dir_recursive(client, serial, tdir, limit=80):
                _accept(p, force_trash=True)

    if caps.has_find and not caps.legacy:
        watch_roots = prof.hot_watch_dirs or list(HOT_VAULT_WATCH_DIRS)
        roots = " ".join(
            "'{}'".format(r.replace("'", "'\\''")) for r in watch_roots[:12]
        )
        oem_trash_find = " ".join(
            "'{}'".format(p.replace("'", "'\\''")) for p in (prof.trash_paths or [])[:15]
        )
        # Trash / .trashed*: NO -mmin (Gallery soft-delete keeps taken-date mtime).
        # Live hot media: still limited to recent minutes for Hot Vault.
        cmd = (
            "find {trash} -type f 2>/dev/null; "
            "find /sdcard/DCIM /sdcard/Pictures /sdcard/Movies /sdcard/Download "
            "/storage/emulated/0/DCIM /storage/emulated/0/Pictures "
            "-type f \\( -name '.trashed*' -o -name '.pending*' \\) 2>/dev/null; "
            "find {roots} -type f -mmin -{mins} {glob} 2>/dev/null"
        ).format(
            trash=oem_trash_find or "'/sdcard/Pictures/vivogallery'",
            roots=roots or "'/sdcard/DCIM/Camera'",
            mins=mins,
            glob=HOT_VAULT_MEDIA_GLOB,
        )
        for path in adb_shell_lines(client, serial, cmd, limit=500, timeout=90):
            _accept(path)
    elif not caps.has_find:
        # Legacy recursive walk of DCIM + Pictures + localized Camera folder
        sr = caps.storage_root.rstrip("/")
        for root in _dedupe_paths(
            [
                "{}/DCIM".format(sr),
                "{}/Pictures".format(sr),
                "{}/Download".format(sr),
                "{}/Movies".format(sr),
                "{}/{}".format(sr, _MOBILE_FOLDER_CAMERA),
                "{}/WhatsApp/Media".format(sr),
                "/sdcard/DCIM",
                "/sdcard/Pictures",
                "/sdcard/Download",
                "/sdcard/Movies",
                "/sdcard/WhatsApp/Media",
            ]
        ):
            for p in adb_list_dir_recursive(client, serial, root, limit=5000):
                _accept(p)

    rows.sort(key=lambda t: t[2], reverse=True)
    _dbg(
        "hot media: {} row(s) legacy={} find={}".format(
            len(rows), caps.legacy, caps.has_find
        )
    )
    return rows


def _sync_hot_vault_once_impl(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    minutes: int = 120,
    max_files: int = 40,
    max_bytes_each: int = 800 * 1024 * 1024,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    camera_priority: bool = True,
) -> Dict[str, str]:
    """
    Pull recent live media into the PC Hot Vault.
    Returns map remote_path -> local_path for vaulted files.

    ``camera_priority`` vaults DCIM/Camera first (just-shot photo/video).
    """
    client = client or AdbClient()
    if not client.available():
        return {}
    vault = hot_vault_root(serial)
    index_path = os.path.join(vault, "index.json")
    index: Dict[str, Any] = {}
    if os.path.isfile(index_path):
        try:
            import json

            with open(index_path, "r", encoding="utf-8") as fh:
                index = json.load(fh) or {}
        except Exception:
            index = {}
    mapping: Dict[str, str] = {}
    rows = list_mobile_hot_media(client, serial, minutes=minutes)
    # Prefer non-trash live files for pre-delete vaulting
    live_first = [
        r
        for r in rows
        if not r[0].rsplit("/", 1)[-1].startswith(".trashed")
        and not r[0].rsplit("/", 1)[-1].startswith(".pending")
    ]
    trash_rows = [r for r in rows if r not in live_first]
    if camera_priority:
        cam = [
            r
            for r in live_first
            if "/dcim/camera/" in r[0].lower()
            or "/dcim/100andro/" in r[0].lower()
            or "/{}/".format(_MOBILE_FOLDER_CAMERA) in r[0]
            or r[0].rstrip("/").endswith("/{}".format(_MOBILE_FOLDER_CAMERA))
        ]
        other = [r for r in live_first if r not in cam]
        # Newest Camera shots first (just-recorded 3s clip + photo), then other
        cam.sort(key=lambda t: t[2], reverse=True)
        other.sort(key=lambda t: t[2], reverse=True)
        ordered = cam + other + trash_rows
    else:
        ordered = live_first + trash_rows
    done = 0
    for path, size, mtime in ordered:
        if done >= max_files:
            break
        if size > max_bytes_each:
            _dbg("Hot Vault skip huge file {} ({} bytes)".format(path, size))
            continue
        local_name = _hot_vault_local_name(path, size)
        local_path = os.path.join(vault, local_name)
        prev = index.get(path) or {}
        if (
            os.path.isfile(local_path)
            and int(prev.get("size") or 0) == size
            and abs(float(prev.get("mtime") or 0) - float(mtime)) < 1.5
        ):
            mapping[path] = local_path
            continue
        if progress_cb:
            progress_cb(min(99, int(5 + done * 90 / max(1, max_files))), 100)
        timeout = _pull_timeout_for_size(size)
        ok = client.pull(serial, path, local_path, timeout=timeout)
        if not ok or not os.path.isfile(local_path):
            continue
        got = os.path.getsize(local_path)
        if got < int(size * 0.95) and size > 1024 * 1024:
            _dbg("Hot Vault incomplete pull {} got={}/{}".format(path, got, size))
        index[path] = {
            "local": local_path,
            "size": size,
            "mtime": mtime,
            "pulled_at": time.time(),
            "name": path.rsplit("/", 1)[-1],
        }
        mapping[path] = local_path
        done += 1
        _dbg("Hot Vault saved {} -> {}".format(path, local_path))
    try:
        import json

        with open(index_path, "w", encoding="utf-8") as fh:
            json.dump(index, fh, ensure_ascii=False, indent=1)
    except Exception as exc:
        _dbg("Hot Vault index write: {}".format(exc))
    if progress_cb:
        progress_cb(100, 100)
    return mapping


def sync_hot_vault_once(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    minutes: int = 120,
    max_files: int = 40,
    max_bytes_each: int = 800 * 1024 * 1024,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    camera_priority: bool = True,
) -> Dict[str, str]:
    """Serialize vault copies so automatic protection cannot corrupt index.json."""
    with _HOT_VAULT_SYNC_LOCK:
        return _sync_hot_vault_once_impl(
            serial,
            client=client,
            minutes=minutes,
            max_files=max_files,
            max_bytes_each=max_bytes_each,
            progress_cb=progress_cb,
            camera_priority=camera_priority,
        )


def find_vault_by_size(
    serial: str, size: int, *, tolerance: int = 0
) -> Optional[str]:
    """Find a Hot Vault local file matching remote size (for trash-rename matching)."""
    vault = hot_vault_root(serial)
    index_path = os.path.join(vault, "index.json")
    if not os.path.isfile(index_path):
        return None
    try:
        import json

        with open(index_path, "r", encoding="utf-8") as fh:
            index = json.load(fh) or {}
    except Exception:
        return None
    for _remote, meta in index.items():
        sz = int((meta or {}).get("size") or 0)
        local = str((meta or {}).get("local") or "")
        if not local or not os.path.isfile(local):
            continue
        if abs(sz - size) <= max(0, tolerance):
            return local
    return None


def _vault_item_from_local(
    serial: str,
    remote_path: str,
    local_path: str,
    *,
    reason: str,
) -> Optional[RecoveredFile]:
    if not local_path or not os.path.isfile(local_path):
        return None
    name = remote_path.rsplit("/", 1)[-1]
    clean = strip_mediastore_trash_prefix(name)
    ext = clean.rsplit(".", 1)[-1].lower() if "." in clean else ""
    size = os.path.getsize(local_path)
    rec = RecoveredFile(
        file_name=clean or name,
        extension=ext,
        source_kind="mobile",
        original_path=remote_path,
        device_id=serial,
        local_cache_path=local_path,
        size_bytes=size,
        is_just_deleted=True,
        signature="hot_vault",
        meta_label=reason,
        event_kind="deleted",
    )
    try:
        rec.deleted_at_epoch = time.time()
        rec.deleted_at = format_datetime_stamp(datetime.now())
    except Exception:
        pass
    apply_sniff_to_item(rec)
    rec.integrity = INTEGRITY_EXCELLENT
    rec.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
    rec.integrity_score = 100
    rec.integrity_reason = (
        "Hot Vault PC copy — full bytes saved before/when delete was detected."
    )
    return rec


def dig_mobile_nobackup_remnants(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    cache_dir: Optional[str] = None,
    minutes: int = 180,
    days: int = 14,
    max_files: int = 80,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    seen: Optional[Set[str]] = None,
) -> List[RecoveredFile]:
    """
    No-PC-backup remnant dig (non-root, shared storage only).

    After recycle is emptied on FBE phones, full originals are usually gone.
    This still hunts low-odds leftovers:
      - Xiaomi gallery_disk_cache (full/micro/tiny/…) — often a JPEG preview
      - OEM / Google Photos caches
      - Hidden dotted media orphans
      - Any leftover .trashed/.pending anywhere under /sdcard

    Hits are labeled Partial / Cache remnant — never advertised as 100% original.
    """
    client = client or AdbClient()
    if not client.available():
        return []
    cache_dir = cache_dir or os.path.join(
        tempfile.gettempdir(), "wise_data_nobackup", serial
    )
    os.makedirs(cache_dir, exist_ok=True)
    caps = probe_mobile_capabilities(client, serial)
    oem = get_mobile_oem_profile(serial, client, caps=caps)
    results: List[RecoveredFile] = []
    seen_paths: Set[str] = seen if seen is not None else set()
    mins = max(5, int(minutes))
    day_win = max(1, int(days))
    cache_path_list = oem.cache_paths or list(MOBILE_GALLERY_DISK_CACHE_PATHS)

    def _emit(rec: RecoveredFile) -> None:
        key = rec.original_path or rec.local_cache_path or rec.file_name
        if key in seen_paths:
            return
        seen_paths.add(key)
        if "No-backup remnant" not in (rec.meta_label or ""):
            rec.meta_label = (
                (rec.meta_label + ", ") if rec.meta_label else ""
            ) + "No-backup remnant dig"
        _apply_mobile_truth_integrity(rec)
        results.append(rec)
        if found_cb:
            try:
                found_cb(rec)
            except Exception:
                pass

    def _pull(path: str, allow_cache: bool = True) -> None:
        if len(results) >= max_files:
            return
        if path in seen_paths:
            return
        rec = _mobile_pull_candidate(
            client,
            serial,
            path,
            cache_dir,
            allow_cache=allow_cache,
            force_accept=True,
            preview_only=True,
        )
        if rec:
            _emit(rec)

    def _list(root: str, match: str, limit: int) -> List[str]:
        return _shell_paths_mtime_sorted(
            client,
            serial,
            "'{}'".format(root),
            match_expr=match,
            limit=limit,
            prefer_printf=caps.find_printf if caps else None,
        )

    if progress_cb:
        progress_cb(10, 100)

    # 0) Phone-local shadow orphans (full originals, no PC backup required)
    try:
        for r in scan_phone_shadow_orphans(
            serial,
            client=client,
            cache_dir=os.path.join(cache_dir, "phone_shadow"),
            max_files=max(10, max_files // 2),
            found_cb=found_cb,
        ):
            key = r.original_path or r.local_cache_path or r.file_name
            if key in seen_paths:
                continue
            seen_paths.add(key)
            if "No-backup remnant" not in (r.meta_label or ""):
                r.meta_label = (
                    (r.meta_label + ", ") if r.meta_label else ""
                ) + "No-backup remnant dig"
            results.append(r)
    except Exception as exc:
        _dbg("nobackup phone shadow: {}".format(exc))

    # 0a) Vivo imgcache JPEG carve — only if no full-size photos already found
    try:
        if _has_full_resolution_photo_hits(results):
            _dbg("nobackup skip vivo imgcache — full photo hits present")
        else:
            for r in dig_vivo_imgcache(
                serial,
                client=client,
                cache_dir=os.path.join(cache_dir, "vivo_imgcache"),
                max_files=15,
                found_cb=found_cb,
            ):
                key = r.original_path or r.local_cache_path or r.file_name
                if key in seen_paths:
                    continue
                seen_paths.add(key)
                results.append(r)
    except Exception as exc:
        _dbg("nobackup vivo imgcache: {}".format(exc))

    # 0b) Vanished MediaStore video covers (Movies/.thumbnails/{id}.jpg)
    try:
        for r in dig_vanished_video_covers(
            serial,
            client=client,
            cache_dir=os.path.join(cache_dir, "video_covers"),
            max_files=20,
            found_cb=found_cb,
            seen=seen_paths,
        ):
            key = r.original_path or r.local_cache_path or r.file_name
            if key in seen_paths:
                continue
            seen_paths.add(key)
            results.append(r)
    except Exception as exc:
        _dbg("nobackup video covers: {}".format(exc))

    # 1) Ultra-recent gallery disk cache (-mmin) — per-brand paths from OEM profile
    if not caps or caps.android_data_readable:
        for cpath in cache_path_list:
            if len(results) >= max_files:
                break
            if "gallery_disk_cache" in cpath or "/cache/" in cpath:
                lim = 40
            else:
                lim = 25
            for p in _list(
                cpath,
                "-mmin -{} -size +8k".format(mins),
                lim,
            ):
                name = p.rsplit("/", 1)[-1]
                if name in ("journal", "journal.tmp") or name.endswith(".tmp"):
                    continue
                if name.endswith(".idx") or name.endswith(".bin"):
                    continue
                _pull(p, allow_cache=True)
            if "full_size" in cpath or "original_size" in cpath or "/preload" in cpath:
                for p in _list(
                    cpath,
                    "-mtime -{} -size +32k".format(day_win),
                    30,
                ):
                    name = p.rsplit("/", 1)[-1]
                    if name in ("journal", "journal.tmp") or name.endswith(".idx"):
                        continue
                    _pull(p, allow_cache=True)

    if progress_cb:
        progress_cb(45, 100)

    # 2) Other OEM / Google Photos caches
    if not caps or caps.android_data_readable:
        for cpath in MOBILE_MEDIA_CACHE_PATHS:
            if len(results) >= max_files:
                break
            for p in _list(
                cpath,
                "-mmin -{} -size +8k".format(mins),
                25,
            ):
                _pull(p, allow_cache=True)

    if progress_cb:
        progress_cb(65, 100)

    # 3) Hidden dotted media orphans (not Restored sync)
    roots = " ".join(
        "'{}'".format(r)
        for r in (
            "/sdcard/DCIM",
            "/sdcard/Pictures",
            "/sdcard/Movies",
            "/sdcard/Download",
        )
    )
    for p in _shell_paths_mtime_sorted(
        client,
        serial,
        roots,
        match_expr=(
            "-mmin -{} \\( -name '.*.mp4' -o -name '.*.mov' -o -name '.*.jpg' "
            "-o -name '.*.jpeg' -o -name '.*.png' -o -name '.*.webp' \\)".format(mins)
        ),
        limit=40,
        prefer_printf=caps.find_printf if caps else None,
    ):
        name = p.rsplit("/", 1)[-1]
        if _is_restored_sync_artifact(p, name):
            continue
        if name.startswith(".trashed") or name.startswith(".pending"):
            continue
        _pull(p, allow_cache=False)

    if progress_cb:
        progress_cb(80, 100)

    # 4) Leftover .trashed/.pending anywhere (emptied recycle may miss some)
    try:
        out = client.shell(
            serial,
            "find /sdcard /storage/emulated/0 -type f "
            "\\( -name '.trashed*' -o -name '.pending*' \\) "
            "-mmin -{} 2>/dev/null | head -n 120".format(max(mins, 24 * 60)),
            timeout=90,
        )
        for ln in out.splitlines():
            p = ln.strip()
            if p.startswith("/"):
                _pull(p, allow_cache=False)
    except Exception as exc:
        _dbg("nobackup trashed find: {}".format(exc))

    if progress_cb:
        progress_cb(100, 100)
    _dbg(
        "No-backup remnant dig: {} hit(s) (mmin={}, days={})".format(
            len(results), mins, day_win
        )
    )
    return results


def scan_mobile_just_deleted(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    minutes: int = MOBILE_JUST_DELETED_MINUTES,
    cache_dir: Optional[str] = None,
    max_files: int = 200,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    use_hot_vault: bool = True,
) -> List[RecoveredFile]:
    """
    Fast scan for media deleted / trashed recently (default ~7 days).

    1) Phone Shadow sync + orphans (on-phone copy — no PC backup needed)
    2) Hot Vault orphans (optional PC full copy) — 100%
    3) MediaStore is_trashed / is_pending (immediate after Gallery soft-delete)
    4) Fresh .trashed / .pending + OEM trash dirs (no mtime gate — soft-delete
       often keeps the photo's original taken date)
    5) No-backup remnant dig (gallery cache / video covers) — always run
    """
    client = client or AdbClient()
    if not client.available():
        return []
    cache_dir = cache_dir or os.path.join(
        tempfile.gettempdir(), "wise_data_just_deleted", serial
    )
    os.makedirs(cache_dir, exist_ok=True)
    results: List[RecoveredFile] = []
    seen: Set[str] = set()
    mins = max(1, int(minutes))
    limit = max(400, int(max_files or 400))
    oem = get_mobile_oem_profile(serial, client)
    # Detect missing cut/head/sort BEFORE any find|sort|cut pipelines
    shell_caps = probe_mobile_shell_caps(client, serial, force=True)

    def _emit(rec: RecoveredFile) -> None:
        if len(results) >= limit:
            return
        if not rec.device_id:
            rec.device_id = serial
        if filter_mobile_hits_for_usb_serial([rec], serial, drop_cache=True):
            pass
        else:
            return
        key = rec.original_path or rec.local_cache_path or rec.file_name
        if key in seen:
            return
        if rec.original_path and not is_plausible_android_path(rec.original_path):
            if not (rec.local_cache_path and os.path.isfile(rec.local_cache_path)):
                return
        seen.add(key)
        results.append(rec)
        if found_cb:
            try:
                found_cb(rec)
            except Exception:
                pass

    if progress_cb:
        progress_cb(5, 100)

    # Capture still-live media before orphan passes (two rounds = higher catch rate)
    try:
        for round_i in range(2):
            prot = protect_live_camera_now(
                serial,
                client=client,
                max_files=160 if round_i == 0 else 80,
                max_bytes_each=2 * 1024 * 1024 * 1024,
            )
            _dbg(
                "just-deleted pre-scan protect round{}: seen={} vaulted={} shadowed={}".format(
                    round_i + 1,
                    prot.get("seen"),
                    prot.get("vaulted"),
                    prot.get("shadowed"),
                )
            )
            if int(prot.get("vaulted") or 0) == 0 and int(prot.get("shadowed") or 0) == 0:
                break
    except Exception as exc:
        _dbg("just-deleted pre-scan camera protect: {}".format(exc))

    # Hot Vault disk orphans FIRST — 1–10 min deletes land here after auto-protection
    try:
        for rec in scan_hot_vault_disk_orphans(
            serial,
            client=client,
            max_files=min(limit, 600),
            minutes=max(mins, 24 * 60),
            found_cb=found_cb,
        ):
            _emit(rec)
    except Exception as exc:
        _dbg("just-deleted hot-vault disk: {}".format(exc))

    # Phone-local shadow — skip live sync on legacy (auto-protect handles it)
    if not shell_caps.legacy:
        try:
            n = sync_phone_shadow_once(
                serial, client=client, minutes=max(mins, 180), max_files=80
            )
            _dbg("Just-deleted phone shadow synced {}".format(n))
        except Exception as exc:
            _dbg("just-deleted phone shadow sync: {}".format(exc))

    try:
        for r in scan_phone_shadow_orphans(
            serial,
            client=client,
            cache_dir=os.path.join(cache_dir, "phone_shadow"),
            max_files=min(limit, 500),
            found_cb=found_cb,
            orphans_only=True,
        ):
            _emit(r)
    except Exception as exc:
        _dbg("just-deleted phone shadow orphans: {}".format(exc))

    if shell_caps.legacy or not shell_caps.has_find or not shell_caps.can_pipe_sort_cut:
        _dbg(
            "Just-deleted legacy fast-complete: {} hit(s)".format(len(results))
        )
        if progress_cb:
            progress_cb(100, 100)
        return sort_recovered_by_timeline(
            filter_mobile_hits_for_usb_serial(results, serial, drop_cache=True)
        )

    # TODAY deleted photos (all image types)
    try:
        for rec in hunt_today_deleted_images(
            client,
            serial,
            cache_dir=os.path.join(cache_dir, "today_png"),
            max_files=min(limit, 400),
            prefer_png=False,
            found_cb=found_cb,
        ):
            _emit(rec)
    except Exception as exc:
        _dbg("just-deleted today png hunt: {}".format(exc))

    # No shared PC scan-cache mine — mixes other USB phones' files.

    # Legacy phones: ls-walk + full enumerate first (png/jpg .trashed included)
    try:
        for p in enumerate_mobile_orphan_paths(client, serial, limit=max(400, limit)):
            name = p.rsplit("/", 1)[-1]
            if _is_restored_sync_artifact(p, name):
                continue
            rec = _mobile_pull_candidate(
                client,
                serial,
                p,
                cache_dir,
                allow_cache=False,
                force_accept=True,
                preview_only=True,
            )
            if rec:
                if "Just Deleted" not in (rec.meta_label or ""):
                    rec.meta_label = (
                        (rec.meta_label + ", ") if rec.meta_label else ""
                    ) + "Just Deleted"
                _apply_mobile_truth_integrity(rec)
                _emit(rec)
    except Exception as exc:
        _dbg("just-deleted enumerate: {}".format(exc))

    if shell_caps.legacy or not shell_caps.has_find or not shell_caps.can_pipe_sort_cut:
        try:
            walk_dirs = list(mobile_camera_dirs_for_device(client, serial))
            walk_dirs.extend(list(oem.trash_paths or [])[:25])
            walk_dirs.extend(
                [
                    "{}/DCIM".format(shell_caps.storage_root.rstrip("/")),
                    "{}/Pictures".format(shell_caps.storage_root.rstrip("/")),
                    "/sdcard/DCIM",
                    "/sdcard/Pictures",
                    "/sdcard/Download",
                    "/sdcard/DCIM/.globalTrash",
                ]
            )
            seen_d: Set[str] = set()
            for d in walk_dirs:
                if not d or d in seen_d:
                    continue
                seen_d.add(d)
                for path in adb_list_dir(client, serial, d, files_only=True):
                    name = path.rsplit("/", 1)[-1]
                    if name.startswith(".trashed") or name.startswith(".pending") or (
                        _mobile_is_deleted_orphan(name, path, allow_cache=False)
                    ):
                        rec = _mobile_pull_candidate(
                            client,
                            serial,
                            path,
                            cache_dir,
                            allow_cache=False,
                            force_accept=True,
                            preview_only=True,
                        )
                        if rec:
                            if "Just Deleted" not in (rec.meta_label or ""):
                                rec.meta_label = (
                                    (rec.meta_label + ", ") if rec.meta_label else ""
                                ) + "Just Deleted (legacy list)"
                            _apply_mobile_truth_integrity(rec)
                            _emit(rec)
                for path in adb_list_dir_recursive(client, serial, d, limit=100):
                    name = path.rsplit("/", 1)[-1]
                    if name.startswith(".trashed") or name.startswith(".pending"):
                        rec = _mobile_pull_candidate(
                            client,
                            serial,
                            path,
                            cache_dir,
                            allow_cache=False,
                            force_accept=True,
                            preview_only=True,
                        )
                        if rec:
                            _apply_mobile_truth_integrity(rec)
                            _emit(rec)
        except Exception as exc:
            _dbg("just-deleted legacy walk: {}".format(exc))

    # Always refresh Hot Vault for the last window — if the user has not
    # deleted yet, this captures the just-shot photo/3s video for 100% recovery.
    if use_hot_vault:
        try:
            sync_hot_vault_once(
                serial,
                client=client,
                minutes=max(mins, 30),
                max_files=20,
                camera_priority=True,
                progress_cb=None,
            )
        except Exception as exc:
            _dbg("just-deleted pre-vault: {}".format(exc))

    # --- Hot Vault: files we already copied that vanished from the phone ---
    if use_hot_vault:
        vault = hot_vault_root(serial)
        index_path = os.path.join(vault, "index.json")
        index: Dict[str, Any] = {}
        if os.path.isfile(index_path):
            try:
                import json

                with open(index_path, "r", encoding="utf-8") as fh:
                    index = json.load(fh) or {}
            except Exception:
                index = {}
        cutoff = time.time() - mins * 60
        for remote, meta in list(index.items()):
            local = str((meta or {}).get("local") or "")
            if not local or not os.path.isfile(local):
                continue
            pulled_at = float((meta or {}).get("pulled_at") or 0)
            # Still consider older vault entries if remote is gone (just deleted)
            exists = "YES" in client.shell(
                serial,
                "if [ -e '{}' ]; then echo YES; fi".format(
                    remote.replace("'", "'\\''")
                ),
                timeout=10,
            )
            name = remote.rsplit("/", 1)[-1]
            is_trash_name = name.startswith(".trashed") or name.startswith(".pending")
            if exists and not is_trash_name:
                continue  # still live on phone — not a delete hit
            if exists and is_trash_name:
                # Still on phone as trash — also list via pull path below
                pass
            elif not exists:
                if pulled_at and pulled_at < cutoff - 3600:
                    # Very old vault entry, skip unless within window of last pull
                    continue
                rec = _vault_item_from_local(
                    serial,
                    remote,
                    local,
                    reason="Hot Vault — phone file gone, PC full copy ready (just deleted)",
                )
                if rec:
                    _emit(rec)
                    if len(results) >= max_files:
                        return sort_recovered_by_timeline(results)

    if progress_cb:
        progress_cb(20, 100)

    # --- MediaStore is_trashed / is_pending (Gallery soft-delete, immediate) ---
    # Many OEMs flag the DB before/without renaming; this is the fastest path
    # after the user deletes in Photos/Gallery.
    try:
        for remote_path in _mediastore_trashed_paths(client, serial):
            if len(results) >= max_files:
                break
            name = remote_path.rsplit("/", 1)[-1]
            if _is_restored_sync_artifact(remote_path, name):
                continue
            vault = hot_vault_root(serial)
            size_guess, _mt = _adb_remote_stat(client, serial, remote_path)
            local_guess = os.path.join(
                vault, _hot_vault_local_name(remote_path, size_guess or 0)
            )
            if not (
                os.path.isfile(local_guess)
                and size_guess
                and os.path.getsize(local_guess) >= int(size_guess * 0.9)
            ):
                alt = find_vault_by_size(serial, size_guess) if size_guess else None
                if alt:
                    local_guess = alt
            if (
                size_guess
                and os.path.isfile(local_guess)
                and os.path.getsize(local_guess) >= int(size_guess * 0.9)
            ):
                rec = _vault_item_from_local(
                    serial,
                    remote_path,
                    local_guess,
                    reason="Just Deleted + Hot Vault (MediaStore trash)",
                )
                if rec:
                    _emit(rec)
                    continue
            rec = _mobile_pull_candidate(
                client,
                serial,
                remote_path,
                cache_dir,
                allow_cache=False,
                force_accept=True,
                preview_only=True,
            )
            if not rec:
                continue
            clean = strip_mediastore_trash_prefix(name)
            if clean and clean != name:
                rec.file_name = clean
            _mark_mediastore_trash_times(rec, name, float(rec.modified_at_epoch or 0))
            if "Just Deleted" not in (rec.meta_label or ""):
                rec.meta_label = (
                    (rec.meta_label + ", ") if rec.meta_label else ""
                ) + "Just Deleted (MediaStore)"
            _apply_mobile_truth_integrity(rec)
            _emit(rec)
    except Exception as exc:
        _dbg("just-deleted MediaStore: {}".format(exc))

    if progress_cb:
        progress_cb(35, 100)

    # --- Fresh MediaStore trash names / OEM trash dirs (no mtime gate) ---
    rows = list_mobile_hot_media(client, serial, minutes=max(mins, 180))
    for path, size, mtime in rows:
        if len(results) >= max_files:
            break
        name = path.rsplit("/", 1)[-1]
        path_l = path.lower()
        is_trash = (
            name.startswith(".trashed")
            or name.startswith(".pending")
            or "/.globaltrash/" in path_l
            or "/vivogallery/trash" in path_l
            or ("/com.vivo.gallery/" in path_l and "/trash" in path_l)
            or _mobile_is_deleted_orphan(name, path, allow_cache=False)
            or (
                name.startswith(".")
                and any(
                    name.lower().endswith("." + e) for e in (IMAGE_EXTS | VIDEO_EXTS)
                )
                and (
                    "/trash" in path_l
                    or "/recycle" in path_l
                    or "/globaltrash" in path_l
                )
            )
        )
        if not is_trash:
            continue
        # Prefer vault full copy when available (path or size match)
        vault = hot_vault_root(serial)
        local_guess = os.path.join(vault, _hot_vault_local_name(path, size))
        if not (os.path.isfile(local_guess) and os.path.getsize(local_guess) >= int(size * 0.9)):
            alt = find_vault_by_size(serial, size)
            if alt:
                local_guess = alt
        if os.path.isfile(local_guess) and os.path.getsize(local_guess) >= int(size * 0.9):
            rec = _vault_item_from_local(
                serial,
                path,
                local_guess,
                reason="Just Deleted + Hot Vault full copy",
            )
            if rec:
                _emit(rec)
                continue
        rec = _mobile_pull_candidate(
            client,
            serial,
            path,
            cache_dir,
            allow_cache=False,
            force_accept=True,
            preview_only=True,
        )
        if not rec:
            continue
        clean = strip_mediastore_trash_prefix(name)
        if clean and clean != name:
            rec.file_name = clean
        _mark_mediastore_trash_times(rec, name, mtime)
        if "Just Deleted" not in (rec.meta_label or ""):
            tag = "Just Deleted (last {} min window)".format(mins)
            if "/vivogallery/" in path_l or "vivo" in path_l:
                tag = "Just Deleted · Vivo Gallery trash"
            rec.meta_label = (
                (rec.meta_label + ", ") if rec.meta_label else ""
            ) + tag
        _apply_mobile_truth_integrity(rec)
        _emit(rec)

    # Universal OEM trash sweep (all brands — no mtime gate on trash dirs)
    try:
        for r in sweep_oem_gallery_trash(
            serial,
            client=client,
            cache_dir=os.path.join(cache_dir, "oem_trash"),
            max_files=max(60, max_files - len(results)),
            minutes=None,
            profile=oem,
            found_cb=found_cb,
            seen=seen,
            tag_suffix="Just Deleted",
        ):
            _emit(r)
    except Exception as exc:
        _dbg("just-deleted oem sweep: {}".format(exc))

    # Vivo / legacy: skip gallery imgcache — those are thumbnails, not originals.
    # User asked not to surface cache hits in scan results.

    if progress_cb:
        progress_cb(80, 100)

    # Quick vault sync of any brand-new trash we might have missed pulling fully
    if use_hot_vault:
        try:
            sync_hot_vault_once(
                serial, client=client, minutes=mins, max_files=15, progress_cb=None
            )
        except Exception as exc:
            _dbg("just-deleted vault sync: {}".format(exc))

    if progress_cb:
        progress_cb(85, 100)

    # Always dig no-backup remnants (gallery cache etc.) — even when recycle emptied
    # and Hot Vault was never used. Odds are low for full video; photos may leave JPEG cache.
    try:
        seen_keys: Set[str] = {
            (r.original_path or r.local_cache_path or r.file_name) for r in results
        }
        rem = dig_mobile_nobackup_remnants(
            serial,
            client=client,
            cache_dir=os.path.join(cache_dir, "nobackup"),
            minutes=max(mins * 4, 120),
            days=7,
            max_files=max(40, max_files - len(results)),
            progress_cb=None,
            found_cb=found_cb,
            seen=seen_keys,
        )
        for r in rem:
            if len(results) >= max_files:
                break
            key = r.original_path or r.local_cache_path or r.file_name
            if key in seen_keys:
                continue
            seen_keys.add(key)
            results.append(r)
    except Exception as exc:
        _dbg("just-deleted nobackup dig: {}".format(exc))

    if progress_cb:
        progress_cb(100, 100)
    _dbg("Just-deleted scan: {} hit(s) in last {} min".format(len(results), mins))
    return sort_recovered_by_timeline(
        filter_mobile_hits_for_usb_serial(results, serial, drop_cache=True)
    )


def run_hot_vault_guard(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    duration_sec: int = 600,
    poll_sec: float = 2.0,
    vault_minutes: int = 180,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> List[RecoveredFile]:
    """
    Perfect just-deleted workflow (non-root):

      Phase A — vault recent Camera/Movies media to PC NOW
      Phase B — watch for vanished vaulted files + new .trashed/.pending
      Emit Hot Vault hits as 100% recoverable immediately
    """
    client = client or AdbClient()
    if not client.available():
        return []
    stop_event = stop_event or threading.Event()
    results: List[RecoveredFile] = []
    seen_emit: Set[str] = set()

    def _emit(rec: RecoveredFile) -> None:
        key = rec.original_path or rec.local_cache_path or rec.file_name
        if key in seen_emit:
            return
        seen_emit.add(key)
        results.append(rec)
        if found_cb:
            try:
                found_cb(rec)
            except Exception:
                pass

    if progress_cb:
        progress_cb(3, 100)
    _dbg("Hot Vault Guard: initial sync...")
    mapping = sync_hot_vault_once(
        serial,
        client=client,
        minutes=vault_minutes,
        max_files=30,
        progress_cb=lambda d, t: progress_cb(min(40, 3 + int(d * 0.35)), 100)
        if progress_cb
        else None,
    )
    known_live = set(mapping.keys())
    trash_seen = set(snapshot_mobile_trash_paths(client, serial).keys())
    started = time.time()
    _dbg(
        "Hot Vault Guard watching {} vaulted path(s) for {}s".format(
            len(known_live), duration_sec
        )
    )

    while not stop_event.is_set():
        elapsed = time.time() - started
        if elapsed >= duration_sec:
            break
        if progress_cb:
            pct = int(40 + min(59, (elapsed / max(1, duration_sec)) * 59))
            progress_cb(pct, 100)
        time.sleep(max(0.8, float(poll_sec)))

        # Refresh vault for newly shot videos
        try:
            new_map = sync_hot_vault_once(
                serial, client=client, minutes=30, max_files=10, progress_cb=None
            )
            known_live.update(new_map.keys())
        except Exception:
            pass

        # Vanished vaulted live files → 100% recover from PC
        for remote in list(known_live):
            name = remote.rsplit("/", 1)[-1]
            if name.startswith(".trashed") or name.startswith(".pending"):
                continue
            exists = "YES" in client.shell(
                serial,
                "if [ -e '{}' ]; then echo YES; fi".format(
                    remote.replace("'", "'\\''")
                ),
                timeout=10,
            )
            if exists:
                continue
            vault = hot_vault_root(serial)
            # resolve local from index
            index_path = os.path.join(vault, "index.json")
            local = ""
            try:
                import json

                with open(index_path, "r", encoding="utf-8") as fh:
                    idx = json.load(fh) or {}
                local = str((idx.get(remote) or {}).get("local") or "")
            except Exception:
                local = ""
            if not local or not os.path.isfile(local):
                continue
            rec = _vault_item_from_local(
                serial,
                remote,
                local,
                reason="Hot Vault Guard — detected delete, PC copy 100% ready",
            )
            if rec:
                _emit(rec)

        # New trash names
        trash_now = snapshot_mobile_trash_paths(client, serial)
        for path, size in trash_now.items():
            if path in trash_seen:
                continue
            trash_seen.add(path)
            vault = hot_vault_root(serial)
            local = os.path.join(vault, _hot_vault_local_name(path, size))
            # Also try matching by size to a vaulted live file
            if not os.path.isfile(local):
                try:
                    import json

                    with open(os.path.join(vault, "index.json"), "r", encoding="utf-8") as fh:
                        idx = json.load(fh) or {}
                    for _rp, meta in idx.items():
                        if int((meta or {}).get("size") or 0) == size:
                            cand = str((meta or {}).get("local") or "")
                            if cand and os.path.isfile(cand):
                                local = cand
                                break
                except Exception:
                    pass
            if os.path.isfile(local) and os.path.getsize(local) >= int(size * 0.9):
                rec = _vault_item_from_local(
                    serial,
                    path,
                    local,
                    reason="Hot Vault Guard — trash rename matched full PC copy",
                )
                if rec:
                    _emit(rec)
                    continue
            # Pull trash file from phone
            cache = os.path.join(vault, "live_trash")
            os.makedirs(cache, exist_ok=True)
            rec = _mobile_pull_candidate(
                client,
                serial,
                path,
                cache,
                allow_cache=False,
                force_accept=True,
                preview_only=False if size <= QUICK_FULL_PULL_MAX else True,
            )
            if rec:
                if "Hot Vault Guard" not in (rec.meta_label or ""):
                    rec.meta_label = (
                        (rec.meta_label + ", ") if rec.meta_label else ""
                    ) + "Hot Vault Guard trash capture"
                _apply_mobile_truth_integrity(rec)
                _emit(rec)

    if progress_cb:
        progress_cb(100, 100)
    _dbg("Hot Vault Guard done: {} capture(s)".format(len(results)))
    return sort_recovered_by_timeline(results)


def watch_mobile_deletes(
    serial: str,
    *,
    client: Optional[AdbClient] = None,
    duration_sec: int = 180,
    poll_sec: float = 1.5,
    cache_dir: Optional[str] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> List[RecoveredFile]:
    """
    Delete Guard: poll shared storage for NEW .trashed/.pending/globalTrash files
    while the user deletes a video on the phone. Auto-previews each new hit.

    This is the reliable non-root path for \"just deleted\" on HyperOS: Gallery's
    private Recently Deleted is not readable via ADB, but MediaStore trash renames
    land as .trashed-* / .pending-* on /sdcard and are capturable immediately.
    """
    client = client or AdbClient()
    if not client.available():
        return []
    cache_dir = cache_dir or os.path.join(
        tempfile.gettempdir(), "wise_data_delete_guard", serial
    )
    os.makedirs(cache_dir, exist_ok=True)
    stop_event = stop_event or threading.Event()
    baseline = snapshot_mobile_trash_paths(client, serial)
    results: List[RecoveredFile] = []
    seen: Set[str] = set(baseline.keys())
    started = time.time()
    _dbg(
        "Delete Guard start: baseline={} paths, duration={}s".format(
            len(baseline), duration_sec
        )
    )
    while not stop_event.is_set():
        elapsed = time.time() - started
        if elapsed >= duration_sec:
            break
        if progress_cb:
            pct = int(min(99, (elapsed / max(1, duration_sec)) * 100))
            progress_cb(pct, 100)
        time.sleep(max(0.5, float(poll_sec)))
        current = snapshot_mobile_trash_paths(client, serial)
        for path, size in current.items():
            if path in seen:
                continue
            seen.add(path)
            _dbg("Delete Guard NEW: {} ({} bytes)".format(path, size))
            rec = _mobile_pull_candidate(
                client,
                serial,
                path,
                cache_dir,
                allow_cache=False,
                force_accept=True,
                preview_only=True,
            )
            if not rec:
                continue
            if "Delete Guard capture" not in (rec.meta_label or ""):
                rec.meta_label = (
                    (rec.meta_label + ", ") if rec.meta_label else ""
                ) + "Delete Guard capture"
            _apply_mobile_truth_integrity(rec)
            results.append(rec)
            if found_cb:
                try:
                    found_cb(rec)
                except Exception:
                    pass
    if progress_cb:
        progress_cb(100, 100)
    _dbg("Delete Guard done: captured={}".format(len(results)))
    return results


def _is_windows_junk_media_name(name: str) -> bool:
    """True for shell/notification icon caches the user never intentionally deleted."""
    n = (name or "").lower()
    if not n:
        return True
    junk_tokens = (
        "notifyicongenerated",
        "notifyicon",
        "aumid",
        "iconcache",
        "thumbcache",
        "explorer_icon",
        "shellicon",
        "toastlogo",
        "tilelogo",
        "favicon",
        "jumplist",
        "immersive",
        "edge_logo",
        "msedge",
        "chromium",
        "wise_preview_",
        "wise_pc_",
        "wise_pytsk",
        "wise_mft",
        "session_pc_",
        "session_mobile_",
        "write_test",
        ".write_test",
    )
    if any(tok in n for tok in junk_tokens):
        return True
    # Our own scan cache renames: tmp_12_tmp_4_NotifyIcon...
    if re.match(r"^tmp_\d+_tmp_\d+_", n):
        return True
    if re.match(r"^tmp_\d+_", n) and any(tok in n for tok in junk_tokens):
        return True
    return False


def _is_windows_junk_media_item(item: RecoveredFile) -> bool:
    name = item.file_name or ""
    path = item.original_path or item.local_cache_path or ""
    if _is_windows_junk_media_name(name) or _is_windows_junk_media_name(os.path.basename(path)):
        return True
    # Tiny images from Temp are almost never user photos
    if (item.signature or "") == "temp_recent":
        edge = max(int(item.width or 0), int(item.height or 0))
        if edge > 0 and edge <= 128:
            return True
        if int(item.size_bytes or 0) > 0 and int(item.size_bytes or 0) < 16 * 1024:
            if (item.extension or "").lower() in IMAGE_EXTS:
                return True
    return False


def filter_user_relevant_pc_hits(items: Sequence[RecoveredFile]) -> List[RecoveredFile]:
    """Drop Windows icon/temp junk that was flooding Quick Scan with fake 'Just Deleted' rows."""
    out: List[RecoveredFile] = []
    for it in items:
        if _is_windows_junk_media_item(it):
            continue
        out.append(it)
    return out


def _iter_recent_files_under(root: str, max_age_hours: float = RECENT_HOURS) -> Iterator[str]:
    """Yield file paths under root modified within max_age_hours."""
    if not root or not os.path.isdir(root):
        _dbg("PC folder missing/inaccessible: {}".format(root))
        return
    cutoff = datetime.now().timestamp() - (max_age_hours * 3600.0)
    _dbg("PC walking recent files (<= {}h): {}".format(int(max_age_hours), root))
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [
                d
                for d in dirnames
                if d.lower()
                not in ("system volume information", "windows", "program files", "program files (x86)")
            ]
            for fn in filenames:
                path = os.path.join(dirpath, fn)
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                if st.st_mtime < cutoff and st.st_ctime < cutoff:
                    continue
                yield path
    except OSError as exc:
        _dbg("PC walk DENIED for {}: {}".format(root, exc))


def parse_recycle_i_file(i_path: str) -> Optional[Dict[str, Any]]:
    """
    Parse a Windows Vista+ Recycle Bin $I metadata file.

    Returns dict with keys: version, size, deleted_at (datetime), original_path,
    or None on failure.
    """
    try:
        with open(i_path, "rb") as fh:
            data = fh.read()
    except OSError:
        return None
    if len(data) < 28:
        return None
    try:
        version = struct.unpack_from("<Q", data, 0)[0]
        size = struct.unpack_from("<Q", data, 8)[0]
        ft = struct.unpack_from("<Q", data, 16)[0]
        deleted_at = filetime_to_datetime(ft)
        if version >= 2:
            nchars = struct.unpack_from("<I", data, 24)[0]
            nchars = max(0, min(int(nchars), (len(data) - 28) // 2))
            raw = data[28 : 28 + nchars * 2]
            original = raw.decode("utf-16-le", errors="replace").rstrip("\x00")
        else:
            original = (
                data[24 : 24 + 520]
                .decode("utf-16-le", errors="replace")
                .split("\x00", 1)[0]
            )
        original = (original or "").strip()
        if not original:
            return None
        return {
            "version": int(version),
            "size": int(size),
            "deleted_at": deleted_at,
            "original_path": original,
        }
    except Exception:
        return None


def _recycle_pair_id(name: str) -> str:
    """$IABC123.ext / $RABC123.ext -> ABC123 (shared id)."""
    base = os.path.basename(name)
    if len(base) < 3:
        return ""
    if base[0] == "$" and base[1] in "IRir":
        rest = base[2:]
        # strip extension for matching
        stem = rest.rsplit(".", 1)[0] if "." in rest else rest
        return stem.upper()
    return ""


def _path_on_volume(path: str, letter: str) -> bool:
    """True when ``path`` lives on the selected drive letter (or path has no drive)."""
    vol = volume_letter(path)
    want = (letter or "C").upper().rstrip(":")
    if not vol:
        return True
    return vol.upper() == want


def _dedup_key_recovered(item: RecoveredFile) -> Tuple[Any, ...]:
    """Stable merge key — never collapse distinct MFT records or recycle paths."""
    sig = (item.signature or "").lower()
    off = int(item.disk_offset or -1)
    epoch = float(item.deleted_at_epoch or item.taken_at_epoch or 0.0)
    path = os.path.normcase(item.original_path or item.local_cache_path or "")
    chk = (item.checksum or "")[:16]
    if sig in ("recycle_bin", "temp_recent", "hot_vault"):
        return ("path", path, int(item.size_bytes or 0), item.file_name or "")
    if sig == "mft":
        return ("mft", off, item.file_name or "", int(item.size_bytes or 0), epoch)
    if sig == "pytsk_unalloc":
        return ("pytsk", path, off, int(item.size_bytes or 0))
    return ("generic", path, off, item.file_name or "", int(item.size_bytes or 0), chk, sig)


def merge_unique_recovered(
    existing: Sequence[RecoveredFile],
    new_items: Iterable[RecoveredFile],
) -> List[RecoveredFile]:
    keys = {_dedup_key_recovered(r) for r in existing}
    out = list(existing)
    for hit in new_items:
        key = _dedup_key_recovered(hit)
        if key in keys:
            continue
        keys.add(key)
        out.append(hit)
    return out


def _parent_mft_ref_from_fn_value(value: bytes) -> int:
    if len(value) < 8:
        return 0
    ref = struct.unpack("<Q", value[0:8])[0]
    return int(ref & 0xFFFFFFFFFFFF)


def _resolve_mft_original_path(
    parent_ref: int,
    file_name: str,
    index_map: Dict[int, Tuple[str, int]],
    vol_letter: str,
) -> str:
    """Best-effort NTFS parent-chain path for a deleted MFT record."""
    parts: List[str] = []
    cur = int(parent_ref or 0)
    visited: Set[int] = set()
    for _ in range(64):
        if cur in (0, 5) or cur in visited:
            break
        visited.add(cur)
        entry = index_map.get(cur)
        if not entry:
            break
        name, parent = entry
        if name in (".", ".."):
            break
        parts.append(name)
        cur = parent
    parts.reverse()
    letter = (vol_letter or "C").rstrip(":").upper()
    if parts:
        return "{}:\\{}\\{}".format(letter, "\\".join(parts), file_name)
    if file_name:
        return "{}:\\{}".format(letter, file_name)
    return ""


def _is_desktop_path(path: str) -> bool:
    p = (path or "").replace("/", "\\").lower()
    return "\\desktop\\" in p or p.endswith("\\desktop") or "\\onedrive\\desktop\\" in p


def _user_desktop_dirs() -> List[str]:
    dirs: List[str] = []
    home = os.path.expanduser("~")
    for cand in (
        os.path.join(home, "Desktop"),
        os.path.join(home, "OneDrive", "Desktop"),
        os.path.join(os.environ.get("USERPROFILE", ""), "Desktop"),
        os.path.join(os.environ.get("PUBLIC", r"C:\Users\Public"), "Desktop"),
    ):
        if cand and os.path.isdir(cand):
            ap = os.path.normcase(os.path.abspath(cand))
            if ap not in {os.path.normcase(x) for x in dirs}:
                dirs.append(cand)
    return dirs


def pc_desktop_vault_root() -> str:
    base = choose_safe_recovery_dir("C:")
    root = os.path.join(base, "HotVault", "Desktop")
    os.makedirs(root, exist_ok=True)
    return root


def _pc_vault_index_path() -> str:
    return os.path.join(pc_desktop_vault_root(), "index.json")


def _load_pc_vault_index() -> Dict[str, Any]:
    path = _pc_vault_index_path()
    if not os.path.isfile(path):
        return {}
    try:
        import json

        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh) or {}
    except Exception:
        return {}


def _save_pc_vault_index(index: Dict[str, Any]) -> None:
    try:
        import json

        with open(_pc_vault_index_path(), "w", encoding="utf-8") as fh:
            json.dump(index, fh, ensure_ascii=False, indent=1)
    except Exception as exc:
        _dbg("PC vault index write: {}".format(exc))


def sync_pc_desktop_vault_once(
    *,
    max_files: int = 80,
    max_bytes_each: int = 500 * 1024 * 1024,
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> Dict[str, str]:
    """
    Copy current Desktop files into PC Hot Vault (pre-Shift+Delete protection).
    Returns map abs_path -> vault_local_path.
    """
    vault = pc_desktop_vault_root()
    index = _load_pc_vault_index()
    mapping: Dict[str, str] = {}
    files: List[str] = []
    for desk in _user_desktop_dirs():
        try:
            for name in os.listdir(desk):
                path = os.path.join(desk, name)
                if os.path.isfile(path):
                    files.append(path)
        except OSError:
            continue
    # Newest first
    def _mtime(p: str) -> float:
        try:
            return os.path.getmtime(p)
        except OSError:
            return 0.0

    files.sort(key=_mtime, reverse=True)
    done = 0
    for path in files:
        if done >= max_files:
            break
        try:
            size = os.path.getsize(path)
        except OSError:
            continue
        if size <= 0 or size > max_bytes_each:
            continue
        ap = os.path.normcase(os.path.abspath(path))
        digest = hashlib.sha1(
            "{}:{}".format(ap, size).encode("utf-8", errors="replace")
        ).hexdigest()[:10]
        safe = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", os.path.basename(path)) or "file"
        local = os.path.join(vault, "{}_{}".format(digest, safe))
        prev = index.get(ap) or {}
        mtime = _mtime(path)
        if (
            os.path.isfile(local)
            and int(prev.get("size") or 0) == size
            and abs(float(prev.get("mtime") or 0) - mtime) < 1.0
        ):
            mapping[ap] = local
            continue
        if progress_cb:
            progress_cb(min(99, int(5 + done * 90 / max(1, max_files))), 100)
        try:
            shutil.copy2(path, local)
        except OSError as exc:
            _dbg("Desktop vault copy failed {}: {}".format(path, exc))
            continue
        index[ap] = {
            "local": local,
            "size": size,
            "mtime": mtime,
            "pulled_at": time.time(),
            "name": os.path.basename(path),
            "desktop": os.path.dirname(path),
        }
        mapping[ap] = local
        done += 1
    _save_pc_vault_index(index)
    if progress_cb:
        progress_cb(100, 100)
    _dbg("PC Desktop Hot Vault synced {} file(s)".format(len(mapping)))
    return mapping


def run_pc_desktop_guard(
    *,
    duration_sec: int = 600,
    poll_sec: float = 1.5,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    stop_event: Optional[threading.Event] = None,
    also_mft_scan: bool = True,
    volume: str = "C:",
) -> List[RecoveredFile]:
    """
    100% Shift+Delete path for Desktop:

      1) Vault all Desktop files to PC Hot Vault NOW
      2) Watch for vanished Desktop files → emit Excellent vault hits
      3) Optionally run just-deleted MFT extract (admin) as secondary net
    """
    stop_event = stop_event or threading.Event()
    results: List[RecoveredFile] = []
    seen: Set[str] = set()

    def _emit(rec: RecoveredFile) -> None:
        key = rec.original_path or rec.local_cache_path or rec.file_name
        if key in seen:
            return
        seen.add(key)
        results.append(rec)
        if found_cb:
            try:
                found_cb(rec)
            except Exception:
                pass

    if progress_cb:
        progress_cb(5, 100)
    mapping = sync_pc_desktop_vault_once(
        max_files=100,
        progress_cb=lambda d, t: progress_cb(min(35, 5 + int(d * 0.3)), 100)
        if progress_cb
        else None,
    )
    known = set(mapping.keys())
    started = time.time()
    _dbg("PC Desktop Guard watching {} file(s)".format(len(known)))

    while not stop_event.is_set():
        elapsed = time.time() - started
        if elapsed >= duration_sec:
            break
        if progress_cb:
            progress_cb(int(35 + min(50, elapsed / max(1, duration_sec) * 50)), 100)
        time.sleep(max(0.5, float(poll_sec)))

        # Refresh vault for newly created desktop files
        try:
            new_map = sync_pc_desktop_vault_once(max_files=40, progress_cb=None)
            known.update(new_map.keys())
        except Exception:
            pass

        index = _load_pc_vault_index()
        for ap in list(known):
            if os.path.isfile(ap):
                continue
            meta = index.get(ap) or {}
            local = str(meta.get("local") or "")
            if not local or not os.path.isfile(local):
                continue
            name = str(meta.get("name") or os.path.basename(ap))
            ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            size = os.path.getsize(local)
            rec = RecoveredFile(
                file_name=name,
                extension=ext,
                size_bytes=size,
                source_kind="pc",
                original_path=ap,
                local_cache_path=local,
                signature="hot_vault",
                is_just_deleted=True,
                event_kind="deleted",
                meta_label="Desktop Hot Vault — Shift+Delete caught, 100% PC copy",
                source_volume=(volume_letter(volume) or "C") + ":",
            )
            try:
                rec.deleted_at_epoch = time.time()
                rec.deleted_at = format_datetime_stamp(datetime.now())
            except Exception:
                pass
            apply_sniff_to_item(rec)
            rec.integrity = INTEGRITY_EXCELLENT
            rec.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
            rec.integrity_score = 100
            rec.integrity_reason = (
                "Desktop Hot Vault full copy made before Shift+Delete removed the file."
            )
            _emit(rec)

    # Secondary: MFT just-deleted (needs admin; best-effort if vault missed something)
    if also_mft_scan and not stop_event.is_set():
        if progress_cb:
            progress_cb(90, 100)
        try:
            if is_admin():
                mft_hits = scan_mft_just_deleted(
                    volume, hours=2.0, max_files=80, progress_cb=None
                )
                for hit in mft_hits:
                    _emit(hit)
            else:
                _dbg("Desktop Guard: skip MFT (not admin) — Hot Vault still 100% for vaulted files")
        except Exception as exc:
            _dbg("Desktop Guard MFT: {}".format(exc))

    if progress_cb:
        progress_cb(100, 100)
    return sort_recovered_by_timeline(results)


def scan_pc_recycle_bin(
    volume: str = "C:",
    output_dir: Optional[str] = None,
    max_files: int = 1500,
    max_age_hours: float = 0.0,
    desktop_only: bool = False,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    include_other_drives: bool = False,
) -> List[RecoveredFile]:
    """
    Recover files from Windows $Recycle.Bin by pairing $I (metadata) + $R (content).

    This is the reliable path for Desktop deletes that went to the Recycle Bin
    (normal Delete, not Shift+Delete). Restores the original file name from $I.
    """
    letter = volume_letter(volume) or "C"
    roots: List[str] = ["{}:\\$Recycle.Bin".format(letter)]
    if include_other_drives:
        for d in list_fixed_drives():
            roots.append("{}:\\$Recycle.Bin".format(d))
    # dedupe
    seen_r: Set[str] = set()
    uniq: List[str] = []
    for r in roots:
        key = os.path.normcase(r)
        if key in seen_r:
            continue
        seen_r.add(key)
        if os.path.isdir(r):
            uniq.append(r)

    output_dir = output_dir or os.path.join(tempfile.gettempdir(), "wise_pc_recycle")
    os.makedirs(output_dir, exist_ok=True)
    cutoff = 0.0
    if max_age_hours and max_age_hours > 0:
        cutoff = time.time() - (max_age_hours * 3600.0)

    results: List[RecoveredFile] = []
    seen_ids: Set[str] = set()

    # Index $R files by pair id
    r_index: Dict[str, str] = {}
    i_files: List[str] = []
    for root in uniq:
        try:
            for dirpath, _dirnames, filenames in os.walk(root):
                for fn in filenames:
                    up = fn.upper()
                    path = os.path.join(dirpath, fn)
                    pid = _recycle_pair_id(fn)
                    if not pid:
                        continue
                    if up.startswith("$R"):
                        r_index[pid] = path
                    elif up.startswith("$I"):
                        i_files.append(path)
        except OSError as exc:
            _dbg("Recycle walk {}: {}".format(root, exc))

    # Desktop hits first
    parsed_rows: List[Tuple[str, Dict[str, Any], str]] = []  # i_path, meta, r_path
    for i_path in i_files:
        meta = parse_recycle_i_file(i_path)
        if not meta:
            continue
        original = meta["original_path"]
        if desktop_only and not _is_desktop_path(original):
            continue
        deleted_at = meta.get("deleted_at")
        if cutoff > 0 and deleted_at is not None:
            try:
                if deleted_at.timestamp() < cutoff:
                    continue
            except (OSError, OverflowError, ValueError, AttributeError):
                pass
        pid = _recycle_pair_id(os.path.basename(i_path))
        r_path = r_index.get(pid, "")
        # CRITICAL: when include_other_drives=True we walk every fixed drive's
        # $Recycle.Bin. Do NOT require original_path to live on the primary
        # scan letter — that dropped Desktop (C:) deletes while the user
        # scanned D: (search for "7777" then matched 0/2000).
        if not include_other_drives and not _path_on_volume(original, letter):
            continue
        if not r_path or not os.path.isfile(r_path):
            # folder delete: $R may be a directory
            if pid in r_index and os.path.isdir(r_index[pid]):
                continue  # skip folder trees for now (file-focused)
            parsed_rows.append((i_path, meta, ""))  # $I metadata even if $R missing
            continue
        parsed_rows.append((i_path, meta, r_path))

    parsed_rows.sort(
        key=lambda t: (
            1 if _is_desktop_path(t[1]["original_path"]) else 0,
            float(t[1]["deleted_at"].timestamp()) if t[1].get("deleted_at") else 0.0,
        ),
        reverse=True,
    )

    for i_path, meta, r_path in parsed_rows:
        if len(results) >= max_files:
            break
        pid = _recycle_pair_id(os.path.basename(i_path))
        if pid in seen_ids:
            continue
        seen_ids.add(pid)
        original = meta["original_path"]
        orig_name = os.path.basename(original.rstrip("\\/")) or os.path.basename(r_path)
        ext = orig_name.rsplit(".", 1)[-1].lower() if "." in orig_name else ""
        try:
            size = os.path.getsize(r_path)
        except OSError:
            size = int(meta.get("size") or 0)

        rec = RecoveredFile(
            file_name=orig_name,
            extension=ext,
            size_bytes=size,
            signature="recycle_bin",
            source_volume=(volume_letter(original) or letter or "C") + ":",
            original_path=original,
            source_kind="pc",
            is_just_deleted=True,
            event_kind="deleted",
            meta_label=(
                "Desktop Recycle Bin"
                if _is_desktop_path(original)
                else "Recycle Bin ($I+$R)"
            ),
        )
        deleted_at = meta.get("deleted_at")
        if deleted_at is not None:
            try:
                rec.deleted_at = format_datetime_stamp(deleted_at)
                rec.deleted_at_epoch = deleted_at.timestamp()
            except Exception:
                pass

        if not r_path or not os.path.isfile(r_path):
            rec.meta_label = "Recycle Bin ($I only — $R missing/unreadable)"
            rec.integrity = "metadata_only"
            assess_recovery_integrity(rec)
            results.append(rec)
            if progress_cb:
                progress_cb(len(results), max_files)
            continue

        # Copy $R content under the original name
        try:
            safe = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", orig_name) or "recycled"
            dest = os.path.join(output_dir, "rb_{}_{}".format(len(results), safe))
            if os.path.isfile(dest):
                base, e = os.path.splitext(dest)
                n = 1
                while os.path.exists("{}_{}{}".format(base, n, e)):
                    n += 1
                dest = "{}_{}{}".format(base, n, e)
            shutil.copy2(r_path, dest)
            rec.local_cache_path = dest
            rec.size_bytes = os.path.getsize(dest)
            with open(dest, "rb") as fh:
                head = fh.read(1 << 20)
            rec.checksum = hashlib.sha256(head).hexdigest()
            sniff_ext, sniff_mime = sniff_payload_type(head)
            rec.mime_type = sniff_mime
            if sniff_ext != "bin" and (not rec.extension or rec.extension == "bin"):
                rec.extension = sniff_ext
            if rec.size_bytes > 0 and rec.size_bytes <= SCAN_PRECACHE_MAX_BYTES:
                _maybe_store_cached_data(
                    rec,
                    _safe_read_file_bytes(dest, max_bytes=SCAN_PRECACHE_MAX_BYTES + 1),
                    limit=SCAN_PRECACHE_MAX_BYTES,
                )
            apply_sniff_to_item(rec)
            # Full recycle copy = excellent when size looks complete
            declared = int(meta.get("size") or 0)
            got = rec.size_bytes
            if got > 0 and (declared <= 0 or got >= int(declared * 0.95) or declared > got):
                # $I size can be folder aggregate; for files trust local bytes
                rec.integrity = INTEGRITY_EXCELLENT
                rec.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
                rec.integrity_score = 100
                rec.integrity_reason = (
                    "Recycle Bin $R payload copied intact; original name from $I."
                )
            else:
                assess_recovery_integrity(rec)
        except Exception as exc:
            _dbg("Recycle copy failed {}: {}".format(r_path, exc))
            rec.meta_label = (
                (rec.meta_label or "Recycle Bin")
                + " ($R copy failed — metadata only)"
            )
            assess_recovery_integrity(rec)

        results.append(rec)
        if progress_cb:
            progress_cb(len(results), max_files)

    # Orphan $R payloads: content exists in bin but $I metadata file is gone
    for pid, r_path in sorted(r_index.items()):
        if len(results) >= max_files:
            break
        if pid in seen_ids:
            continue
        if not os.path.isfile(r_path):
            continue
        seen_ids.add(pid)
        try:
            size = os.path.getsize(r_path)
        except OSError:
            size = 0
        if size <= 0:
            continue
        rec = RecoveredFile(
            file_name="[Recycle orphan] {}".format(os.path.basename(r_path)),
            extension="",
            size_bytes=size,
            signature="recycle_bin",
            source_volume=(letter or "C") + ":",
            original_path=r_path,
            source_kind="pc",
            is_just_deleted=True,
            event_kind="deleted",
            meta_label="Recycle Bin (orphan $R — no $I metadata)",
        )
        try:
            with open(r_path, "rb") as fh:
                head = fh.read(1 << 20)
            sniff_ext, sniff_mime = sniff_payload_type(head)
            rec.mime_type = sniff_mime
            if sniff_ext != "bin":
                rec.extension = sniff_ext
                if sniff_ext in IMAGE_EXTS or sniff_ext in VIDEO_EXTS:
                    rec.file_name = "[Recycle orphan] recovered.{}".format(sniff_ext)
            safe = re.sub(
                r'[<>:"/\\|?*\x00-\x1f]', "_", rec.file_name
            ) or "recycled_orphan"
            dest = os.path.join(output_dir, "ro_{}_{}".format(len(results), safe))
            shutil.copy2(r_path, dest)
            rec.local_cache_path = dest
            rec.checksum = hashlib.sha256(head).hexdigest()
            if size <= SCAN_PRECACHE_MAX_BYTES:
                _maybe_store_cached_data(
                    rec,
                    _safe_read_file_bytes(dest, max_bytes=SCAN_PRECACHE_MAX_BYTES + 1),
                    limit=SCAN_PRECACHE_MAX_BYTES,
                )
            apply_sniff_to_item(rec)
            _promote_cache_hit(rec)
        except Exception as exc:
            _dbg("Orphan $R copy failed {}: {}".format(r_path, exc))
            assess_recovery_integrity(rec)
        results.append(rec)
        if progress_cb:
            progress_cb(len(results), max_files)

    _dbg(
        "PC Recycle Bin scan: {} item(s) (desktop_only={})".format(
            len(results), desktop_only
        )
    )
    return results


def scan_pc_recycle_and_temp(
    volume: str,
    output_dir: Optional[str] = None,
    max_files: int = 1500,
    max_age_hours: float = RECENT_HOURS,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    include_temp: bool = False,
) -> List[RecoveredFile]:
    """
    PC Quick fallback: Recycle Bin ($I+$R) first.

    Temp leftovers are OFF by default — Windows Temp is full of 48x48 notification
    icons the user never deleted, which used to flood the UI as fake \"Just Deleted\".
    """
    output_dir = output_dir or os.path.join(tempfile.gettempdir(), "wise_pc_fallback")
    os.makedirs(output_dir, exist_ok=True)
    results: List[RecoveredFile] = []

    # 1) Full Recycle Bin with original names (Desktop prioritized inside)
    try:
        rb = scan_pc_recycle_bin(
            volume,
            output_dir=os.path.join(output_dir, "recycle"),
            max_files=max_files,
            max_age_hours=0.0,  # include all still-in-bin Desktop deletes
            desktop_only=False,
            progress_cb=progress_cb,
            include_other_drives=False,
        )
        results.extend(rb)
    except Exception as exc:
        _dbg("Recycle Bin scan failed: {}".format(exc))

    if len(results) >= max_files or not include_temp:
        results = filter_user_relevant_pc_hits(results)
        _dbg("PC recycle/temp fallback found {} item(s) (temp={})".format(len(results), include_temp))
        return results

    # 2) Recent temp leftovers (optional — usually junk)
    letter = volume_letter(volume) or "C"
    system_drive = (os.environ.get("SystemDrive") or "C:").rstrip("\\/").upper()
    selected_drive = (letter + ":").upper() if letter else "C:"
    roots: List[str] = []
    if selected_drive == system_drive:
        roots = [
            os.environ.get("TEMP") or os.environ.get("TMP") or "",
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Temp"),
            os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Temp"),
        ]
    seen_files: Set[str] = set()
    skip_dir_parts = (
        "wise_pc_",
        "wise_data",
        "wise_preview",
        "wisesystemcache",
        "inetcache",
        "pip",
        "npm-cache",
    )
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        if len(results) >= max_files:
            break
        for path in _iter_recent_files_under(root, max_age_hours=max_age_hours):
            if len(results) >= max_files:
                break
            low_path = path.replace("/", "\\").lower()
            if any(part in low_path for part in skip_dir_parts):
                continue
            ap = os.path.normcase(os.path.abspath(path))
            if ap in seen_files:
                continue
            seen_files.add(ap)
            name = os.path.basename(path)
            if _is_windows_junk_media_name(name):
                continue
            ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            if ext not in USER_FILE_EXTS:
                continue
            try:
                size = os.path.getsize(path)
            except OSError:
                continue
            if size <= 0 or size > 200 * 1024 * 1024:
                continue
            if ext in IMAGE_EXTS and size < 64 * 1024:
                continue
            rec = RecoveredFile(
                file_name=name,
                extension=ext,
                size_bytes=size,
                signature="temp_recent",
                source_volume=letter + ":",
                original_path=path,
                source_kind="pc",
                is_just_deleted=False,
                meta_label="Recent Temp leftover (not a user delete)",
            )
            try:
                safe = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name) or "temp"
                dest = os.path.join(output_dir, "tmp_{}_{}".format(len(results), safe))
                shutil.copy2(path, dest)
                rec.local_cache_path = dest
                with open(dest, "rb") as fh:
                    head = fh.read(1 << 20)
                rec.checksum = hashlib.sha256(head).hexdigest()
                sniff_ext, sniff_mime = sniff_payload_type(head)
                rec.mime_type = sniff_mime
                if ext in IMAGE_EXTS:
                    if sniff_ext not in IMAGE_EXTS:
                        continue
                elif ext in VIDEO_EXTS:
                    if sniff_ext not in VIDEO_EXTS:
                        continue
                if rec.size_bytes > 0 and rec.size_bytes <= SCAN_PRECACHE_MAX_BYTES:
                    _maybe_store_cached_data(
                        rec,
                        _safe_read_file_bytes(dest, max_bytes=SCAN_PRECACHE_MAX_BYTES + 1),
                        limit=SCAN_PRECACHE_MAX_BYTES,
                    )
                apply_sniff_to_item(rec)
                edge = max(int(rec.width or 0), int(rec.height or 0))
                if edge > 0 and edge <= 128 and (rec.extension or "").lower() in IMAGE_EXTS:
                    try:
                        if dest and os.path.isfile(dest):
                            os.remove(dest)
                    except OSError:
                        pass
                    continue
                if _is_windows_junk_media_item(rec):
                    continue
                mtime = datetime.fromtimestamp(os.path.getmtime(path))
                apply_datetime_fields(
                    rec, modified=mtime, mft_changed=mtime, deleted_hint=False
                )
            except Exception as exc:
                _dbg("Temp copy failed {}: {}".format(path, exc))
                continue
            results.append(rec)
            if progress_cb:
                progress_cb(len(results), max_files)

    results = filter_user_relevant_pc_hits(results)
    _dbg("PC recycle/temp fallback found {} item(s)".format(len(results)))
    return results


# ---------------------------------------------------------------------------
# 11. High-level scan entry point
# ---------------------------------------------------------------------------


def filter_deleted_only(items: Sequence[RecoveredFile]) -> List[RecoveredFile]:
    """Keep deleted/orphan/cache-fallback/raw-carve hits; drop unmarked active files."""
    out: List[RecoveredFile] = []
    ok_sigs = {
        "mft",
        "pytsk_unalloc",
        "unalloc_carve",
        "raw_carve",
        "raw_carve_jpg",
        "raw_carve_mp4",
        "media_cache",
        "mobile_trash",
        "mobile_video_orphan",
        "deep_fs_trashed",
        "deep_thumb_carve",
        "recycle_bin",
        "temp_recent",
        "hot_vault",
        "phone_shadow",
    }
    for it in items:
        sig = (it.signature or "")
        if it.is_just_deleted or sig in ok_sigs or sig.startswith("raw_"):
            it.is_just_deleted = True
            out.append(it)
            continue
        name = (it.file_name or "").lower()
        path = (it.original_path or "").lower()
        if (
            name.startswith(".trashed")
            or "trash" in path
            or "recycle" in path
            or "thumbnail" in path
            or "pending" in name
        ):
            it.is_just_deleted = True
            out.append(it)
    return out


def _mark_raw_discovered(item: RecoveredFile) -> RecoveredFile:
    """Tag a carved hit so UI floats it to row #1 with Raw Discovered badge."""
    item.is_just_deleted = True
    if not (item.signature or "").startswith("raw_"):
        if not (item.signature or "").startswith("deep_"):
            item.signature = "raw_carve"
    # Prefer binary-header timestamp (EXIF / MP4 mvhd) already set by apply_sniff_to_item
    apply_sniff_to_item(item)
    header_epoch = float(item.taken_at_epoch or 0.0)
    now = datetime.now()
    # Do NOT overwrite real EXIF / cache mtime with "scan now".
    if header_epoch > 0:
        try:
            item.taken_at = format_datetime_stamp(datetime.fromtimestamp(header_epoch))
            item.taken_at_epoch = header_epoch
            item.event_kind = "taken"
        except (OSError, OverflowError, ValueError):
            item.event_kind = "taken"
    elif item.deleted_at_epoch and item.deleted_at_epoch > 0:
        # Keep cache/device mtime already assigned as deletion proxy
        if not item.event_kind or item.event_kind in ("", "discovered"):
            item.event_kind = "deleted"
    elif item.modified_at_epoch and item.modified_at_epoch > 0:
        item.deleted_at = item.modified_at
        item.deleted_at_epoch = item.modified_at_epoch
        item.event_kind = "deleted"
    else:
        item.deleted_at_epoch = now.timestamp()
        item.deleted_at = format_datetime_stamp(now)
        item.event_kind = "discovered"
    # Freshly carved bytes present → excellent
    if item.local_cache_path and os.path.isfile(item.local_cache_path):
        item.integrity = INTEGRITY_EXCELLENT
        item.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
        item.integrity_score = 100
        item.integrity_reason = "Raw/cache carve: magic header/footer matched on storage stream."
    else:
        assess_recovery_integrity(item)
    # Distinctive badge (idempotent)
    badge = "💎 Raw Discovered"
    if badge not in (item.meta_label or ""):
        base = (item.meta_label or "").replace("Raw Discovered", "").strip(" ,")
        item.meta_label = (base + ", " if base else "") + badge
    return item


# Photo/video signatures used by the dedicated raw carve engine
_RAW_CARVE_SIGS: Dict[str, Dict[str, Any]] = {
    "jpg": {
        "headers": [(b"\xFF\xD8\xFF", 0)],
        "footer": b"\xFF\xD9",
        "extension": "jpg",
        "mime_type": "image/jpeg",
        "max_size": 60 * 1024 * 1024,
    },
    "png": {
        "headers": [(b"\x89PNG\r\n\x1a\n", 0)],
        "footer": b"IEND\xAE\x42\x60\x82",
        "extension": "png",
        "mime_type": "image/png",
        "max_size": 80 * 1024 * 1024,
    },
    "mp4": {
        "headers": [
            (b"\x00\x00\x00\x18ftyp", 0),
            (b"\x00\x00\x00\x20ftyp", 0),
            (b"\x00\x00\x00\x1Cftyp", 0),
            (b"ftyp", 4),
        ],
        "footer": None,
        "extension": "mp4",
        "mime_type": "video/mp4",
        "max_size": 512 * 1024 * 1024,
    },
}


def _carve_stream_window(
    window: bytes,
    base_offset: int,
    output_dir: str,
    source_volume: str,
    source_kind: str,
    results: List[RecoveredFile],
    max_files: int,
) -> None:
    """Signature-scan one memory window and extract matches to disk."""
    os.makedirs(output_dir, exist_ok=True)
    for sig_name, sig in _RAW_CARVE_SIGS.items():
        for header, offset_match in _iter_signature_headers(sig):
            for local_start in _candidate_starts(window, header, offset_match, SIGNATURE_SLACK):
                if len(results) >= max_files:
                    return
                disk_offset = base_offset + local_start
                if _near_duplicate_offset(results, disk_offset, window=4096):
                    continue
                footer = sig.get("footer")
                max_size = int(sig.get("max_size", 50 * 1024 * 1024))
                if footer:
                    fpos = window.find(footer, local_start + len(header))
                    if fpos == -1:
                        end = min(local_start + max_size, len(window))
                    else:
                        end = min(fpos + len(footer), local_start + max_size, len(window))
                else:
                    # Videos: take a large contiguous slice (pending videos need direct pull;
                    # this path is for embedded MP4 fragments in caches).
                    end = min(local_start + min(max_size, 64 * 1024 * 1024), len(window))
                payload = window[local_start:end]
                if len(payload) < 64:
                    continue
                ext = _refine_video_extension(payload[:64], sig["extension"])
                out_name = "raw_{}_{}.{}".format(sig_name, disk_offset, ext)
                out_path = os.path.join(output_dir, out_name)
                try:
                    with open(out_path, "wb") as fh:
                        fh.write(payload)
                except OSError:
                    continue
                rec = RecoveredFile(
                    file_name=out_name,
                    extension=ext,
                    size_bytes=len(payload),
                    disk_offset=disk_offset,
                    signature="raw_carve_{}".format(sig_name),
                    source_volume=source_volume,
                    mime_type=sig.get("mime_type", ""),
                    checksum=hashlib.sha256(payload[: min(len(payload), 1 << 20)]).hexdigest(),
                    payload=payload if len(payload) <= 2 * 1024 * 1024 else None,
                    local_cache_path=out_path,
                    source_kind=source_kind,
                    is_just_deleted=True,
                )
                apply_sniff_to_item(rec)
                results.append(_mark_raw_discovered(rec))


def raw_carve_engine_pc(
    volume: str,
    output_dir: str,
    max_bytes: Optional[int] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    cancel_cb: Optional[Callable[[], bool]] = None,
) -> List[RecoveredFile]:
    """
    PC Deep Scan hybrid:
      1) validated unallocated-cluster carve using $Bitmap
      2) if zero hits, sequential full logical-volume signature scan

    The fallback excludes byte ranges owned by active MFT records. Complete
    JPEG/PNG or structurally bounded MP4 candidates can be Green; header-only
    fragments remain Partial and are never falsely advertised as 100%.
    """
    force_pc_pre_scan_sync(volume)
    _dbg("RAW CARVE ENGINE (PC): unallocated $Bitmap carve on {}".format(volume))

    def _emit_unalloc(rec: RecoveredFile) -> None:
        rec.signature = "raw_carve"
        _mark_raw_discovered(rec)
        if found_cb:
            found_cb(rec)

    try:
        carved = carve_volume(
            volume,
            output_dir,
            max_bytes=max_bytes,
            progress_cb=progress_cb,
            found_cb=_emit_unalloc,
            cancel_cb=cancel_cb,
        )
    except Exception as exc:
        _dbg("PC raw carve failed: {}".format(exc))
        carved = []
    out: List[RecoveredFile] = []
    for rec in carved:
        rec.signature = "raw_carve"
        out.append(_mark_raw_discovered(rec))
    if out or (cancel_cb and cancel_cb()):
        _dbg("PC unallocated raw carve produced {} hit(s)".format(len(out)))
        return out

    # $Bitmap produced zero candidates: scan the full logical volume boundary.
    # Ignore the GUI's short preview limit here; fallback must reach all sectors.
    boundary = volume_boundary_bytes(volume)
    full_limit = boundary if boundary > 0 else max_bytes
    _dbg(
        "PC $Bitmap carve returned 0; starting full-volume hybrid fallback "
        "(boundary={} bytes).".format(full_limit or "EOF")
    )
    hybrid_dir = os.path.join(output_dir, "hybrid_full")
    hybrid = carve_volume_legacy_full(
        volume,
        hybrid_dir,
        max_bytes=full_limit,
        signatures=("jpg", "png", "mp4"),
        progress_cb=progress_cb,
        found_cb=found_cb,
        cancel_cb=cancel_cb,
        exclude_active_ranges=True,
        max_files=2000,
    )
    for rec in hybrid:
        # Integrity is based on complete footer/container structure, not merely
        # a magic header or the assumption that deletion was recent.
        apply_sniff_to_item(rec)
        assess_recovery_integrity(rec)
    out.extend(hybrid)
    _dbg("PC hybrid full-volume carve produced {} hit(s)".format(len(hybrid)))
    return out


def is_mobile_device_rooted(serial: str, client: Optional[AdbClient] = None) -> bool:
    """
    Return True when the device can run privileged shell or read block partitions.
    Used by the GUI to warn before Mobile Deep Scan on stock (non-root) phones.
    """
    client = client or AdbClient()
    if not client.available() or not serial:
        return False
    try:
        shell_id = client.shell(serial, "id", timeout=8).strip().lower()
        if "uid=0" in shell_id:
            return True
    except Exception:
        pass
    for su_cmd in ("su -c id", "su 0 id", "su -c 'id'"):
        try:
            out = client.shell(serial, su_cmd, timeout=8).strip().lower()
            if "uid=0" in out:
                return True
        except Exception:
            continue
    return bool(_discover_mobile_block_devices(client, serial))


def _discover_mobile_block_devices(client: AdbClient, serial: str) -> List[str]:
    """Probe candidate block device paths for userdata/media (root usually required)."""
    _dbg("Discovering mobile block devices via ADB...")
    probes = [
        "ls -1 /dev/block/by-name 2>/dev/null",
        "ls -1 /dev/block/bootdevice/by-name 2>/dev/null",
        "ls -1 /dev/block/platform/*/by-name 2>/dev/null",
    ]
    names: Set[str] = set()
    for cmd in probes:
        try:
            text = client.shell(serial, cmd, timeout=15)
            for line in text.splitlines():
                n = line.strip()
                if n and n not in (".", ".."):
                    names.add(n)
        except Exception as exc:
            _dbg("Block list denied: {} ({})".format(cmd, exc))

    preferred = ("userdata", "Userdata", "USERDATA", "media", "UDA", "super", "userdata_a")
    candidates: List[str] = []
    for pref in preferred:
        if pref in names:
            for base in (
                "/dev/block/by-name/{}".format(pref),
                "/dev/block/bootdevice/by-name/{}".format(pref),
            ):
                candidates.append(base)

    # Always try common absolute paths even if ls failed
    for p in (
        "/dev/block/by-name/userdata",
        "/dev/block/bootdevice/by-name/userdata",
        "/dev/block/by-name/media",
        "/dev/block/mmcblk0p*",
    ):
        if "*" not in p and p not in candidates:
            candidates.append(p)

    # Test readability (1 block)
    readable: List[str] = []
    for path in candidates:
        for wrapper in (
            "dd if={} bs=4096 count=1 2>/dev/null".format(path),
            "su -c 'dd if={} bs=4096 count=1 2>/dev/null'".format(path),
            "su 0 dd if={} bs=4096 count=1 2>/dev/null".format(path),
        ):
            try:
                data = client.exec_out_binary(serial, wrapper, timeout=20)
                if data and len(data) >= 512:
                    _dbg("Readable block device: {} via {!r} ({} bytes)".format(path, wrapper[:40], len(data)))
                    readable.append(path)
                    break
                _dbg("Empty/denied probe on {} with {!r}".format(path, wrapper[:48]))
            except Exception as exc:
                _dbg("Probe failed {} ({})".format(path, exc))
    if not readable:
        _dbg("No readable block devices (phone likely unrooted / FBE locked).")
    return readable


def raw_carve_engine_mobile(
    serial: str,
    client: Optional[AdbClient] = None,
    output_dir: Optional[str] = None,
    max_bytes: int = 256 * 1024 * 1024,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    max_files: int = 400,
) -> List[RecoveredFile]:
    """
    Mobile Deep Scan: continuous 4KB-aligned block stream from userdata/media,
    carving JPEG (FF D8 FF … FF D9) and MP4 (ftyp) magic — ignores gallery caches.
    """
    client = client or AdbClient()
    output_dir = output_dir or os.path.join(tempfile.gettempdir(), "wise_mobile_raw_carve", serial)
    os.makedirs(output_dir, exist_ok=True)
    results: List[RecoveredFile] = []

    _dbg("RAW CARVE ENGINE (Mobile): starting block stream on {}".format(serial))
    # Best-effort adb root (many devices deny; ignore failure)
    try:
        client._run(["root"], serial=serial, timeout=15)
        _dbg("adb root requested (may be denied on production builds)")
    except Exception as exc:
        _dbg("adb root skipped: {}".format(exc))

    devices = _discover_mobile_block_devices(client, serial)
    if not devices:
        _dbg(
            "Mobile raw carve cannot open partition — need root for /dev/block. "
            "Deep Scan will report 0 raw hits (Quick Scan still finds .trashed/cache)."
        )
        return results

    # Sliding window across streamed blocks
    overlap = OVERLAP_SIZE
    window = bytearray()
    base_offset = 0
    total = 0
    block_count = max(1, int(max_bytes // 4096))

    def _on_chunk(chunk: bytes) -> None:
        nonlocal window, base_offset, total
        if not chunk or len(results) >= max_files:
            return
        window.extend(chunk)
        total += len(chunk)
        if progress_cb:
            progress_cb(total, max_bytes)
        # Process when window is large enough; keep overlap
        while len(window) >= 1024 * 1024:
            slice_bytes = bytes(window)
            # Carve only the front portion minus overlap retention
            carve_len = len(slice_bytes) - overlap
            if carve_len < 64 * 1024:
                break
            _carve_stream_window(
                slice_bytes[:carve_len],
                base_offset,
                output_dir,
                source_volume="adb:{}".format(serial),
                source_kind="mobile",
                results=results,
                max_files=max_files,
            )
            # Slide
            del window[:carve_len]
            base_offset += carve_len

    for dev in devices:
        if len(results) >= max_files or total >= max_bytes:
            break
        for wrapper_fmt in (
            "dd if={path} bs=4096 count={count} status=none 2>/dev/null",
            "su -c 'dd if={path} bs=4096 count={count} status=none 2>/dev/null'",
            "su 0 dd if={path} bs=4096 count={count} status=none 2>/dev/null",
        ):
            remaining = max(1, (max_bytes - total) // 4096)
            count = min(block_count, remaining)
            cmd = wrapper_fmt.format(path=dev, count=count)
            _dbg("Streaming raw blocks: {}".format(cmd[:120]))
            try:
                got = client.exec_out_stream(serial, cmd, _on_chunk, timeout=900)
                _dbg("Streamed {} byte(s) from {}".format(got, dev))
                if got > 0:
                    break
            except Exception as exc:
                _dbg("Stream DENIED on {} ({})".format(dev, exc))

    # Flush remainder
    if window and len(results) < max_files:
        _carve_stream_window(
            bytes(window),
            base_offset,
            output_dir,
            source_volume="adb:{}".format(serial),
            source_kind="mobile",
            results=results,
            max_files=max_files,
        )

    _dbg("Mobile raw carve engine produced {} Raw Discovered hit(s)".format(len(results)))
    return results


def _carve_thumbdata_files(
    serial: str,
    client: "AdbClient",
    output_dir: str,
    max_files: int = 200,
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> List[RecoveredFile]:
    """
    Deep (unrooted) technique: stream gallery .thumbdata* / binary caches and
    carve JPEG/MP4 magic — often retains bytes of recently deleted photos.
    """
    results: List[RecoveredFile] = []
    os.makedirs(output_dir, exist_ok=True)
    simple_cmds = [
        # Emergency pass: newest cache objects first. This narrow window avoids
        # older gallery images filling max_files before the just-deleted item.
        "find /sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/full_size "
        "-type f -mmin -180 2>/dev/null | head -n 100",
        "find /sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/original_size "
        "-type f -mmin -180 2>/dev/null | head -n 100",
        "find /sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/small_size "
        "-type f -mmin -180 2>/dev/null | head -n 100",
        # Xiaomi/HyperOS: the most useful recent rendered copy is normally in
        # full_size and filenames are hashes, so *thumb* patterns miss it.
        "find /sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/full_size "
        "-type f -mmin -1440 2>/dev/null | head -n 100",
        "find /sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/original_size "
        "-type f -mmin -1440 2>/dev/null | head -n 100",
        "find /sdcard/Android/data/com.miui.gallery/files/gallery_disk_cache/small_size "
        "-type f -mmin -1440 2>/dev/null | head -n 100",
        "find /sdcard/DCIM/.thumbnails -type f 2>/dev/null | head -n 40",
        "find /sdcard/.thumbnails -type f 2>/dev/null | head -n 40",
        "find /sdcard/Android/data/com.miui.gallery -type f -name '*thumb*' 2>/dev/null | head -n 30",
        "find /sdcard/Android/data/com.android.gallery3d -type f -name '*thumb*' 2>/dev/null | head -n 30",
        "find /sdcard/Android/data/com.google.android.apps.photos -type f -name '*cache*' 2>/dev/null | head -n 30",
        "find /sdcard/Android/data/com.sec.android.gallery3d -type f -name '*thumb*' 2>/dev/null | head -n 30",
        "find /sdcard/Android/data/com.oplus.gallery -type f -name '*thumb*' 2>/dev/null | head -n 30",
        "find /sdcard/DCIM -type f -name '.thumbdata*' 2>/dev/null | head -n 20",
    ]
    paths: List[str] = []
    seen: Set[str] = set()
    for cmd in simple_cmds:
        try:
            out = client.shell(serial, cmd, timeout=90)
        except Exception:
            continue
        for ln in out.splitlines():
            p = ln.strip()
            if p.startswith("/") and p not in seen:
                seen.add(p)
                paths.append(p)

    _dbg("Deep thumbdata candidates: {}".format(len(paths)))
    for idx, remote in enumerate(paths):
        if len(results) >= max_files:
            break
        local = os.path.join(output_dir, "thumbblob_{}".format(idx))
        remote_size, remote_mtime = _adb_remote_stat(client, serial, remote)
        try:
            data = client.exec_out_binary(
                serial,
                "dd if='{}' bs=4096 count=8192 2>/dev/null".format(remote),
                timeout=120,
            )
            if not data or len(data) < 128:
                if not client.pull(serial, remote, local, timeout=90):
                    continue
                with open(local, "rb") as fh:
                    data = fh.read(32 * 1024 * 1024)
            else:
                with open(local, "wb") as fh:
                    fh.write(data)
        except Exception as exc:
            _dbg("thumbdata pull failed {}: {}".format(remote, exc))
            continue

        before = len(results)
        _carve_stream_window(
            data,
            base_offset=idx * 1_000_000,
            output_dir=output_dir,
            source_volume="adb:{}:thumbdata".format(serial),
            source_kind="mobile",
            results=results,
            max_files=max_files,
        )
        remote_dt = None
        if remote_mtime and remote_mtime > 0:
            try:
                remote_dt = datetime.fromtimestamp(remote_mtime)
            except (OSError, OverflowError, ValueError):
                remote_dt = None
        for rec in results[before:]:
            rec.original_path = remote
            rec.device_id = serial
            rec.signature = "deep_thumb_carve"
            rec.meta_label = ((rec.meta_label + ", ") if rec.meta_label else "") + "gallery cache carve"
            rec.is_just_deleted = True
            apply_sniff_to_item(rec)
            # Prefer EXIF capture time; else use cache file mtime (not scan clock)
            if rec.taken_at_epoch and rec.taken_at_epoch > 0:
                rec.event_kind = "taken"
            elif remote_dt is not None:
                rec.modified_at = format_datetime_stamp(remote_dt)
                rec.modified_at_epoch = remote_mtime
                # For deleted-photo remnants, cache mtime is the best proxy we have
                rec.deleted_at = format_datetime_stamp(remote_dt)
                rec.deleted_at_epoch = remote_mtime
                rec.event_kind = "deleted"
                if "Cached" not in (rec.meta_label or ""):
                    rec.meta_label = ((rec.meta_label + ", ") if rec.meta_label else "") + "Cached copy"
            _mark_raw_discovered(rec)
        if progress_cb:
            progress_cb(len(results), max_files)
    return results


def scan_mobile_deep(
    serial: str,
    client: Optional[AdbClient] = None,
    cache_dir: Optional[str] = None,
    max_bytes: Optional[int] = None,
    max_files: int = 400,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
) -> List[RecoveredFile]:
    """
    Mobile DEEP — never reuses Quick's MediaStore/cache listing as the result set.

    0) Orphan .pending / .trashed videos (large direct pull — highest priority)
    1) Raw /dev/block stream carve (needs root)
    2) If unrooted / few hits: carve JPEG/MP4 from gallery binary caches
    3) Exhaustive .trashed* FS re-hunt tagged as Deep FS
    """
    client = client or AdbClient()
    cache_dir = cache_dir or os.path.join(tempfile.gettempdir(), "wise_mobile_deep", serial)
    os.makedirs(cache_dir, exist_ok=True)
    results: List[RecoveredFile] = []
    seen: Set[str] = set()

    def _add_path(path: str, force: bool = True) -> None:
        if len(results) >= max_files:
            return
        path = (path or "").strip()
        if not path.startswith("/") or path in seen:
            return
        seen.add(path)
        rec = _mobile_pull_candidate(
            client, serial, path, cache_dir, allow_cache=False, force_accept=force,
            preview_only=True,
        )
        if not rec:
            return
        if not (rec.meta_label and "Deep" in rec.meta_label):
            rec.meta_label = ((rec.meta_label + ", ") if rec.meta_label else "") + "Deep Scan"
        if (rec.extension or "").lower() in VIDEO_EXTS or (rec.signature or "") == "mobile_video_orphan":
            rec.meta_label = ((rec.meta_label + ", ") if rec.meta_label else "") + "Video Orphan"
            rec.is_just_deleted = True
        results.append(rec)
        if found_cb:
            try:
                found_cb(rec)
            except Exception:
                pass
        if progress_cb:
            # Percent-style progress (not "3 / 5000") so the UI bar stays honest.
            pct = min(95, 8 + int(len(results) / max(1, max_files) * 80))
            progress_cb(pct, 100)

    # Stage 0: OEM trash + orphan / pending videos FIRST
    _dbg("Deep stage0: globalTrash + orphan/pending videos")
    for cmd in (
        "find /sdcard/DCIM/.globalTrash /storage/emulated/0/DCIM/.globalTrash "
        "-type f 2>/dev/null | head -n 80",
        "find /sdcard /storage/emulated/0 -type f -name '.pending*.mp4' 2>/dev/null | head -n 30",
        "find /sdcard /storage/emulated/0 -type f -name '.pending*.mov' 2>/dev/null | head -n 30",
        "find /sdcard /storage/emulated/0 -type f -name '.trashed*.mp4' 2>/dev/null | head -n 30",
        "ls -1 /sdcard/Pictures/Restored/.pending* 2>/dev/null",
        "ls -1 /sdcard/Pictures/Restored/.trashed* 2>/dev/null",
        "find /sdcard/DCIM /sdcard/Movies /sdcard/Pictures -type f -name '.pending*' 2>/dev/null | head -n 40",
    ):
        try:
            out = client.shell(serial, cmd, timeout=90)
        except Exception:
            continue
        for ln in out.splitlines():
            p = ln.strip()
            if not p:
                continue
            if not p.startswith("/"):
                p = "/sdcard/Pictures/Restored/{}".format(p)
            _add_path(p, force=True)
    _dbg("Deep stage0 video orphans: {}".format(
        sum(1 for r in results if (r.extension or "").lower() in VIDEO_EXTS)
    ))

    raw_hits = raw_carve_engine_mobile(
        serial,
        client=client,
        output_dir=os.path.join(cache_dir, "raw_blocks"),
        max_bytes=int(max_bytes or (128 * 1024 * 1024)),
        progress_cb=progress_cb,
        max_files=max_files - len(results),
    )
    for r in raw_hits:
        if (r.original_path or "") not in seen:
            seen.add(r.original_path or r.file_name)
            results.append(r)
    _dbg("Deep stage1 raw block hits: {}".format(len(raw_hits)))

    if len(results) < max_files:
        carved = _carve_thumbdata_files(
            serial,
            client,
            os.path.join(cache_dir, "thumb_carve"),
            max_files=max_files - len(results),
            progress_cb=progress_cb,
        )
        for rec in carved:
            # Re-sniff EXIF so timestamps are capture time, not carve time
            apply_sniff_to_item(rec)
            _mark_raw_discovered(rec)
            results.append(rec)
        _dbg("Deep stage2 thumbdata carve hits: {}".format(len(carved)))

    if len(results) < max_files:
        cmds = [
            "find /sdcard/DCIM /sdcard/Pictures /sdcard/Movies /sdcard/Download "
            "-type f -name '.trashed*' 2>/dev/null | head -n 300",
            "find /sdcard -type f -name '.trashed*' 2>/dev/null | head -n 300",
            "find /sdcard -type f -name '.pending*' 2>/dev/null | head -n 100",
        ]
        for cmd in cmds:
            try:
                out = client.shell(serial, cmd, timeout=120)
            except Exception:
                continue
            for ln in out.splitlines():
                if len(results) >= max_files:
                    break
                _add_path(ln.strip(), force=True)

    for rec in results:
        if (rec.signature or "").startswith("raw_") or rec.signature == "deep_thumb_carve":
            _mark_raw_discovered(rec)
        else:
            rec.is_just_deleted = True
            if not (rec.meta_label and "Deep" in rec.meta_label):
                rec.meta_label = ((rec.meta_label + ", ") if rec.meta_label else "") + "Deep Scan"

    _dbg("Mobile DEEP scan total: {} item(s)".format(len(results)))
    return results


def run_scan(
    target: str = "pc",
    volume: Optional[str] = None,
    serial: Optional[str] = None,
    output_dir: Optional[str] = None,
    deep: bool = False,
    max_bytes: Optional[int] = None,
    max_files: Optional[int] = None,
    progress_cb: Optional[Callable[[int, int], None]] = None,
    mode: Optional[str] = None,
    found_cb: Optional[Callable[[RecoveredFile], None]] = None,
    cancel_cb: Optional[Callable[[], bool]] = None,
    name_hint: str = "",
) -> List[RecoveredFile]:
    """
    Hard-separated scan modes:

    QUICK — filesystem / MediaStore index only:
      PC: deleted MFT + $Recycle.Bin/Temp (24h) + pytsk deleted names
      Mobile: MediaStore is_trashed + .trashed* in DCIM/Pictures + trash folders

    DEEP — forensic carve (never reuses Quick's MediaStore listing):
      PC: unallocated $Bitmap block carve
      Mobile: raw /dev/block carve (root) + thumbdata binary carve + Deep FS .trashed*
    """
    mode_name = (mode or ("deep" if deep else "quick")).lower().strip()
    deep = mode_name in ("deep", "raw")
    maximum = mode_name in ("maximum", "max", "maximum_non_root", "extreme")
    guard = mode_name in ("guard", "delete_guard", "watch")
    just = mode_name in ("just", "just_deleted", "recent")
    hotvault = mode_name in ("hotvault", "hot_vault", "perfect", "hot")
    desktop_guard = mode_name in (
        "desktop_guard",
        "pc_guard",
        "shift_delete",
        "desktop",
    )
    target = target.lower().strip()
    output_dir = output_dir or os.path.join(tempfile.gettempdir(), "wise_data_recovery")
    results: List[RecoveredFile] = []

    _dbg(
        "=== run_scan target={} mode={} deep={} maximum={} guard={} just={} hot={} desk={} ===".format(
            target, mode_name, deep, maximum, guard, just, hotvault, desktop_guard
        )
    )

    if target == "pc":
        volume = volume or (list_fixed_drives() or ["C"])[0]
        try:
            if progress_cb:
                progress_cb(0, 100)
            flush_volume_caches(volume)
        except Exception as exc:
            _dbg("Volume flush skipped: {}".format(exc))

        if desktop_guard:
            _dbg("PC DESKTOP GUARD: Hot Vault + watch Shift+Delete")
            stop_ev = threading.Event()

            def _desk_cancel() -> None:
                while not stop_ev.is_set():
                    if cancel_cb and cancel_cb():
                        stop_ev.set()
                        return
                    time.sleep(0.4)

            threading.Thread(target=_desk_cancel, daemon=True).start()
            results = run_pc_desktop_guard(
                duration_sec=600,
                poll_sec=1.5,
                progress_cb=progress_cb,
                found_cb=found_cb,
                stop_event=stop_ev,
                also_mft_scan=True,
                volume=volume or "C:",
            )
            stop_ev.set()
        elif just:
            # ---------- SHIFT+DELETE MEDIA (PC) ----------
            _dbg("PC SHIFT+DELETE PATH: MFT media extract + list + pytsk")
            results = scan_pc_shift_delete_media(
                volume or "C:",
                output_dir=os.path.join(output_dir, "shift_delete"),
                hours=336.0,
                progress_cb=progress_cb,
                cancel_cb=cancel_cb,
                found_cb=found_cb,
                name_hint=name_hint or "",
            )
            # If user scanned D: but deleted on Desktop (C:), also hunt C:
            vol_l = (volume_letter(volume) or "C").upper()
            if vol_l != "C" and is_admin():
                try:
                    c_hits = scan_pc_shift_delete_media(
                        "C:",
                        output_dir=os.path.join(output_dir, "shift_delete_c"),
                        hours=72.0,
                        progress_cb=progress_cb,
                        cancel_cb=cancel_cb,
                        found_cb=found_cb,
                        name_hint=name_hint or "",
                    )
                    results = merge_unique_recovered(results, c_hits)
                except Exception as exc:
                    _dbg("Shift+Delete extra C: hunt: {}".format(exc))
        elif not deep:
            # ---------- QUICK (PC) ----------
            # Recycle Bin FIRST — normal Delete from Desktop.
            # Then just-deleted MFT (Shift+Delete, needs admin) + broader MFT.
            _dbg("QUICK PATH: Recycle Bin (all drives) + MFT media + pytsk")
            try:
                fb = scan_pc_recycle_and_temp(
                    volume,
                    output_dir=os.path.join(
                        output_dir or tempfile.gettempdir(), "pc_recycle"
                    ),
                    max_age_hours=RECENT_HOURS,
                    progress_cb=progress_cb,
                    include_temp=False,
                )
                # Also pull Recycle Bin entries from every fixed drive — users often
                # delete on C: while scanning D: (or the reverse) and wonder why
                # "only 1 recycle hit" appears.
                try:
                    extra_rb = scan_pc_recycle_bin(
                        volume,
                        output_dir=os.path.join(
                            output_dir or tempfile.gettempdir(), "pc_recycle_all"
                        ),
                        max_files=1500,
                        max_age_hours=0.0,
                        desktop_only=False,
                        progress_cb=None,
                        include_other_drives=True,
                    )
                    fb = merge_unique_recovered(fb, extra_rb)
                except Exception as exc2:
                    _dbg("Multi-drive recycle: {}".format(exc2))
                results.extend(fb)
                _dbg("Quick Recycle (multi-drive): {} item(s)".format(len(fb)))
            except Exception as exc:
                _dbg("Quick recycle failed: {}".format(exc))
            # Shift+Delete just-deleted window — extract full data runs when possible
            try:
                if is_admin():
                    just_mft = scan_mft_just_deleted(
                        volume,
                        hours=168.0,  # 7 days
                        output_dir=os.path.join(
                            output_dir or tempfile.gettempdir(), "mft_just"
                        ),
                        max_files=2500,
                        progress_cb=progress_cb,
                        keep_metadata_media=True,
                        name_hint=name_hint or "",
                    )
                    results = merge_unique_recovered(results, just_mft)
                    _dbg("Quick Shift+Delete MFT: {} item(s)".format(len(just_mft)))
                    # Desktop is usually on C: — also hunt C: when scanning D:/E:
                    vol_l0 = (volume_letter(volume) or "C").upper()
                    if vol_l0 != "C":
                        try:
                            c_just = scan_mft_just_deleted(
                                "C:",
                                hours=72.0,
                                output_dir=os.path.join(
                                    output_dir or tempfile.gettempdir(), "mft_just_c"
                                ),
                                max_files=400,
                                progress_cb=progress_cb,
                                keep_metadata_media=True,
                                name_hint=name_hint or "",
                            )
                            results = merge_unique_recovered(results, c_just)
                            _dbg("Quick C: MFT extra: {} item(s)".format(len(c_just)))
                        except Exception as exc_c:
                            _dbg("Quick C: MFT extra failed: {}".format(exc_c))
                else:
                    _dbg(
                        "Quick Shift+Delete MFT skipped (not admin) — "
                        "use Desktop Guard for 100% or run as Administrator"
                    )
            except Exception as exc:
                _dbg("Quick just-MFT failed: {}".format(exc))
            try:
                # Pass 1b: dedicated photo/video hunt — list + extract (14 days)
                # so images are not drowned out by tiny .txt MFT ghosts.
                mft_photos = scan_mft_deleted(
                    volume,
                    max_records=1000000,
                    prefer_media=True,
                    output_dir=output_dir,
                    progress_cb=progress_cb,
                    max_age_hours=336.0,
                    force_extract=True,
                    keep_metadata_media=True,
                    name_hint=name_hint or "",
                )
                photo_only = [
                    h
                    for h in mft_photos
                    if (h.extension or "").lower() in IMAGE_EXTS
                    or (h.extension or "").lower() in VIDEO_EXTS
                ]
                results = merge_unique_recovered(results, photo_only)
                _dbg("Quick MFT photos/videos: {}".format(len(photo_only)))
                # Pass 1: list deleted MEDIA names in a recent window (no bulk
                # extract). max_age=0 floods thousands of ancient MFT ghosts and
                # the UI cap then hides the file you just Shift+Deleted.
                mft_list = scan_mft_deleted(
                    volume,
                    max_records=1000000,
                    prefer_media=True,
                    output_dir=None,
                    progress_cb=progress_cb,
                    max_age_hours=336.0,  # 14 days
                    force_extract=False,
                    keep_metadata_media=True,
                    name_hint=name_hint or "",
                )
                # Pass 2: try to extract recent / smaller media payloads
                mft_extract = scan_mft_deleted(
                    volume,
                    max_records=600000,
                    prefer_media=True,
                    output_dir=output_dir,
                    progress_cb=progress_cb,
                    max_age_hours=168.0,
                    force_extract=True,
                    keep_metadata_media=True,
                    name_hint=name_hint or "",
                )
                # Pass 3: any deleted media whose clusters still extract —
                # catches Shift+Delete with stale SI create/modify stamps.
                mft_alive = scan_mft_deleted(
                    volume,
                    max_records=600000,
                    prefer_media=True,
                    output_dir=output_dir,
                    progress_cb=progress_cb,
                    max_age_hours=0.0,
                    force_extract=True,
                    keep_metadata_media=False,
                    name_hint=name_hint or "",
                )
                vol_l = (volume_letter(volume) or "C").upper()
                filtered_mft: List[RecoveredFile] = []
                for hit in list(mft_list) + list(mft_extract) + list(mft_alive):
                    op = (hit.original_path or "").strip()
                    # Parent-path rebuild can invent another drive letter; keep the
                    # hit anyway — the record came from this volume's MFT.
                    if op:
                        vol_of_path = volume_letter(op)
                        if vol_of_path and vol_of_path != vol_l:
                            hit.original_path = "{}:\\{}".format(
                                vol_l, op.split(":", 1)[-1].lstrip("\\/")
                            )
                    # Keep all common user file types (not only images)
                    ext = (hit.extension or "").lower()
                    if ext and not _is_user_file_ext(ext):
                        continue
                    filtered_mft.append(hit)
                results = merge_unique_recovered(results, filtered_mft)
                _dbg(
                    "Quick MFT media: list={} extract={} alive={} merged={}".format(
                        len(mft_list), len(mft_extract), len(mft_alive), len(filtered_mft)
                    )
                )
            except Exception as exc:
                _dbg("Quick MFT failed: {}".format(exc))
            try:
                tsk_hits = scan_deleted_via_pytsk3(
                    volume,
                    output_dir=output_dir,
                    progress_cb=progress_cb,
                    cancel_cb=cancel_cb,
                    max_walk_entries=80000,
                )
                results = merge_unique_recovered(results, tsk_hits)
            except Exception as exc:
                _dbg("Quick pytsk skipped: {}".format(exc))
            # Also surface Desktop Hot Vault orphans (already Shift+Deleted while vaulted)
            try:
                index = _load_pc_vault_index()
                for ap, meta in list(index.items()):
                    if os.path.isfile(ap):
                        continue
                    local = str((meta or {}).get("local") or "")
                    if not local or not os.path.isfile(local):
                        continue
                    name = str((meta or {}).get("name") or os.path.basename(ap))
                    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
                    rec = RecoveredFile(
                        file_name=name,
                        extension=ext,
                        size_bytes=os.path.getsize(local),
                        source_kind="pc",
                        original_path=ap,
                        local_cache_path=local,
                        signature="hot_vault",
                        is_just_deleted=True,
                        meta_label="Desktop Hot Vault orphan (Shift+Delete)",
                        source_volume=(volume_letter(volume) or "C") + ":",
                    )
                    rec.integrity = INTEGRITY_EXCELLENT
                    rec.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
                    rec.integrity_score = 100
                    rec.integrity_reason = "PC Hot Vault full copy available."
                    results.append(rec)
            except Exception as exc:
                _dbg("Quick vault orphans: {}".format(exc))
            # Honest Just-Deleted flags: only recycle / recent MFT / vault
            for item in results:
                sig = (item.signature or "").lower()
                meta = (item.meta_label or "").lower()
                if sig in ("recycle_bin", "hot_vault") or "shift+delete" in meta:
                    item.is_just_deleted = True
                elif sig == "mft" and (
                    "just deleted" in meta or float(item.deleted_at_epoch or 0) > 0
                ):
                    # Keep recent MFT hits as just-deleted only when stamped recent
                    try:
                        age_h = (time.time() - float(item.deleted_at_epoch or 0)) / 3600.0
                        item.is_just_deleted = age_h <= 72.0
                    except Exception:
                        item.is_just_deleted = False
                else:
                    item.is_just_deleted = False
                if sig == "temp_recent":
                    item.is_just_deleted = False
                if sig in ("recycle_bin", "hot_vault"):
                    if not item.integrity or item.integrity == "unknown":
                        # Promote recycle/vault without mobile thumbnail logic
                        if item.local_cache_path and os.path.isfile(item.local_cache_path):
                            item.integrity = INTEGRITY_EXCELLENT
                            item.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
                            item.integrity_score = 100
                elif item.signature == "mft" and item.local_cache_path:
                    pass
                else:
                    apply_sniff_to_item(item)
                    assess_recovery_integrity(item)
            results = filter_user_relevant_pc_hits(results)
            _dbg("Quick PC after junk filter: {} item(s)".format(len(results)))
        else:
            # ---------- DEEP (PC) — raw unalloc carve ONLY (no MFT/recycle/cache) ----------
            _dbg("DEEP PATH: raw_carve_engine_pc ONLY (IGNORE MFT index + recycle/cache)")
            try:
                flush_volume_caches(volume)
            except Exception:
                pass
            carved = raw_carve_engine_pc(
                volume,
                output_dir,
                max_bytes=max_bytes,
                progress_cb=progress_cb,
                found_cb=found_cb,
                cancel_cb=cancel_cb,
            )
            results.extend(carved)
            _dbg("Deep raw carve hits: {}".format(len(carved)))

    elif target == "mobile":
        client = AdbClient()
        if not client.available():
            _dbg("No adb — downloading platform-tools...")
            client.adb_path = ensure_local_adb()
        if serial is None:
            devices = list_adb_devices(client)
            if not devices:
                _dbg("No Android devices detected via adb.")
                return []
            serial = devices[0].serial
        _dbg("Using ADB device: {} | mode={}".format(serial, mode_name))

        if hotvault:
            _dbg("HOT VAULT GUARD PATH: pre-copy + watch deletes")
            stop_ev = threading.Event()

            def _guard_cancel_poll() -> None:
                while not stop_ev.is_set():
                    if cancel_cb and cancel_cb():
                        stop_ev.set()
                        return
                    time.sleep(0.4)

            poller = threading.Thread(target=_guard_cancel_poll, daemon=True)
            poller.start()
            results = run_hot_vault_guard(
                serial,
                client=client,
                duration_sec=600,
                poll_sec=2.0,
                vault_minutes=180,
                progress_cb=progress_cb,
                found_cb=found_cb,
                stop_event=stop_ev,
            )
            stop_ev.set()
        elif just:
            _dbg("JUST-DELETED PATH: MediaStore + recycle (~7 days) + Hot Vault orphans")
            results = scan_mobile_just_deleted(
                serial,
                client=client,
                minutes=MOBILE_JUST_DELETED_MINUTES,
                cache_dir=os.path.join(output_dir, "just_deleted", serial),
                max_files=max(800, int(max_files or 800)),
                progress_cb=progress_cb,
                found_cb=found_cb,
                use_hot_vault=True,
            )
        elif guard:
            # ---------- DELETE GUARD (Mobile) ----------
            _dbg("GUARD PATH: live watch for new .trashed/.pending/globalTrash")
            stop_ev = threading.Event()

            def _guard_cancel_poll() -> None:
                while not stop_ev.is_set():
                    if cancel_cb and cancel_cb():
                        stop_ev.set()
                        return
                    time.sleep(0.4)

            poller = threading.Thread(target=_guard_cancel_poll, daemon=True)
            poller.start()
            results = watch_mobile_deletes(
                serial,
                client=client,
                duration_sec=180,
                poll_sec=1.2,
                cache_dir=os.path.join(output_dir, "delete_guard"),
                progress_cb=progress_cb,
                found_cb=found_cb,
                stop_event=stop_ev,
            )
            stop_ev.set()
            for item in results:
                _apply_mobile_truth_integrity(item)
        elif maximum:
            # ---------- MAXIMUM NON-ROOT (Mobile) ----------
            _dbg("MAXIMUM PATH: all shared-storage trash/copy/cache avenues (no root)")
            results = scan_mobile_maximum(
                serial,
                client=client,
                cache_dir=os.path.join(output_dir, "maximum_mobile", serial),
                progress_cb=progress_cb,
                found_cb=found_cb,
                name_hint=name_hint or "",
            )
            for item in results:
                _apply_mobile_truth_integrity(item)
        elif not deep:
            # ---------- QUICK (Mobile) ----------
            _dbg("QUICK PATH: MediaStore is_trashed + .trashed* (NO raw / NO thumbdata carve)")
            results = scan_mobile(
                serial,
                client=client,
                deep=False,
                cache_dir=os.path.join(output_dir, "quick_mobile", serial),
                progress_cb=progress_cb,
                # Do not dig gallery disk caches — user wants no cache noise, and
                # shared PC scan-cache previously mixed other USB phones' PNGs.
                force_fallback=False,
                found_cb=found_cb,
                max_files=max(800, int(max_files or 800)),
            )
            for item in results:
                _apply_mobile_truth_integrity(item)
        else:
            # ---------- DEEP (Mobile) — raw + thumbdata carve (NOT Quick MediaStore path) ----------
            _dbg("DEEP PATH: scan_mobile_deep (raw blocks + thumbdata carve + Deep FS)")
            results = scan_mobile_deep(
                serial,
                client=client,
                cache_dir=os.path.join(output_dir, "deep_mobile"),
                max_bytes=max_bytes,
                progress_cb=progress_cb,
                found_cb=found_cb,
            )
            if not results:
                _dbg(
                    "Deep returned 0. Tip: use Maximum Non-Root or Quick Scan for "
                    "MediaStore/.globalTrash, or root the phone for full block carve."
                )

    else:
        raise ValueError("Unknown scan target '{}' (expected 'pc' or 'mobile').".format(target))

    results = filter_deleted_only(results)
    if target == "pc":
        results = filter_user_relevant_pc_hits(results)
    elif target == "mobile" and serial:
        before = len(results)
        results = filter_mobile_hits_for_usb_serial(results, serial, drop_cache=True)
        if before != len(results):
            _dbg(
                "USB serial filter kept {}/{} (dropped other-phone/cache hits)".format(
                    len(results), before
                )
            )
    assess_all_integrity(results)
    for item in results:
        if (item.signature or "").startswith("raw_") or item.signature == "deep_thumb_carve":
            if (item.signature or "").startswith("raw_"):
                _mark_raw_discovered(item)
            else:
                item.is_just_deleted = True
                if "💎 Raw Discovered" not in (item.meta_label or ""):
                    item.meta_label = (
                        (item.meta_label + ", ") if item.meta_label else ""
                    ) + "💎 Raw Discovered"
        elif item.signature in (
            "media_cache",
            "mobile_trash",
            "mobile_video_orphan",
            "deep_fs_trashed",
            "recycle_bin",
            "temp_recent",
            "hot_vault",
            "phone_shadow",
        ):
            if item.source_kind == "mobile":
                _apply_mobile_truth_integrity(item)
            elif item.local_cache_path and os.path.isfile(item.local_cache_path):
                _promote_cache_hit(item)

    _dbg(
        "Scan finished mode={} with {} item(s) (raw={})".format(
            mode_name,
            len(results),
            sum(
                1
                for r in results
                if (r.signature or "").startswith("raw_") or r.signature == "deep_thumb_carve"
            ),
        )
    )
    return sort_recovered_by_timeline(results)


# ---------------------------------------------------------------------------
# 12. Recovery + phone gallery sync
# ---------------------------------------------------------------------------

PHONE_GALLERY_DIR = "/sdcard/Pictures/Restored"


def _validate_written_output(item: RecoveredFile, dest_path: str) -> None:
    data = _safe_read_file_bytes(dest_path, max_bytes=PREVIEW_CACHE_MAX_BYTES + 1)
    if not data:
        try:
            os.remove(dest_path)
        except OSError:
            pass
        raise ValueError("Recovered output is empty.")
    # For large files, also check the real on-disk tail for JPEG/PNG end markers.
    try:
        full_size = os.path.getsize(dest_path)
    except OSError:
        full_size = len(data)
    if full_size > len(data):
        try:
            with open(dest_path, "rb") as fh:
                fh.seek(max(0, full_size - 64))
                tail = fh.read(64)
            data_for_footer = data[:64] + tail
        except OSError:
            data_for_footer = data
            full_size = len(data)
    else:
        data_for_footer = data

    ext = (item.extension or "").lower().lstrip(".")
    ok, reason = validate_recovered_content_detail(data, ext)
    if not ok:
        sniff_ext, sniff_mime = sniff_payload_type(data[: max(64, min(len(data), 4096))])
        if sniff_ext != "bin":
            ok2, _ = validate_recovered_content_detail(data, sniff_ext)
            if ok2:
                item.extension = sniff_ext
                item.mime_type = sniff_mime or item.mime_type
                ext = sniff_ext
                ok = True
                reason = ""
        if not ok and _looks_like_text(data):
            if not ext:
                item.extension = "txt"
                item.mime_type = "text/plain"
            _maybe_store_cached_data(item, data, limit=PREVIEW_CACHE_MAX_BYTES)
            return
        if not ok:
            # Keep known-good scan cache copy even if magic is unusual
            if item.local_cache_path and os.path.isfile(item.local_cache_path):
                try:
                    if full_size > 0 and full_size == os.path.getsize(item.local_cache_path):
                        if not media_bytes_are_preview_stub(item):
                            return
                except OSError:
                    pass
            try:
                os.remove(dest_path)
            except OSError:
                pass
            raise ValueError(
                "Recovered output failed integrity validation: {}".format(
                    reason or "unknown"
                )
            )

    if ext in IMAGE_EXTS or ext in ("jpg", "jpeg", "png", "gif", "webp", "bmp"):
        # Build a stand-in blob with real tail for EOI/IEND checks
        probe = data if full_size <= len(data) else (data[:1024] + data_for_footer[-64:])
        if full_size <= len(data):
            probe = data
        else:
            try:
                with open(dest_path, "rb") as fh:
                    head = fh.read(1024)
                    fh.seek(max(0, full_size - 64))
                    tail = fh.read(64)
                probe = head + b"\x00" * 8 + tail
            except OSError:
                probe = data
        if not image_payload_complete(probe if full_size <= len(data) else _read_file_head_tail(dest_path), ext):
            # Soft-fail for images: keep file but mark partial (user can still open top of photo)
            item.integrity = INTEGRITY_PARTIAL
            item.integrity_label = INTEGRITY_LABELS[INTEGRITY_PARTIAL]
            item.integrity_score = 50
            item.integrity_reason = (
                "Photo/video end marker missing — file may show a gray/blank bottom (truncated recovery)."
            )
            if "Incomplete photo" not in (item.meta_label or ""):
                item.meta_label = (
                    (item.meta_label + ", ") if item.meta_label else ""
                ) + "Incomplete photo (truncated)"
            return

    if full_size <= PREVIEW_CACHE_MAX_BYTES:
        _maybe_store_cached_data(item, data if full_size <= len(data) else _safe_read_file_bytes(dest_path), limit=PREVIEW_CACHE_MAX_BYTES)


def _read_file_head_tail(path: str, head_n: int = 1024, tail_n: int = 64) -> bytes:
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            head = fh.read(head_n)
            if size <= head_n + tail_n:
                return head
            fh.seek(max(0, size - tail_n))
            tail = fh.read(tail_n)
        return head + b"\x00\x00\x00\x00" + tail
    except OSError:
        return b""


def recover_files(
    items: Sequence[RecoveredFile],
    output_dir: str,
    progress_cb: Optional[Callable[[int, int], None]] = None,
) -> List[RecoveredFile]:
    """
    Materialize recovered items to disk in output_dir: writes in-memory
    payload bytes directly, copies from an existing local_cache_path, or (for
    PC items known only by disk_offset/size) reads straight from the source
    volume.
    """
    os.makedirs(output_dir, exist_ok=True)
    saved: List[RecoveredFile] = []
    total = len(items)

    for idx, item in enumerate(items):
        # Prefer human-readable name: strip .trashed-ID- / .pending-ID- / leading-dot
        display_name = strip_mediastore_trash_prefix(item.file_name or "") or (
            item.file_name or "recovered_{}".format(idx)
        )
        safe_name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", display_name) or "recovered_{}".format(
            idx
        )
        dest_path = os.path.join(output_dir, safe_name)
        base, ext = os.path.splitext(dest_path)
        counter = 1
        while os.path.exists(dest_path):
            dest_path = "{}_{}{}".format(base, counter, ext)
            counter += 1

        try:
            if _write_cached_data(item, dest_path):
                pass
            elif item.payload is not None:
                with open(dest_path, "wb") as fh:
                    fh.write(item.payload)
            elif (
                item.source_kind == "mobile"
                and item.device_id
                and item.original_path
                and item.original_path.startswith("/")
            ):
                # Always prefer a fresh full ADB pull for mobile orphans when the
                # scan only kept a 2MB preview or metadata stub.
                client = AdbClient()
                if not client.available():
                    client.adb_path = ensure_local_adb()
                local_sz = 0
                if item.local_cache_path and os.path.isfile(item.local_cache_path):
                    local_sz = os.path.getsize(item.local_cache_path)
                need_full = (
                    local_sz == 0
                    or (item.size_bytes and local_sz < int(item.size_bytes) * 0.9)
                    or media_bytes_are_preview_stub(item)
                )
                # Truncated JPEG/PNG cached locally — always re-pull original from phone
                if not need_full and local_sz > 0:
                    try:
                        sample = _safe_read_file_bytes(
                            item.local_cache_path, max_bytes=PREVIEW_CACHE_MAX_BYTES + 1
                        )
                        if sample and (item.extension or "").lower() in IMAGE_EXTS:
                            if local_sz <= PREVIEW_CACHE_MAX_BYTES:
                                sample = _safe_read_file_bytes(item.local_cache_path)
                            if not image_payload_complete(sample, item.extension):
                                need_full = True
                    except Exception:
                        pass
                if need_full:
                    timeout = _pull_timeout_for_size(int(item.size_bytes or 0))
                    ok = client.pull(
                        item.device_id, item.original_path, dest_path, timeout=timeout
                    )
                    if not ok:
                        if _write_cached_data(item, dest_path):
                            pass
                        elif item.local_cache_path and os.path.isfile(item.local_cache_path):
                            shutil.copyfile(item.local_cache_path, dest_path)
                        else:
                            log(
                                "Skipping {}: mobile full pull failed for {}.".format(
                                    item.file_name, item.original_path
                                )
                            )
                            continue
                else:
                    shutil.copyfile(item.local_cache_path, dest_path)

                # Best-effort: put file back into a visible gallery name on the phone
                # (file-manager MediaStore trash / Xiaomi .globalTrash).
                name_l = (item.file_name or "").lower()
                path_l = (item.original_path or "").lower()
                if (
                    name_l.startswith(".trashed")
                    or name_l.startswith(".pending")
                    or "/.globaltrash/" in path_l
                ):
                    new_remote = undelete_mobile_mediastore_path(
                        client, item.device_id, item.original_path
                    )
                    if new_remote:
                        item.original_path = new_remote
                        item.file_name = new_remote.rsplit("/", 1)[-1]
                        if "Undeleted on phone" not in (item.meta_label or ""):
                            item.meta_label = (
                                (item.meta_label + ", ") if item.meta_label else ""
                            ) + "Undeleted on phone"
            elif item.local_cache_path and os.path.isfile(item.local_cache_path):
                if os.path.abspath(item.local_cache_path) != os.path.abspath(dest_path):
                    shutil.copyfile(item.local_cache_path, dest_path)
                else:
                    dest_path = item.local_cache_path
            elif item.disk_offset >= 0 and item.source_volume and item.size_bytes > 0:
                handle = open_volume(item.source_volume)
                try:
                    handle.seek(item.disk_offset)
                    remaining = item.size_bytes
                    with open(dest_path, "wb") as fh:
                        while remaining > 0:
                            chunk = handle.read(min(EXTRACT_BLOCK_SIZE, remaining))
                            if not chunk:
                                break
                            fh.write(chunk)
                            remaining -= len(chunk)
                finally:
                    handle.close()
                try:
                    _validate_written_output(item, dest_path)
                except Exception:
                    if _write_cached_data(item, dest_path):
                        _validate_written_output(item, dest_path)
                    else:
                        raise
            else:
                log("Skipping {}: no payload, cache path, or resolvable disk location.".format(item.file_name))
                continue

            if not (item.disk_offset >= 0 and item.source_volume and item.size_bytes > 0):
                try:
                    _validate_written_output(item, dest_path)
                except Exception:
                    # Disk/local copy may already be TRIM'd — fall back to Inspect cache
                    try:
                        if os.path.isfile(dest_path) and os.path.abspath(
                            dest_path
                        ) != os.path.abspath(item.local_cache_path or ""):
                            os.remove(dest_path)
                    except OSError:
                        pass
                    if _write_cached_data(item, dest_path):
                        _validate_written_output(item, dest_path)
                    else:
                        raise
            item.local_cache_path = dest_path
            # Keep the cleaned display name for the saved PC file
            if display_name and display_name != item.file_name:
                if not (item.meta_label and "Undeleted on phone" in item.meta_label):
                    item.file_name = os.path.basename(dest_path)
            if item.source_kind == "mobile":
                # After full pull, re-evaluate honestly (preview stubs become Excellent when complete)
                if item.meta_label and "Preview (full on Recover)" in item.meta_label:
                    item.meta_label = item.meta_label.replace(
                        "Preview (full on Recover)", "Full Recovered"
                    ).replace(", ,", ",").strip(", ")
                _apply_mobile_truth_integrity(item)
                # Full-size original from MediaStore trash → promote to Excellent when complete
                try:
                    got = os.path.getsize(dest_path)
                except OSError:
                    got = 0
                declared = int(item.size_bytes or 0)
                if got > 0 and (declared <= 0 or got >= int(declared * 0.95)):
                    head = b""
                    try:
                        with open(dest_path, "rb") as fh:
                            head = fh.read(65536)
                    except OSError:
                        head = b""
                    sniff_ext, _mime = sniff_payload_type(head)
                    if sniff_ext in IMAGE_EXTS or sniff_ext in VIDEO_EXTS or (
                        (item.extension or "").lower() in (IMAGE_EXTS | VIDEO_EXTS)
                    ):
                        item.size_bytes = got
                        item.integrity = INTEGRITY_EXCELLENT
                        item.integrity_label = INTEGRITY_LABELS[INTEGRITY_EXCELLENT]
                        item.integrity_score = 100
                        item.integrity_reason = (
                            "Complete existing file — full MediaStore/OEM trash bytes saved to PC."
                        )
            else:
                assess_recovery_integrity(item)
            saved.append(item)
        except Exception as exc:
            log("Failed to recover {}: {}".format(item.file_name, exc))

        if progress_cb:
            progress_cb(idx + 1, total)

    return saved


def push_recovered_to_phone_gallery(
    items: Sequence[RecoveredFile],
    serial: str,
    client: Optional[AdbClient] = None,
    remote_dir: str = PHONE_GALLERY_DIR,
) -> List[RecoveredFile]:
    """Push locally-recovered media files back onto a phone's gallery folder and trigger a media scan."""
    client = client or AdbClient()
    if not client.available():
        log("adb is not available; cannot push to phone gallery.")
        return []

    client.mkdir_p(serial, remote_dir)
    pushed: List[RecoveredFile] = []

    for item in items:
        if not item.local_cache_path or not os.path.isfile(item.local_cache_path):
            continue
        if item.extension.lower() not in MEDIA_EXTS:
            continue

        remote_path = "{}/{}".format(remote_dir, os.path.basename(item.local_cache_path))
        try:
            if client.push(serial, item.local_cache_path, remote_path):
                client.trigger_media_scan(serial, remote_path)
                item.device_id = serial
                item.original_path = remote_path
                pushed.append(item)
            else:
                log("Failed to push {} to device {}.".format(item.file_name, serial))
        except Exception as exc:
            log("Error pushing {} to device: {}".format(item.file_name, exc))

    return pushed


WISE_TEMP_DIR_NAMES = (
    "WiseDataScanCache",
    "WiseMobileCache",
    "wise_data_mobile_cache",
    "wise_mobile_deep",
    "wise_data_recovery",
    "wise_pc_fallback",
    "wise_pytsk_deleted",
    "wise_mobile_raw_carve",
    # Dev/test leftovers from engine smoke runs
    "wise_vid_test",
    "wise_vid_test2",
    "wise_qtest",
    "wise_ts",
    "wise_verify_recent",
    "wise_verify_newest",
)


def cleanup_wise_temp_cache(
    max_age_hours: float = 24,
    max_total_bytes: int = 400 * 1024 * 1024,
) -> Tuple[int, int]:
    """
    Prune Wise Data scan caches under the system temp folder.

    Scan / carve sessions can leave multi-GB files on C: when previews were
    not used or PC deep carve ran. Deletes files older than *max_age_hours*,
    then enforces *max_total_bytes* by removing oldest files first.

    Returns (bytes_freed, paths_removed).
    """
    temp_root = tempfile.gettempdir()
    now = time.time()
    age_cutoff = now - (max_age_hours * 3600.0)
    bytes_freed = 0
    paths_removed = 0
    survivors: List[Tuple[float, int, str]] = []

    for name in WISE_TEMP_DIR_NAMES:
        root = os.path.join(temp_root, name)
        if not os.path.isdir(root):
            continue
        for dirpath, _dirnames, filenames in os.walk(root, topdown=False):
            for fname in filenames:
                fpath = os.path.join(dirpath, fname)
                try:
                    st = os.stat(fpath)
                except OSError:
                    continue
                mtime = float(st.st_mtime)
                size = int(st.st_size)
                if mtime < age_cutoff:
                    try:
                        os.remove(fpath)
                        bytes_freed += size
                        paths_removed += 1
                    except OSError:
                        pass
                else:
                    survivors.append((mtime, size, fpath))

    total_survivor = sum(s for _m, s, _p in survivors)
    if total_survivor > max_total_bytes and survivors:
        survivors.sort(key=lambda t: t[0])
        for _mtime, size, fpath in survivors:
            if total_survivor <= max_total_bytes:
                break
            try:
                os.remove(fpath)
                bytes_freed += size
                paths_removed += 1
                total_survivor -= size
            except OSError:
                pass

    for name in WISE_TEMP_DIR_NAMES:
        root = os.path.join(temp_root, name)
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, topdown=False):
            if not dirnames and not filenames:
                try:
                    os.rmdir(dirpath)
                except OSError:
                    pass
        try:
            if not os.listdir(root):
                os.rmdir(root)
        except OSError:
            pass

    if bytes_freed:
        log(
            "Temp cache cleanup freed {} ({} file(s)).".format(
                format_bytes(bytes_freed), paths_removed
            )
        )
    return bytes_freed, paths_removed


def restore_recovered_to_desktop(
    items: Sequence[RecoveredFile],
    desktop_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Copy recovered PC files onto the user's Desktop (original names).
    Returns {ok, failed, desktop, paths}.
    """
    desks = _user_desktop_dirs()
    desktop_dir = desktop_dir or (desks[0] if desks else os.path.join(os.path.expanduser("~"), "Desktop"))
    os.makedirs(desktop_dir, exist_ok=True)
    ok = 0
    failed = 0
    paths: List[str] = []
    for item in items:
        src = item.local_cache_path or ""
        if not src or not os.path.isfile(src):
            failed += 1
            continue
        name = strip_mediastore_trash_prefix(item.file_name or os.path.basename(src))
        # Prefer basename of original Desktop path when available
        op = item.original_path or ""
        if _is_desktop_path(op):
            name = os.path.basename(op.rstrip("\\/")) or name
        safe = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name) or "restored"
        dest = os.path.join(desktop_dir, safe)
        base, ext = os.path.splitext(dest)
        n = 1
        while os.path.exists(dest):
            dest = "{}_{}{}".format(base, n, ext)
            n += 1
        try:
            shutil.copy2(src, dest)
            paths.append(dest)
            ok += 1
        except OSError:
            failed += 1
    return {"ok": ok, "failed": failed, "desktop": desktop_dir, "paths": paths}


def choose_safe_recovery_dir(source_volume: str = "C:", preferred: Optional[str] = None) -> str:
    """Prefer a writable folder on a drive other than the scanned source volume."""
    if preferred:
        os.makedirs(preferred, exist_ok=True)
        return preferred
    src = volume_letter(source_volume or "C")
    candidates: List[str] = []
    for letter in "DEFGHIJKLMNOPQRSTUVWXYZ":
        if letter.upper() == src.upper():
            continue
        root = "{}:\\".format(letter)
        if os.path.isdir(root):
            candidates.append(os.path.join(root, "WiseDataRecovered"))
    candidates.append(os.path.join(r"C:\ProgramData\WiseSystemCache", "Recovered"))
    candidates.append(os.path.join(os.path.expanduser("~"), "WiseDataRecovered"))
    for path in candidates:
        try:
            os.makedirs(path, exist_ok=True)
            probe = os.path.join(path, ".write_test")
            with open(probe, "wb") as fh:
                fh.write(b"ok")
            os.remove(probe)
            return path
        except OSError:
            continue
    fallback = os.path.join(os.getcwd(), "WiseDataRecovered")
    os.makedirs(fallback, exist_ok=True)
    return fallback


def recover_files_with_phone_sync(
    items: Sequence[RecoveredFile],
    output_dir: Optional[str] = None,
    *,
    prefer_seek: bool = True,
    sync_to_phone: bool = False,
    device_serial: str = "",
    serial: Optional[str] = None,
    client: Optional[AdbClient] = None,
    progress_cb: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """
    Recover files to local disk and optionally push to phone gallery.
    Returns UI-friendly keys: local_paths, local_folder, phone_sync.
    """
    del prefer_seek  # reserved; recovery always uses payload/cache/volume
    if not output_dir:
        src = items[0].source_volume if items else "C:"
        output_dir = choose_safe_recovery_dir(
            "C:" if str(src).startswith("adb:") else src
        )
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    kind = (items[0].source_kind if items else "pc") or "pc"
    session = os.path.join(output_dir, "session_{}_{}".format(kind, stamp))
    os.makedirs(session, exist_ok=True)

    def _prog_adapt(done: int, total: int) -> None:
        if not progress_cb:
            return
        try:
            pct = int((done / max(total, 1)) * 100)
            progress_cb(pct, "Saving {}/{}".format(done, total))
        except TypeError:
            try:
                progress_cb(done, total)
            except Exception:
                pass
        except Exception:
            pass

    recovered = recover_files(items, session, progress_cb=_prog_adapt)
    local_paths = [
        (it.local_cache_path or "")
        for it in recovered
        if it.local_cache_path and os.path.isfile(it.local_cache_path)
    ]
    phone_sync: Optional[Dict[str, Any]] = None
    serial = (device_serial or serial or "").strip() or None

    if sync_to_phone and local_paths:
        client = client or AdbClient()
        if not client.available():
            client.adb_path = ensure_local_adb()
        if serial is None:
            devices = list_adb_devices(client)
            serial = devices[0].serial if devices else None
        ok = fail = 0
        errors: List[str] = []
        pushed_meta: List[Dict[str, str]] = []
        if not serial:
            errors.append("No Android device connected for gallery sync")
            fail = len(local_paths)
        else:
            if progress_cb:
                try:
                    progress_cb(10, "Pushing to phone gallery...")
                except Exception:
                    pass
            pushed = push_recovered_to_phone_gallery(recovered, serial, client=client)
            ok = len(pushed)
            fail = max(0, len(local_paths) - ok)
            for it in pushed:
                remote = "{}/{}".format(PHONE_GALLERY_DIR.rstrip("/"), os.path.basename(it.local_cache_path or it.file_name))
                pushed_meta.append({"local": it.local_cache_path or "", "remote": remote})
        phone_sync = {
            "ok": ok,
            "failed": fail,
            "remote_dir": PHONE_GALLERY_DIR,
            "pushed": pushed_meta,
            "errors": errors,
        }
        if progress_cb:
            try:
                progress_cb(100, "Phone sync done - {} pushed".format(ok))
            except Exception:
                pass

    return {
        "recovered": recovered,
        "pushed_to_phone": phone_sync["pushed"] if phone_sync else [],
        "output_dir": session,
        "local_paths": local_paths,
        "local_folder": session,
        "phone_sync": phone_sync,
    }


# ---------------------------------------------------------------------------
# 13. Background scan worker (GUI-compatible)
# ---------------------------------------------------------------------------


class ScanWorker(threading.Thread):
    """
    Background worker for the desktop GUI.

    Preferred GUI constructor:
      ScanWorker(drive, mode, target=..., device_id=..., progress_cb(pct,msg),
                 found_cb(item), done_cb(results, error))
    """

    def __init__(
        self,
        drive: str = "",
        mode: str = "deep",
        *,
        target: str = "pc",
        device_id: str = "",
        max_files: int = 400,
        max_read_bytes: int = 2 * 1024 * 1024 * 1024,
        progress_cb: Optional[Callable[[int, str], None]] = None,
        found_cb: Optional[Callable[[RecoveredFile], None]] = None,
        done_cb: Optional[Callable[[List[RecoveredFile], Optional[str]], None]] = None,
        name_hint: str = "",
        # legacy kwargs
        volume: Optional[str] = None,
        serial: Optional[str] = None,
        output_dir: Optional[str] = None,
        deep: Optional[bool] = None,
        max_bytes: Optional[int] = None,
        on_progress: Optional[Callable[[int, int], None]] = None,
        on_complete: Optional[Callable[[List[RecoveredFile]], None]] = None,
        on_error: Optional[Callable[[Exception], None]] = None,
    ):
        super().__init__(daemon=True)
        self.target = (target or "pc").lower()
        self.volume = volume or drive
        self.serial = serial or device_id
        self.mode = (mode or "deep").lower()
        self.deep = deep if deep is not None else self.mode in ("deep", "raw")
        # maximum is not deep — keep deep=False so run_scan branches correctly
        if self.mode in ("maximum", "max", "maximum_non_root"):
            self.deep = False
            self.mode = "maximum"
        if self.mode in ("guard", "delete_guard", "watch"):
            self.deep = False
            self.mode = "guard"
        if self.mode in ("just", "just_deleted", "recent"):
            self.deep = False
            self.mode = "just"
        if self.mode in ("hotvault", "hot_vault", "perfect", "hot"):
            self.deep = False
            self.mode = "hotvault"
        if self.mode in ("desktop_guard", "pc_guard", "shift_delete", "desktop"):
            self.deep = False
            self.mode = "desktop_guard"
        self.max_bytes = max_bytes if max_bytes is not None else max_read_bytes
        self.max_files = max_files
        self.output_dir = output_dir or os.path.join(
            tempfile.gettempdir(), "WiseDataScanCache"
        )
        self.progress_cb = progress_cb
        self.found_cb = found_cb
        self.done_cb = done_cb
        self.name_hint = name_hint or ""
        self.on_progress = on_progress
        self.on_complete = on_complete
        self.on_error = on_error
        self._cancel_event = threading.Event()
        self.results: List[RecoveredFile] = []
        self.error: Optional[str] = None

    def cancel(self) -> None:
        self._cancel_event.set()

    def _emit_progress(self, pct: int, msg: str) -> None:
        if self.progress_cb:
            try:
                self.progress_cb(max(0, min(100, int(pct))), msg)
            except Exception:
                pass
        if self.on_progress:
            try:
                self.on_progress(int(pct), 100)
            except Exception:
                pass

    def _progress_bridge(self, done: int, total: int) -> None:
        # Mobile Quick already sends percent units with total=100; keep that.
        if total == 100 and 0 <= done <= 100:
            pct = max(5, min(99, int(done)))
            self._emit_progress(pct, "Scanning... {}%".format(pct))
            return
        if total and total > 0:
            pct = int((done / total) * 90) + 5
        else:
            pct = min(95, 5 + (done % 90))
        # Prefer percent text over "3 / 5000" when totals are huge caps.
        if total and total >= 500:
            self._emit_progress(pct, "Scanning... {}%".format(pct))
        else:
            self._emit_progress(
                pct, "Scanning... {} / {}".format(done, total if total > 0 else "?")
            )

    def run(self) -> None:
        try:
            emitted: Set[Tuple[str, int, str]] = set()

            def _stream_found(item: RecoveredFile) -> None:
                key = (
                    item.checksum or "",
                    int(item.disk_offset),
                    item.local_cache_path or item.file_name,
                )
                if key in emitted:
                    return
                emitted.add(key)
                if self.found_cb:
                    try:
                        self.found_cb(item)
                    except Exception:
                        pass

            mode_label = (
                "DESKTOP GUARD"
                if self.mode == "desktop_guard"
                else (
                    "HOT VAULT"
                    if self.mode == "hotvault"
                    else (
                        "JUST-DELETED"
                        if self.mode == "just"
                        else (
                            "DELETE GUARD"
                            if self.mode == "guard"
                            else (
                                "DEEP/raw"
                                if self.deep
                                else ("MAXIMUM" if self.mode == "maximum" else "QUICK")
                            )
                        )
                    )
                )
            )
            self._emit_progress(
                2,
                "Starting {} {} scan (mode={})...".format(self.target, mode_label, self.mode),
            )
            _dbg(
                "ScanWorker dispatch: target={} mode={} deep={} max_bytes={}".format(
                    self.target, self.mode, self.deep, self.max_bytes if self.deep else None
                )
            )
            if self.target == "mobile" and not find_local_adb():
                self._emit_progress(3, "Preparing local adb...")
                ensure_local_adb()

            results = run_scan(
                target=self.target,
                volume=self.volume if self.target == "pc" else None,
                serial=self.serial if self.target == "mobile" else None,
                output_dir=self.output_dir,
                deep=self.deep,
                mode=self.mode,
                max_bytes=self.max_bytes if self.deep else None,
                max_files=self.max_files,
                progress_cb=self._progress_bridge,
                found_cb=_stream_found,
                cancel_cb=self._cancel_event.is_set,
                name_hint=self.name_hint,
            )
            # Cap list for UI — sort first so Shift+Delete extracts / recent
            # hits are not dropped when thousands of older MFT ghosts exist.
            hint = (self.name_hint or "").strip().lower()
            if results:
                if hint:
                    def _hint_hit(it: RecoveredFile) -> bool:
                        blob = " ".join(
                            [
                                it.file_name or "",
                                it.original_path or "",
                                it.meta_label or "",
                            ]
                        ).lower()
                        return hint in blob

                    matched = [r for r in results if _hint_hit(r)]
                    rest = [r for r in results if not _hint_hit(r)]
                    rest = sort_recovered_by_timeline(rest)
                    rest.sort(
                        key=lambda it: (
                            1 if (it.extension or "").lower() in IMAGE_EXTS else 0,
                            1
                            if (
                                it.payload
                                or it.local_cache_path
                                or int(it.integrity_score or 0) >= 80
                            )
                            else 0,
                            1 if it.is_just_deleted else 0,
                            float(it.deleted_at_epoch or it.modified_at_epoch or 0.0),
                        ),
                        reverse=True,
                    )
                    results = matched + rest
                else:
                    results = sort_recovered_by_timeline(results)
                    results.sort(
                        key=lambda it: (
                            1 if (it.extension or "").lower() in IMAGE_EXTS else 0,
                            1
                            if (
                                it.payload
                                or it.local_cache_path
                                or int(it.integrity_score or 0) >= 80
                            )
                            else 0,
                            1 if it.is_just_deleted else 0,
                            float(it.deleted_at_epoch or it.modified_at_epoch or 0.0),
                        ),
                        reverse=True,
                    )
            if self.max_files and len(results) > self.max_files:
                # Never drop name-hint matches when capping
                if hint:
                    keep_n = self.max_files
                    matched_n = sum(
                        1
                        for r in results
                        if hint
                        in (
                            (r.file_name or "")
                            + " "
                            + (r.original_path or "")
                            + " "
                            + (r.meta_label or "")
                        ).lower()
                    )
                    if matched_n > keep_n:
                        results = results[:matched_n]
                    else:
                        results = results[:keep_n]
                else:
                    results = results[: self.max_files]
            self.results = results
            if self.found_cb:
                for item in results:
                    _stream_found(item)
            self._emit_progress(100, "Scan complete - {} item(s)".format(len(results)))
            if self.on_complete:
                self.on_complete(results)
            if self.done_cb:
                self.done_cb(results, None)
        except Exception as exc:
            self.error = str(exc)
            log("ScanWorker error: {}".format(exc), force=True)
            if self.on_error:
                self.on_error(exc)
            if self.done_cb:
                self.done_cb([], str(exc))


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def _cli_main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Wise Data Recovery core engine")
    parser.add_argument("--target", choices=["pc", "mobile"], default="pc")
    parser.add_argument("--volume", default=None)
    parser.add_argument("--serial", default=None)
    parser.add_argument("--output", default=None)
    parser.add_argument("--deep", action="store_true", help="Legacy flag for Deep / raw carve")
    parser.add_argument(
        "--mode",
        choices=["quick", "deep"],
        default=None,
        help="Scan mode: quick (index/trash/cache) or deep (raw block carve)",
    )
    parser.add_argument("--no-admin-check", action="store_true")
    args = parser.parse_args()

    if args.target == "pc" and not args.no_admin_check:
        ensure_admin(relaunch=True, exit_parent=False)

    def _progress(done: int, total: int) -> None:
        if total and total > 0:
            log("Progress: {}/{}".format(done, total))

    mode = args.mode or ("deep" if args.deep else "quick")
    results = run_scan(
        target=args.target,
        volume=args.volume,
        serial=args.serial,
        output_dir=args.output,
        deep=mode == "deep",
        mode=mode,
        progress_cb=_progress,
    )

    log("Scan complete. {} item(s) found.".format(len(results)))
    for item in results[:50]:
        log(" - {}".format(item.to_row()))


if __name__ == "__main__":
    _cli_main()
