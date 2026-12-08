from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
import mimetypes
from pathlib import Path
from typing import BinaryIO, Iterator
from urllib.parse import quote

MAX_TEXT_EDIT_BYTES = 5 * 1024 * 1024


class FileCenterError(Exception):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


@dataclass
class FileEntry:
    name: str
    path: str
    is_dir: bool
    size: int
    mtime_ms: int
    content_type: str = ""
    public_url: str = ""


@dataclass
class FileStreamResponse:
    chunks: Iterator[bytes]
    content_type: str
    content_length: int | None
    file_name: str


def normalize_relative_path(raw_path: str, *, allow_root: bool = True) -> str:
    cleaned = str(raw_path or "").strip().replace("\\", "/")
    parts = [segment for segment in cleaned.split("/") if segment not in ("", ".")]
    for segment in parts:
        if segment == ".." or "\x00" in segment:
            raise FileCenterError("路径包含非法段（不允许包含 .. 或空字节）。", 400)
    normalized = "/".join(parts)
    if not normalized and not allow_root:
        raise FileCenterError("目标路径不能为空。", 400)
    return normalized


def join_relative_path(parent_path: str, child_name: str) -> str:
    clean_parent = normalize_relative_path(parent_path, allow_root=True)
    clean_child = normalize_relative_path(child_name, allow_root=False)
    return f"{clean_parent}/{clean_child}" if clean_parent else clean_child


def build_public_url(prefix: str, relative_path: str, *, is_dir: bool = False) -> str:
    clean_prefix = str(prefix or "").strip().rstrip("/")
    if not clean_prefix:
        return ""
    clean_rel = normalize_relative_path(relative_path, allow_root=True)
    if not clean_rel:
        return f"{clean_prefix}/"
    encoded = "/".join(quote(part, safe="") for part in clean_rel.split("/"))
    suffix = "/" if is_dir else ""
    return f"{clean_prefix}/{encoded}{suffix}"


def guess_content_type(file_name: str) -> str:
    lowered = file_name.lower()
    if lowered.endswith((".perfetto-trace", ".pftrace")):
        return "application/octet-stream"
    if lowered.endswith(".pbtx"):
        return "text/plain; charset=utf-8"
    guessed, _ = mimetypes.guess_type(file_name)
    return guessed or "application/octet-stream"


class FileDriver(ABC):
    def __init__(self, public_url_prefix: str = "") -> None:
        self.public_url_prefix = public_url_prefix.rstrip("/")

    def public_url_for(self, relative_path: str, *, is_dir: bool = False) -> str:
        return build_public_url(self.public_url_prefix, relative_path, is_dir=is_dir)

    @abstractmethod
    def test_connection(self) -> dict:
        raise NotImplementedError

    @abstractmethod
    def list_dir(self, path: str, search: str = "") -> dict:
        raise NotImplementedError

    @abstractmethod
    def upload_stream(self, path: str, stream: BinaryIO, size_bytes: int | None = None, content_type: str = "") -> int:
        raise NotImplementedError

    def upload_bytes(self, path: str, payload: bytes, content_type: str = "") -> int:
        import io

        return self.upload_stream(path, io.BytesIO(payload), size_bytes=len(payload), content_type=content_type)

    def upload_file_path(self, path: str, local_path: Path, content_type: str = "") -> int:
        size_bytes = local_path.stat().st_size
        with local_path.open("rb") as handle:
            return self.upload_stream(path, handle, size_bytes=size_bytes, content_type=content_type)

    @abstractmethod
    def download_stream(self, path: str, *, archive: bool = False) -> FileStreamResponse:
        raise NotImplementedError

    @abstractmethod
    def read_bytes(self, path: str, *, max_bytes: int | None = None) -> bytes:
        raise NotImplementedError

    def read_text(self, path: str, *, max_bytes: int = MAX_TEXT_EDIT_BYTES) -> str:
        raw = self.read_bytes(path, max_bytes=max_bytes + 1)
        if len(raw) > max_bytes:
            raise FileCenterError(f"文件体积超过在线编辑上限（{max_bytes // (1024 * 1024)} MB），请下载后查看。", 413)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise FileCenterError("当前文件不是 UTF-8 文本格式，无法在线编辑。", 400) from error

    def write_text(self, path: str, content: str) -> int:
        payload = content.encode("utf-8")
        if len(payload) > MAX_TEXT_EDIT_BYTES:
            raise FileCenterError(f"保存内容超过在线编辑上限（{MAX_TEXT_EDIT_BYTES // (1024 * 1024)} MB）。", 413)
        return self.upload_bytes(path, payload, content_type="text/plain; charset=utf-8")

    @abstractmethod
    def mkdir(self, path: str) -> None:
        raise NotImplementedError

    @abstractmethod
    def move(self, source_path: str, target_path: str) -> None:
        raise NotImplementedError

    @abstractmethod
    def delete(self, path: str) -> None:
        raise NotImplementedError

    def get_direct_upload_target(self, path: str) -> dict | None:
        return None
