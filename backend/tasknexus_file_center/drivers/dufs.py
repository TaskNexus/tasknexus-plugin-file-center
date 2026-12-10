from __future__ import annotations

import base64
from pathlib import Path
from typing import BinaryIO, Iterator
from urllib.parse import quote

import requests

from .base import (
    FileCenterError,
    FileDriver,
    FileEntry,
    FileStreamResponse,
    guess_content_type,
    join_relative_path,
    normalize_relative_path,
)

REQUEST_TIMEOUT_SECONDS = 30
STREAM_TIMEOUT_SECONDS = 600
STREAM_CHUNK_SIZE = 256 * 1024


class _SizedUploadStream:
    def __init__(self, stream: BinaryIO, total_bytes: int) -> None:
        self._stream = stream
        self._total_bytes = total_bytes
        self.written = 0

    def __len__(self) -> int:
        return self._total_bytes

    def read(self, size: int = -1) -> bytes:
        chunk_size = STREAM_CHUNK_SIZE if size is None or size < 0 else size
        chunk = self._stream.read(chunk_size)
        if chunk:
            self.written += len(chunk)
        return chunk


class DufsDriver(FileDriver):
    def __init__(
        self,
        base_url: str,
        *,
        root_path: str = "",
        username: str = "",
        password: str = "",
        public_url_prefix: str = "",
    ) -> None:
        clean_base = str(base_url or "").strip().rstrip("/")
        if not clean_base.startswith(("http://", "https://")):
            raise FileCenterError("dufs 文件源地址必须以 http:// 或 https:// 开头。", 400)
        self.base_url = clean_base
        self.root_path = normalize_relative_path(root_path, allow_root=True)
        self.username = username.strip()
        self.password = password
        effective_public = public_url_prefix.strip().rstrip("/") or self._build_url("")
        super().__init__(public_url_prefix=effective_public.rstrip("/"))

    def _auth_tuple(self) -> tuple[str, str] | None:
        if self.username or self.password:
            return (self.username, self.password)
        return None

    def _auth_headers(self) -> dict[str, str]:
        if not self.username and not self.password:
            return {}
        token = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {token}"}

    def _full_relative_path(self, relative_path: str) -> str:
        clean = normalize_relative_path(relative_path, allow_root=True)
        if self.root_path and clean:
            return f"{self.root_path}/{clean}"
        return self.root_path or clean

    def _build_url(self, relative_path: str, *, trailing_slash: bool = False) -> str:
        full_rel = self._full_relative_path(relative_path)
        if not full_rel:
            return f"{self.base_url}/"
        encoded = "/".join(quote(part, safe="") for part in full_rel.split("/"))
        suffix = "/" if trailing_slash else ""
        return f"{self.base_url}/{encoded}{suffix}"

    def _raise_for_response(self, response: requests.Response, action_label: str) -> None:
        if response.status_code == 404:
            raise FileCenterError(f"{action_label}失败：目标文件或目录不存在。", 404)
        if response.status_code in {401, 403}:
            raise FileCenterError(f"{action_label}失败：远端文件服务拒绝访问（HTTP {response.status_code}）。", 403)
        if not response.ok:
            snippet = response.text.strip()[:200]
            raise FileCenterError(
                f"{action_label}失败（HTTP {response.status_code}）：{snippet or '服务返回异常'}",
                502 if response.status_code >= 500 else response.status_code,
            )

    def test_connection(self) -> dict:
        url = self._build_url("", trailing_slash=True)
        try:
            response = requests.get(
                url,
                params={"json": ""},
                auth=self._auth_tuple(),
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
        except requests.RequestException as error:
            raise FileCenterError(f"无法连接到文件服务 {self.base_url}：{error}", 502) from error
        self._raise_for_response(response, "连接测试")
        payload = response.json()
        return {
            "ok": True,
            "driver": "dufs",
            "url": url,
            "capabilities": {
                "allow_upload": bool(payload.get("allow_upload")),
                "allow_delete": bool(payload.get("allow_delete")),
                "allow_search": bool(payload.get("allow_search")),
                "allow_archive": bool(payload.get("allow_archive")),
                "auth": bool(payload.get("auth")),
            },
            "item_count": len(payload.get("paths") or []),
        }

    def list_dir(self, path: str, search: str = "") -> dict:
        clean_path = normalize_relative_path(path, allow_root=True)
        url = self._build_url(clean_path, trailing_slash=True)
        params: dict[str, str] = {"json": ""}
        cleaned_search = search.strip()
        if cleaned_search:
            params["q"] = cleaned_search
        try:
            response = requests.get(
                url,
                params=params,
                auth=self._auth_tuple(),
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
        except requests.RequestException as error:
            raise FileCenterError(f"读取目录列表失败：{error}", 502) from error
        self._raise_for_response(response, "读取目录")
        payload = response.json()
        entries: list[FileEntry] = []
        for raw in payload.get("paths") or []:
            raw_name = str(raw.get("name") or "").strip().strip("/")
            if not raw_name:
                continue
            path_type = str(raw.get("path_type") or "")
            is_dir = path_type in {"Dir", "SymlinkDir"}
            item_rel_path = join_relative_path(clean_path, raw_name)
            entries.append(
                FileEntry(
                    name=raw_name,
                    path=item_rel_path,
                    is_dir=is_dir,
                    size=int(raw.get("size") or 0),
                    mtime_ms=int(raw.get("mtime") or 0),
                    content_type="inode/directory" if is_dir else guess_content_type(raw_name),
                    public_url=self.public_url_for(item_rel_path, is_dir=is_dir),
                )
            )
        entries.sort(key=lambda item: (not item.is_dir, item.name.lower()))
        return {
            "path": clean_path,
            "capabilities": {
                "allow_upload": bool(payload.get("allow_upload")),
                "allow_delete": bool(payload.get("allow_delete")),
                "allow_search": bool(payload.get("allow_search")),
                "allow_archive": bool(payload.get("allow_archive")),
            },
            "entries": entries,
        }

    def upload_stream(
        self,
        path: str,
        stream: BinaryIO,
        size_bytes: int | None = None,
        content_type: str = "",
    ) -> int:
        clean_path = normalize_relative_path(path, allow_root=False)
        url = self._build_url(clean_path, trailing_slash=False)
        headers: dict[str, str] = {}
        if content_type:
            headers["Content-Type"] = content_type

        sized_stream: _SizedUploadStream | None = None
        written = 0

        if size_bytes == 0:
            body: bytes | _SizedUploadStream | Iterator[bytes] = b""
        elif size_bytes is not None and size_bytes > 0:
            sized_stream = _SizedUploadStream(stream, size_bytes)
            body = sized_stream
        else:
            def body_chunks() -> Iterator[bytes]:
                nonlocal written
                while True:
                    chunk = stream.read(STREAM_CHUNK_SIZE)
                    if not chunk:
                        break
                    written += len(chunk)
                    yield chunk

            body = body_chunks()

        try:
            response = requests.put(
                url,
                data=body,
                headers=headers,
                auth=self._auth_tuple(),
                timeout=STREAM_TIMEOUT_SECONDS,
            )
        except requests.RequestException as error:
            raise FileCenterError(f"上传文件到 {clean_path} 失败：{error}", 502) from error
        self._raise_for_response(response, "上传文件")
        return sized_stream.written if sized_stream is not None else written

    def download_stream(self, path: str, *, archive: bool = False) -> FileStreamResponse:
        clean_path = normalize_relative_path(path, allow_root=archive)
        url = self._build_url(clean_path, trailing_slash=archive)
        params = {"zip": ""} if archive else None
        try:
            response = requests.get(
                url,
                params=params,
                auth=self._auth_tuple(),
                stream=True,
                timeout=STREAM_TIMEOUT_SECONDS,
            )
        except requests.RequestException as error:
            raise FileCenterError(f"下载文件失败：{error}", 502) from error
        if not response.ok:
            try:
                self._raise_for_response(response, "下载文件")
            finally:
                response.close()

        base_name = Path(clean_path).name if clean_path else "root"
        file_name = f"{base_name}.zip" if archive else base_name
        raw_length = response.headers.get("Content-Length")
        content_length = int(raw_length) if raw_length and raw_length.isdigit() else None
        content_type = (
            "application/zip"
            if archive
            else response.headers.get("Content-Type") or guess_content_type(file_name)
        )

        def iter_body() -> Iterator[bytes]:
            try:
                for chunk in response.iter_content(chunk_size=STREAM_CHUNK_SIZE):
                    if chunk:
                        yield chunk
            finally:
                response.close()

        return FileStreamResponse(
            chunks=iter_body(),
            content_type=content_type,
            content_length=content_length,
            file_name=file_name,
        )

    def read_bytes(self, path: str, *, max_bytes: int | None = None) -> bytes:
        clean_path = normalize_relative_path(path, allow_root=False)
        url = self._build_url(clean_path, trailing_slash=False)
        try:
            response = requests.get(
                url,
                auth=self._auth_tuple(),
                stream=True,
                timeout=STREAM_TIMEOUT_SECONDS,
            )
        except requests.RequestException as error:
            raise FileCenterError(f"读取文件失败：{error}", 502) from error
        try:
            self._raise_for_response(response, "读取文件")
            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_content(chunk_size=STREAM_CHUNK_SIZE):
                if not chunk:
                    continue
                if max_bytes is not None and total + len(chunk) > max_bytes:
                    chunks.append(chunk[: max_bytes - total])
                    break
                chunks.append(chunk)
                total += len(chunk)
            return b"".join(chunks)
        finally:
            response.close()

    def mkdir(self, path: str) -> None:
        clean_path = normalize_relative_path(path, allow_root=False)
        url = self._build_url(clean_path, trailing_slash=True)
        try:
            response = requests.request(
                "MKCOL",
                url,
                auth=self._auth_tuple(),
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
        except requests.RequestException as error:
            raise FileCenterError(f"创建目录失败：{error}", 502) from error
        if response.status_code not in {200, 201, 204, 405}:
            self._raise_for_response(response, "创建目录")

    def move(self, source_path: str, target_path: str) -> None:
        clean_src = normalize_relative_path(source_path, allow_root=False)
        clean_dst = normalize_relative_path(target_path, allow_root=False)
        src_url = self._build_url(clean_src, trailing_slash=False)
        dst_url = self._build_url(clean_dst, trailing_slash=False)
        try:
            response = requests.request(
                "MOVE",
                src_url,
                headers={"Destination": dst_url, "Overwrite": "T"},
                auth=self._auth_tuple(),
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
        except requests.RequestException as error:
            raise FileCenterError(f"移动或重命名失败：{error}", 502) from error
        self._raise_for_response(response, "移动或重命名")

    def delete(self, path: str) -> None:
        clean_path = normalize_relative_path(path, allow_root=False)
        url = self._build_url(clean_path, trailing_slash=False)
        try:
            response = requests.delete(
                url,
                auth=self._auth_tuple(),
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
        except requests.RequestException as error:
            raise FileCenterError(f"删除目标失败：{error}", 502) from error
        if response.status_code == 404:
            return
        self._raise_for_response(response, "删除")

    def get_direct_upload_target(self, path: str) -> dict | None:
        clean_path = normalize_relative_path(path, allow_root=False)
        return {
            "upload_url": self._build_url(clean_path, trailing_slash=False),
            "method": "PUT",
            "headers": self._auth_headers(),
            "public_url": self.public_url_for(clean_path, is_dir=False),
        }
