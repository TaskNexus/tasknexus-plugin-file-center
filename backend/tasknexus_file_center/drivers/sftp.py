from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path, PurePosixPath
import stat
from typing import BinaryIO, Iterator

from .base import (
    FileCenterError,
    FileDriver,
    FileEntry,
    FileStreamResponse,
    guess_content_type,
    join_relative_path,
    normalize_relative_path,
)

SFTP_CHUNK_SIZE = 256 * 1024


class SftpDriver(FileDriver):
    def __init__(
        self,
        host: str,
        *,
        port: int = 22,
        username: str = "",
        password: str = "",
        root_path: str = "/",
        public_url_prefix: str = "",
    ) -> None:
        clean_host = str(host or "").strip()
        if not clean_host:
            raise FileCenterError("SFTP 文件源必须填写主机地址。", 400)
        self.host = clean_host
        self.port = int(port or 22)
        self.username = str(username or "").strip()
        self.password = password
        clean_root = "/" + "/".join(
            part for part in str(root_path or "/").replace("\\", "/").split("/") if part not in ("", ".")
        )
        self.root_path = clean_root or "/"
        super().__init__(public_url_prefix=public_url_prefix)

    @contextmanager
    def _open_sftp(self):
        import paramiko

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username or None,
                password=self.password or None,
                timeout=15,
            )
            sftp = client.open_sftp()
        except Exception as error:
            client.close()
            raise FileCenterError(f"连接 SFTP 服务器 {self.host}:{self.port} 失败：{error}", 502) from error
        try:
            yield sftp
        finally:
            sftp.close()
            client.close()

    def _remote_path(self, relative_path: str) -> str:
        clean = normalize_relative_path(relative_path, allow_root=True)
        if not clean:
            return self.root_path
        return str(PurePosixPath(self.root_path) / clean)

    def _ensure_remote_dirs(self, sftp, remote_dir: str) -> None:
        parts = [part for part in remote_dir.split("/") if part]
        current = ""
        for part in parts:
            current = f"{current}/{part}"
            try:
                sftp.stat(current)
            except FileNotFoundError:
                sftp.mkdir(current)

    def _remove_recursive(self, sftp, remote_target: str) -> None:
        info = sftp.stat(remote_target)
        if stat.S_ISDIR(info.st_mode):
            for child in sftp.listdir_attr(remote_target):
                child_path = f"{remote_target.rstrip('/')}/{child.filename}"
                self._remove_recursive(sftp, child_path)
            sftp.rmdir(remote_target)
        else:
            sftp.remove(remote_target)

    def test_connection(self) -> dict:
        with self._open_sftp() as sftp:
            items = sftp.listdir(self.root_path)
        return {
            "ok": True,
            "driver": "sftp",
            "host": self.host,
            "port": self.port,
            "root_path": self.root_path,
            "capabilities": {
                "allow_upload": True,
                "allow_delete": True,
                "allow_search": True,
                "allow_archive": False,
                "auth": True,
            },
            "item_count": len(items),
        }

    def list_dir(self, path: str, search: str = "") -> dict:
        clean_path = normalize_relative_path(path, allow_root=True)
        remote_dir = self._remote_path(clean_path)
        keyword = search.strip().lower()
        entries: list[FileEntry] = []
        with self._open_sftp() as sftp:
            try:
                attrs = sftp.listdir_attr(remote_dir)
            except FileNotFoundError as error:
                raise FileCenterError(f"目录不存在：{clean_path or '/'}", 404) from error
            for attr in attrs:
                name = attr.filename
                if keyword and keyword not in name.lower():
                    continue
                is_dir = stat.S_ISDIR(attr.st_mode)
                rel = join_relative_path(clean_path, name)
                entries.append(
                    FileEntry(
                        name=name,
                        path=rel,
                        is_dir=is_dir,
                        size=int(attr.st_size or 0),
                        mtime_ms=int((attr.st_mtime or 0) * 1000),
                        content_type="inode/directory" if is_dir else guess_content_type(name),
                        public_url=self.public_url_for(rel, is_dir=is_dir),
                    )
                )
        entries.sort(key=lambda item: (not item.is_dir, item.name.lower()))
        return {
            "path": clean_path,
            "capabilities": {
                "allow_upload": True,
                "allow_delete": True,
                "allow_search": True,
                "allow_archive": False,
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
        remote_file = self._remote_path(clean_path)
        parent_dir = str(PurePosixPath(remote_file).parent)
        written = 0
        with self._open_sftp() as sftp:
            self._ensure_remote_dirs(sftp, parent_dir)
            with sftp.open(remote_file, "wb") as handle:
                while True:
                    chunk = stream.read(SFTP_CHUNK_SIZE)
                    if not chunk:
                        break
                    handle.write(chunk)
                    written += len(chunk)
        return written

    def download_stream(self, path: str, *, archive: bool = False) -> FileStreamResponse:
        if archive:
            raise FileCenterError("SFTP 文件源暂不支持目录打包下载。", 400)
        clean_path = normalize_relative_path(path, allow_root=False)
        remote_file = self._remote_path(clean_path)
        file_name = Path(clean_path).name

        with self._open_sftp() as sftp:
            try:
                info = sftp.stat(remote_file)
            except FileNotFoundError as error:
                raise FileCenterError(f"文件不存在：{clean_path}", 404) from error
            if stat.S_ISDIR(info.st_mode):
                raise FileCenterError("不能直接下载目录，请选择具体文件。", 400)
            size_bytes = int(info.st_size or 0)

        def iter_sftp() -> Iterator[bytes]:
            with self._open_sftp() as sftp:
                with sftp.open(remote_file, "rb") as handle:
                    while True:
                        chunk = handle.read(SFTP_CHUNK_SIZE)
                        if not chunk:
                            break
                        yield chunk

        return FileStreamResponse(
            chunks=iter_sftp(),
            content_type=guess_content_type(file_name),
            content_length=size_bytes,
            file_name=file_name,
        )

    def read_bytes(self, path: str, *, max_bytes: int | None = None) -> bytes:
        clean_path = normalize_relative_path(path, allow_root=False)
        remote_file = self._remote_path(clean_path)
        with self._open_sftp() as sftp:
            try:
                with sftp.open(remote_file, "rb") as handle:
                    if max_bytes is None:
                        return handle.read()
                    return handle.read(max_bytes)
            except FileNotFoundError as error:
                raise FileCenterError(f"文件不存在：{clean_path}", 404) from error

    def mkdir(self, path: str) -> None:
        clean_path = normalize_relative_path(path, allow_root=False)
        remote_dir = self._remote_path(clean_path)
        with self._open_sftp() as sftp:
            self._ensure_remote_dirs(sftp, remote_dir)

    def move(self, source_path: str, target_path: str) -> None:
        clean_src = normalize_relative_path(source_path, allow_root=False)
        clean_dst = normalize_relative_path(target_path, allow_root=False)
        remote_src = self._remote_path(clean_src)
        remote_dst = self._remote_path(clean_dst)
        parent_dst = str(PurePosixPath(remote_dst).parent)
        with self._open_sftp() as sftp:
            self._ensure_remote_dirs(sftp, parent_dst)
            sftp.posix_rename(remote_src, remote_dst)

    def delete(self, path: str) -> None:
        clean_path = normalize_relative_path(path, allow_root=False)
        remote_target = self._remote_path(clean_path)
        with self._open_sftp() as sftp:
            try:
                self._remove_recursive(sftp, remote_target)
            except FileNotFoundError:
                return
