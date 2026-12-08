from __future__ import annotations

import io
from pathlib import Path
import shutil
from typing import BinaryIO, Iterator
import zipfile

from .base import (
    FileCenterError,
    FileDriver,
    FileEntry,
    FileStreamResponse,
    guess_content_type,
    join_relative_path,
    normalize_relative_path,
)

LOCAL_CHUNK_SIZE = 256 * 1024


class LocalDriver(FileDriver):
    def __init__(self, root_path: str, *, public_url_prefix: str = "") -> None:
        clean_root = str(root_path or "").strip()
        if not clean_root:
            raise FileCenterError("本地文件源必须配置根目录路径。", 400)
        self.root = Path(clean_root).resolve()
        super().__init__(public_url_prefix=public_url_prefix)

    def _resolve(self, relative_path: str) -> Path:
        clean = normalize_relative_path(relative_path, allow_root=True)
        target = (self.root / clean).resolve() if clean else self.root
        if target != self.root and self.root not in target.parents:
            raise FileCenterError("目标路径越出文件源根目录范围。", 400)
        return target

    def test_connection(self) -> dict:
        if not self.root.is_dir():
            raise FileCenterError(f"本地目录不存在：{self.root}", 404)
        count = sum(1 for _ in self.root.iterdir())
        return {
            "ok": True,
            "driver": "local",
            "root_path": str(self.root),
            "capabilities": {
                "allow_upload": True,
                "allow_delete": True,
                "allow_search": True,
                "allow_archive": True,
                "auth": False,
            },
            "item_count": count,
        }

    def list_dir(self, path: str, search: str = "") -> dict:
        clean_path = normalize_relative_path(path, allow_root=True)
        target_dir = self._resolve(clean_path)
        if not target_dir.is_dir():
            raise FileCenterError(f"目录不存在：{clean_path or '/'}", 404)
        keyword = search.strip().lower()
        entries: list[FileEntry] = []
        iterator = target_dir.rglob("*") if keyword else target_dir.iterdir()
        for item in iterator:
            rel_from_current = item.relative_to(target_dir).as_posix()
            if keyword and keyword not in rel_from_current.lower():
                continue
            stat_info = item.stat()
            is_dir = item.is_dir()
            full_rel = join_relative_path(clean_path, rel_from_current)
            entries.append(
                FileEntry(
                    name=rel_from_current,
                    path=full_rel,
                    is_dir=is_dir,
                    size=0 if is_dir else stat_info.st_size,
                    mtime_ms=int(stat_info.st_mtime * 1000),
                    content_type="inode/directory" if is_dir else guess_content_type(item.name),
                    public_url=self.public_url_for(full_rel, is_dir=is_dir),
                )
            )
        entries.sort(key=lambda item: (not item.is_dir, item.name.lower()))
        return {
            "path": clean_path,
            "capabilities": {
                "allow_upload": True,
                "allow_delete": True,
                "allow_search": True,
                "allow_archive": True,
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
        target = self._resolve(clean_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with target.open("wb") as handle:
            while True:
                chunk = stream.read(LOCAL_CHUNK_SIZE)
                if not chunk:
                    break
                handle.write(chunk)
                written += len(chunk)
        return written

    def upload_file_path(self, path: str, local_path: Path, content_type: str = "") -> int:
        clean_path = normalize_relative_path(path, allow_root=False)
        target = self._resolve(clean_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(local_path, target)
        return target.stat().st_size

    def download_stream(self, path: str, *, archive: bool = False) -> FileStreamResponse:
        clean_path = normalize_relative_path(path, allow_root=archive)
        target = self._resolve(clean_path)
        if not target.exists():
            raise FileCenterError(f"目标不存在：{clean_path or '/'}", 404)
        if archive or target.is_dir():
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive_zip:
                for child in sorted(target.rglob("*")):
                    if child.is_file():
                        archive_zip.write(child, arcname=child.relative_to(target).as_posix())
            payload = buffer.getvalue()
            name = f"{target.name or 'root'}.zip"
            return FileStreamResponse(
                chunks=iter([payload]),
                content_type="application/zip",
                content_length=len(payload),
                file_name=name,
            )
        file_size = target.stat().st_size

        def iter_file() -> Iterator[bytes]:
            with target.open("rb") as handle:
                while True:
                    chunk = handle.read(LOCAL_CHUNK_SIZE)
                    if not chunk:
                        break
                    yield chunk

        return FileStreamResponse(
            chunks=iter_file(),
            content_type=guess_content_type(target.name),
            content_length=file_size,
            file_name=target.name,
        )

    def read_bytes(self, path: str, *, max_bytes: int | None = None) -> bytes:
        clean_path = normalize_relative_path(path, allow_root=False)
        target = self._resolve(clean_path)
        if not target.is_file():
            raise FileCenterError(f"文件不存在：{clean_path}", 404)
        with target.open("rb") as handle:
            if max_bytes is None:
                return handle.read()
            return handle.read(max_bytes)

    def mkdir(self, path: str) -> None:
        clean_path = normalize_relative_path(path, allow_root=False)
        target = self._resolve(clean_path)
        target.mkdir(parents=True, exist_ok=True)

    def move(self, source_path: str, target_path: str) -> None:
        clean_src = normalize_relative_path(source_path, allow_root=False)
        clean_dst = normalize_relative_path(target_path, allow_root=False)
        src = self._resolve(clean_src)
        dst = self._resolve(clean_dst)
        if not src.exists():
            raise FileCenterError(f"源文件或目录不存在：{clean_src}", 404)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))

    def delete(self, path: str) -> None:
        clean_path = normalize_relative_path(path, allow_root=False)
        target = self._resolve(clean_path)
        if not target.exists():
            return
        if target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()
