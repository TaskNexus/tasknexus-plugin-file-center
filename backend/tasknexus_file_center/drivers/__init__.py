from plugin_system.crypto import decrypt_secret

from ..models import FileSource
from .base import FileCenterError, FileDriver
from .dufs import DufsDriver
from .local import LocalDriver
from .sftp import SftpDriver


def build_driver_for_source(source: FileSource) -> FileDriver:
    secret = decrypt_secret(source.encrypted_secret) if source.encrypted_secret else ""
    if source.driver == FileSource.Drivers.DUFS:
        return DufsDriver(
            base_url=source.base_url,
            root_path=source.root_path,
            username=source.username,
            password=secret,
            public_url_prefix=source.public_url_prefix,
        )
    if source.driver == FileSource.Drivers.SFTP:
        return SftpDriver(
            host=source.host,
            port=source.port,
            username=source.username,
            password=secret,
            root_path=source.root_path,
            public_url_prefix=source.public_url_prefix,
        )
    if source.driver == FileSource.Drivers.LOCAL:
        return LocalDriver(
            root_path=source.root_path,
            public_url_prefix=source.public_url_prefix,
        )
    raise FileCenterError(f"不支持的文件源驱动类型：{source.driver}", 400)


__all__ = [
    "DufsDriver",
    "FileCenterError",
    "FileDriver",
    "LocalDriver",
    "SftpDriver",
    "build_driver_for_source",
]
