from __future__ import annotations

import io
from pathlib import Path
import tempfile
from unittest.mock import MagicMock, patch
import zipfile

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from rest_framework.test import APIClient

from .drivers.base import FileCenterError, normalize_relative_path
from .drivers.dufs import DufsDriver
from .drivers.local import LocalDriver
from .models import FileAuditLog, FileSource
from .services import file_center_storage_service, seed_default_dl_gem_source

User = get_user_model()


class FileCenterDriverTests(TestCase):
    def test_normalize_relative_path_rejects_traversal(self) -> None:
        self.assertEqual(normalize_relative_path("/a/b/c.txt"), "a/b/c.txt")
        self.assertEqual(normalize_relative_path(""), "")
        with self.assertRaises(FileCenterError):
            normalize_relative_path("../etc/passwd")
        with self.assertRaises(FileCenterError):
            normalize_relative_path("foo/../../bar")
        with self.assertRaises(FileCenterError):
            normalize_relative_path("", allow_root=False)

    def test_local_driver_full_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as root_dir:
            driver = LocalDriver(root_dir, public_url_prefix="http://dl.gem.io")
            connection = driver.test_connection()
            self.assertTrue(connection["ok"])

            driver.mkdir("autotest/runs/1")
            written = driver.upload_bytes("autotest/runs/1/hello.txt", b"hello world")
            self.assertEqual(written, 11)

            listing = driver.list_dir("autotest/runs/1")
            self.assertEqual(len(listing["entries"]), 1)
            self.assertEqual(listing["entries"][0].name, "hello.txt")
            self.assertEqual(listing["entries"][0].public_url, "http://dl.gem.io/autotest/runs/1/hello.txt")

            self.assertEqual(driver.read_text("autotest/runs/1/hello.txt"), "hello world")
            driver.write_text("autotest/runs/1/hello.txt", "updated text")
            self.assertEqual(driver.read_text("autotest/runs/1/hello.txt"), "updated text")

            driver.move("autotest/runs/1/hello.txt", "autotest/runs/1/renamed.txt")
            search_listing = driver.list_dir("", search="renamed")
            self.assertEqual(len(search_listing["entries"]), 1)

            archive_stream = driver.download_stream("autotest/runs/1", archive=True)
            archive_bytes = b"".join(archive_stream.chunks)
            with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as zf:
                self.assertIn("renamed.txt", zf.namelist())

            driver.delete("autotest/runs/1/renamed.txt")
            self.assertEqual(len(driver.list_dir("autotest/runs/1")["entries"]), 0)

    def test_dufs_driver_operations_and_direct_upload_target(self) -> None:
        driver = DufsDriver("http://dl.gem.io/", public_url_prefix="http://dl.gem.io")
        target = driver.get_direct_upload_target("autotest/runs/42/trace.perfetto-trace")
        self.assertIsNotNone(target)
        self.assertEqual(target["method"], "PUT")
        self.assertEqual(target["upload_url"], "http://dl.gem.io/autotest/runs/42/trace.perfetto-trace")
        self.assertEqual(target["public_url"], "http://dl.gem.io/autotest/runs/42/trace.perfetto-trace")

        mock_list_resp = MagicMock(status_code=200, ok=True)
        mock_list_resp.json.return_value = {
            "allow_upload": True,
            "allow_delete": True,
            "allow_search": True,
            "allow_archive": True,
            "paths": [
                {"path_type": "Dir", "name": "android", "mtime": 1700000000000, "size": 0},
                {"path_type": "File", "name": "report.html", "mtime": 1700000001000, "size": 2048},
            ],
        }
        with patch("tasknexus_file_center.drivers.dufs.requests.get", return_value=mock_list_resp) as mock_get:
            listing = driver.list_dir("autotest")
            self.assertEqual(len(listing["entries"]), 2)
            self.assertTrue(listing["entries"][0].is_dir)
            self.assertEqual(listing["entries"][1].public_url, "http://dl.gem.io/autotest/report.html")
            mock_get.assert_called_once()

        mock_put_resp = MagicMock(status_code=201, ok=True)
        uploaded_chunks: list[bytes] = []

        def fake_put(url, data=None, **kwargs):
            if data is not None:
                uploaded_chunks.extend(list(data))
            return mock_put_resp

        with patch("tasknexus_file_center.drivers.dufs.requests.put", side_effect=fake_put) as mock_put:
            size = driver.upload_bytes("autotest/sample.txt", b"abc")
            self.assertEqual(size, 3)
            self.assertEqual(b"".join(uploaded_chunks), b"abc")
            mock_put.assert_called_once()

        mock_move_resp = MagicMock(status_code=204, ok=True)
        with patch("tasknexus_file_center.drivers.dufs.requests.request", return_value=mock_move_resp) as mock_req:
            driver.move("autotest/a.txt", "autotest/b.txt")
            args, kwargs = mock_req.call_args
            self.assertEqual(args[0], "MOVE")
            self.assertEqual(kwargs["headers"]["Destination"], "http://dl.gem.io/autotest/b.txt")

        mock_del_resp = MagicMock(status_code=204, ok=True)
        with patch("tasknexus_file_center.drivers.dufs.requests.delete", return_value=mock_del_resp) as mock_del:
            driver.delete("autotest/b.txt")
            mock_del.assert_called_once()


class FileCenterApiAndServiceTests(TestCase):
    def setUp(self) -> None:
        self.admin = User.objects.create_superuser(
            username="fc_admin",
            email="fc_admin@example.com",
            password="test-password-123",
        )
        self.client = APIClient()
        self.client.force_authenticate(user=self.admin)

    def test_seed_default_source_and_storage_service(self) -> None:
        response = self.client.post("/api/file-center/sources/seed-default/")
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.data["source"]["slug"], "dl-gem-io")
        self.assertEqual(response.data["source"]["base_url"], "http://dl.gem.io/")

        sources = file_center_storage_service.list_sources()
        self.assertEqual(len(sources), 1)
        direct = file_center_storage_service.get_direct_upload_target("dl-gem-io", "autotest/runs/7/a.html")
        self.assertEqual(direct["upload_url"], "http://dl.gem.io/autotest/runs/7/a.html")
        link = file_center_storage_service.get_browser_link("dl-gem-io", "autotest/runs/7/a.html")
        self.assertEqual(link["url"], "/file-center?source=dl-gem-io&path=autotest/runs/7")

    def test_local_source_api_crud_and_audit_logs(self) -> None:
        with tempfile.TemporaryDirectory() as root_dir:
            source = FileSource.objects.create(
                name="测试本地目录",
                slug="local-test",
                driver=FileSource.Drivers.LOCAL,
                root_path=root_dir,
                public_url_prefix="http://dl.gem.io",
                is_default=True,
                enabled=True,
            )
            test_resp = self.client.post(f"/api/file-center/sources/{source.id}/test/")
            self.assertEqual(test_resp.status_code, 200)
            self.assertTrue(test_resp.data["ok"])

            mkdir_resp = self.client.post(
                f"/api/file-center/sources/{source.id}/mkdir/",
                {"path": "perf/run1"},
                format="json",
            )
            self.assertEqual(mkdir_resp.status_code, 201)

            uploaded = SimpleUploadedFile("metrics.json", b'{"fps": 60}', content_type="application/json")
            upload_resp = self.client.post(
                f"/api/file-center/sources/{source.id}/upload/",
                {"path": "perf/run1", "files": uploaded},
            )
            self.assertEqual(upload_resp.status_code, 201)
            self.assertEqual(upload_resp.data["items"][0]["path"], "perf/run1/metrics.json")

            content_resp = self.client.get(
                f"/api/file-center/sources/{source.id}/content/",
                {"path": "perf/run1/metrics.json"},
            )
            self.assertEqual(content_resp.status_code, 200)
            self.assertEqual(content_resp.data["content"], '{"fps": 60}')

            edit_resp = self.client.put(
                f"/api/file-center/sources/{source.id}/content/",
                {"path": "perf/run1/metrics.json", "content": '{"fps": 120}'},
                format="json",
            )
            self.assertEqual(edit_resp.status_code, 200)
            self.assertEqual((Path(root_dir) / "perf/run1/metrics.json").read_text(encoding="utf-8"), '{"fps": 120}')

            move_resp = self.client.post(
                f"/api/file-center/sources/{source.id}/move/",
                {"source_path": "perf/run1/metrics.json", "target_path": "perf/run1/summary.json"},
                format="json",
            )
            self.assertEqual(move_resp.status_code, 200)

            download_resp = self.client.get(
                f"/api/file-center/sources/{source.id}/download/",
                {"path": "perf/run1/summary.json"},
            )
            self.assertEqual(download_resp.status_code, 200)
            self.assertEqual(b"".join(download_resp.streaming_content), b'{"fps": 120}')

            delete_resp = self.client.delete(
                f"/api/file-center/sources/{source.id}/entries/?path=perf/run1/summary.json"
            )
            self.assertEqual(delete_resp.status_code, 200)

            logs_resp = self.client.get("/api/file-center/audit-logs/")
            self.assertEqual(logs_resp.status_code, 200)
            self.assertEqual(FileAuditLog.objects.count(), 5)

            saved = file_center_storage_service.save_bytes("local-test", "autotest/runs/9/a.txt", b"ok")
            self.assertEqual(saved["size_bytes"], 2)
            self.assertEqual(file_center_storage_service.read_bytes("local-test", "autotest/runs/9/a.txt"), b"ok")
            file_center_storage_service.delete("local-test", "autotest/runs/9/a.txt")
            self.assertFalse((Path(root_dir) / "autotest/runs/9/a.txt").exists())

    def test_seed_default_idempotent(self) -> None:
        first, created_first = seed_default_dl_gem_source()
        second, created_second = seed_default_dl_gem_source()
        self.assertTrue(created_first)
        self.assertFalse(created_second)
        self.assertEqual(first.id, second.id)
