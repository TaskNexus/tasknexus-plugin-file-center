from django.db import models

from users.models import User


class FileSource(models.Model):
    class Drivers(models.TextChoices):
        DUFS = "dufs", "dufs / WebDAV"
        SFTP = "sftp", "SFTP"
        LOCAL = "local", "Local"

    name = models.CharField(max_length=128)
    slug = models.SlugField(max_length=64, unique=True)
    driver = models.CharField(max_length=16, choices=Drivers.choices, default=Drivers.DUFS)
    base_url = models.CharField(max_length=1024, blank=True, default="")
    host = models.CharField(max_length=255, blank=True, default="")
    port = models.PositiveIntegerField(default=22)
    username = models.CharField(max_length=128, blank=True, default="")
    encrypted_secret = models.TextField(blank=True, default="")
    root_path = models.CharField(max_length=512, blank=True, default="/")
    public_url_prefix = models.CharField(max_length=1024, blank=True, default="")
    allow_write = models.BooleanField(default=True)
    allow_delete = models.BooleanField(default=True)
    is_default = models.BooleanField(default=False)
    enabled = models.BooleanField(default=True)
    description = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-is_default", "name", "id"]

    def __str__(self) -> str:
        return f"FileSource<{self.slug}:{self.driver}>"


class FileAuditLog(models.Model):
    class Actions(models.TextChoices):
        UPLOAD = "upload", "Upload"
        EDIT = "edit", "Edit"
        MKDIR = "mkdir", "Mkdir"
        MOVE = "move", "Move"
        DELETE = "delete", "Delete"

    source = models.ForeignKey(
        FileSource,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="audit_logs",
    )
    source_slug = models.CharField(max_length=64, blank=True, default="")
    operator = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="file_center_audit_logs",
    )
    action = models.CharField(max_length=16, choices=Actions.choices)
    path = models.CharField(max_length=1024)
    target_path = models.CharField(max_length=1024, blank=True, default="")
    size_bytes = models.BigIntegerField(default=0)
    succeeded = models.BooleanField(default=True)
    error_message = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]
        indexes = [
            models.Index(fields=["source", "created_at"]),
            models.Index(fields=["action", "created_at"]),
        ]
