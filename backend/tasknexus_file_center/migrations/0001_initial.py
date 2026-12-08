from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    initial = True

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="FileSource",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=128)),
                ("slug", models.SlugField(max_length=64, unique=True)),
                (
                    "driver",
                    models.CharField(
                        choices=[("dufs", "dufs / WebDAV"), ("sftp", "SFTP"), ("local", "Local")],
                        default="dufs",
                        max_length=16,
                    ),
                ),
                ("base_url", models.CharField(blank=True, default="", max_length=1024)),
                ("host", models.CharField(blank=True, default="", max_length=255)),
                ("port", models.PositiveIntegerField(default=22)),
                ("username", models.CharField(blank=True, default="", max_length=128)),
                ("encrypted_secret", models.TextField(blank=True, default="")),
                ("root_path", models.CharField(blank=True, default="/", max_length=512)),
                ("public_url_prefix", models.CharField(blank=True, default="", max_length=1024)),
                ("allow_write", models.BooleanField(default=True)),
                ("allow_delete", models.BooleanField(default=True)),
                ("is_default", models.BooleanField(default=False)),
                ("enabled", models.BooleanField(default=True)),
                ("description", models.TextField(blank=True, default="")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={"ordering": ["-is_default", "name", "id"]},
        ),
        migrations.CreateModel(
            name="FileAuditLog",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("source_slug", models.CharField(blank=True, default="", max_length=64)),
                (
                    "action",
                    models.CharField(
                        choices=[
                            ("upload", "Upload"),
                            ("edit", "Edit"),
                            ("mkdir", "Mkdir"),
                            ("move", "Move"),
                            ("delete", "Delete"),
                        ],
                        max_length=16,
                    ),
                ),
                ("path", models.CharField(max_length=1024)),
                ("target_path", models.CharField(blank=True, default="", max_length=1024)),
                ("size_bytes", models.BigIntegerField(default=0)),
                ("succeeded", models.BooleanField(default=True)),
                ("error_message", models.TextField(blank=True, default="")),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "operator",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="file_center_audit_logs",
                        to=settings.AUTH_USER_MODEL,
                    ),
                ),
                (
                    "source",
                    models.ForeignKey(
                        blank=True,
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="audit_logs",
                        to="file_center.filesource",
                    ),
                ),
            ],
            options={"ordering": ["-created_at", "-id"]},
        ),
        migrations.AddIndex(
            model_name="fileauditlog",
            index=models.Index(fields=["source", "created_at"], name="file_center_source__74f536_idx"),
        ),
        migrations.AddIndex(
            model_name="fileauditlog",
            index=models.Index(fields=["action", "created_at"], name="file_center_action_7b8783_idx"),
        ),
    ]
