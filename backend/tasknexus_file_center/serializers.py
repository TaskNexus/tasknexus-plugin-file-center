from rest_framework import serializers

from plugin_system.crypto import encrypt_secret
from plugin_system.sdk.avatars import UserAvatarUrlField
from users.display import get_user_display_name

from .models import FileAuditLog, FileSource

MASKED_SECRET_SENTINEL = "__TASKNEXUS_SECRET_KEEP__"


class FileSourceSerializer(serializers.ModelSerializer):
    secret = serializers.CharField(write_only=True, required=False, allow_blank=True)
    has_secret = serializers.SerializerMethodField()

    class Meta:
        model = FileSource
        fields = [
            "id",
            "name",
            "slug",
            "driver",
            "base_url",
            "host",
            "port",
            "username",
            "secret",
            "has_secret",
            "root_path",
            "public_url_prefix",
            "allow_write",
            "allow_delete",
            "is_default",
            "enabled",
            "description",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["created_at", "updated_at"]

    def get_has_secret(self, obj: FileSource) -> bool:
        return bool(obj.encrypted_secret)

    def validate(self, attrs: dict) -> dict:
        driver = attrs.get("driver", getattr(self.instance, "driver", FileSource.Drivers.DUFS))
        base_url = attrs.get("base_url", getattr(self.instance, "base_url", ""))
        host = attrs.get("host", getattr(self.instance, "host", ""))
        root_path = attrs.get("root_path", getattr(self.instance, "root_path", "/"))
        if driver == FileSource.Drivers.DUFS:
            cleaned_url = str(base_url or "").strip()
            if not cleaned_url.startswith(("http://", "https://")):
                raise serializers.ValidationError({"base_url": "dufs 文件源必须填写 http:// 或 https:// 开头的服务地址。"})
            attrs["base_url"] = cleaned_url
        elif driver == FileSource.Drivers.SFTP:
            if not str(host or "").strip():
                raise serializers.ValidationError({"host": "SFTP 文件源必须填写服务器主机地址。"})
        elif driver == FileSource.Drivers.LOCAL:
            if not str(root_path or "").strip():
                raise serializers.ValidationError({"root_path": "本地文件源必须填写根目录路径。"})
        return attrs

    def _clear_other_defaults(self, current_id: int | None) -> None:
        queryset = FileSource.objects.filter(is_default=True)
        if current_id is not None:
            queryset = queryset.exclude(id=current_id)
        queryset.update(is_default=False)

    def create(self, validated_data: dict) -> FileSource:
        raw_secret = validated_data.pop("secret", "")
        validated_data["encrypted_secret"] = encrypt_secret(raw_secret) if raw_secret else ""
        if validated_data.get("is_default"):
            self._clear_other_defaults(None)
        elif not FileSource.objects.exists():
            validated_data["is_default"] = True
        return super().create(validated_data)

    def update(self, instance: FileSource, validated_data: dict) -> FileSource:
        raw_secret = validated_data.pop("secret", None)
        if raw_secret is not None and raw_secret != MASKED_SECRET_SENTINEL:
            validated_data["encrypted_secret"] = encrypt_secret(raw_secret) if raw_secret else ""
        if validated_data.get("is_default"):
            self._clear_other_defaults(instance.id)
        return super().update(instance, validated_data)


class FileAuditLogSerializer(serializers.ModelSerializer):
    operator_name = serializers.SerializerMethodField()
    operator_avatar_url = UserAvatarUrlField(source="operator")
    source_name = serializers.CharField(source="source.name", read_only=True, default="")

    class Meta:
        model = FileAuditLog
        fields = [
            "id",
            "source",
            "source_slug",
            "source_name",
            "operator",
            "operator_name",
            "operator_avatar_url",
            "action",
            "path",
            "target_path",
            "size_bytes",
            "succeeded",
            "error_message",
            "created_at",
        ]

    def get_operator_name(self, obj: FileAuditLog) -> str:
        return get_user_display_name(obj.operator) if obj.operator else "系统"
