from django.urls import path

from .views import (
    FileAuditLogListView,
    FileContentView,
    FileDownloadView,
    FileEntriesView,
    FileMkdirView,
    FileMoveView,
    FileSourceDetailView,
    FileSourceListCreateView,
    FileSourceSeedDefaultView,
    FileSourceTestView,
    FileUploadView,
)


urlpatterns = [
    path("sources/", FileSourceListCreateView.as_view(), name="file-center-sources"),
    path("sources/seed-default/", FileSourceSeedDefaultView.as_view(), name="file-center-seed-default"),
    path("sources/<int:source_id>/", FileSourceDetailView.as_view(), name="file-center-source-detail"),
    path("sources/<int:source_id>/test/", FileSourceTestView.as_view(), name="file-center-source-test"),
    path("sources/<int:source_id>/entries/", FileEntriesView.as_view(), name="file-center-entries"),
    path("sources/<int:source_id>/mkdir/", FileMkdirView.as_view(), name="file-center-mkdir"),
    path("sources/<int:source_id>/upload/", FileUploadView.as_view(), name="file-center-upload"),
    path("sources/<int:source_id>/download/", FileDownloadView.as_view(), name="file-center-download"),
    path("sources/<int:source_id>/content/", FileContentView.as_view(), name="file-center-content"),
    path("sources/<int:source_id>/move/", FileMoveView.as_view(), name="file-center-move"),
    path("audit-logs/", FileAuditLogListView.as_view(), name="file-center-audit-logs"),
]
