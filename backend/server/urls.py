from django.contrib import admin
from django.urls import path
from django.conf import settings
from django.conf.urls.static import static

from pages.views import home_page
from logs.views import show_logs, upload_log

urlpatterns = [
    path('', home_page),
    path('admin/', admin.site.urls),
    path('logs/', show_logs),
    path('logs/upload/', upload_log)
]

if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)