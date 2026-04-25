from django.contrib import admin
from django.urls import path
from django.conf import settings
from django.conf.urls.static import static

from pages.views import home_page
from logs.views import show_logs, upload_log, show_log_analysis, delete_log, delete_all_logs


#URL paths and the corresponding function calls made when the path is requested
urlpatterns = [
    path('', home_page),
    path('admin/', admin.site.urls),
    path('logs/', show_logs),
    path('logs/upload/', upload_log),
    path('logs/<int:log_id>/analysis/', show_log_analysis),
    path('logs/<int:log_id>/delete/', delete_log),
    path('logs/delete-all/', delete_all_logs),
]

if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
