from django.contrib import admin

# Register your models here.
from .models import Log,LogAnalysis,StatusCodes,IPs,Methods,Paths,Alerts

admin.site.register(Log)
admin.site.register(LogAnalysis)
admin.site.register(StatusCodes)
admin.site.register(IPs)
admin.site.register(Methods)
admin.site.register(Paths)
admin.site.register(Alerts)