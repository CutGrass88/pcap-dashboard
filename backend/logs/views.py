from django.shortcuts import render

# Create your views here.
from logs.models import Log
def show_logs(request,*args,**kwargs):
    logs = Log.objects.all()
    return render(request,"logs.html",{"logs":logs})