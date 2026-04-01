from django.shortcuts import render, redirect
from .models import Log
from .forms import LogUploadForm

def show_logs(request,*args,**kwargs):
    logs = Log.objects.all()
    return render(request,"logs.html",{"logs":logs})

def upload_log(request):
    if request.method == "POST":
        form = LogUploadForm(request.POST, request.FILES)
        if form.is_valid():
            log = form.save(commit=False)
            log.filename = log.file.name
            log.file_size = log.file.size
            log.status = "uploaded"
            log.save()
            return redirect("/logs/")
    else:
        form = LogUploadForm()
    return render(request, "upload_log.html", {"form": form})