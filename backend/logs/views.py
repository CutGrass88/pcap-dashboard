from django.shortcuts import render, redirect
from .models import Log
from .forms import LogUploadForm
from .log_handling.parser import parse_apache_file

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

            results = process_log(log)
            log.status = log.Status.PROCESSED
            log.save()

            return redirect("/logs/")
    else:
        form = LogUploadForm()
    return render(request, "upload_log.html", {"form": form})

def process_log(log):
    log.status = log.Status.PROCESSING
    log.save()
    with log.file.open("r") as f:
        return parse_apache_file(f)