from django.shortcuts import render, redirect, get_object_or_404
from .models import Log
from .forms import LogUploadForm
from .log_handling.parser import parse_apache_file
from .log_handling.analyser import count_field_frequencies, find_suspicious_activity

def show_logs(request,*args,**kwargs):
    logs = Log.objects.all()
    return render(request,"logs.html",{"logs":logs})

def _build_top_rows(freq_data, limit):
    topRows = []
    sortedItems = sorted(freq_data.items(), key=lambda item: item[1], reverse=True)
    for rawValue, rawCount in sortedItems[:limit]:
        value = rawValue
        if isinstance(value, float) and value.is_integer():
            value = int(value)
        topRows.append({
            "value": value,
            "count": int(rawCount),
        })
    return topRows

def upload_log(request):
    if request.method == "POST":
        form = LogUploadForm(request.POST, request.FILES)
        if form.is_valid():
            log = form.save(commit=False)
            log.filename = log.file.name
            log.file_size = log.file.size
            log.status = Log.Status.UPLOADED
            log.save()

            return redirect(f"/logs/{log.id}/analysis/")
    else:
        form = LogUploadForm()
    return render(request, "upload_log.html", {"form": form})

def show_log_analysis(request, log_id):
    log = get_object_or_404(Log, id=log_id)

    try:
        parsedLog = process_log(log)
        frequencyData = count_field_frequencies(parsedLog)
        suspiciousData = find_suspicious_activity(parsedLog)
        topIpRows = _build_top_rows(frequencyData.get("ip_freq", {}), 15)
        topStatusRows = _build_top_rows(frequencyData.get("status_code_freq", {}), 10)
        topMethodRows = _build_top_rows(frequencyData.get("method_freq", {}), 10)
        topPathRows = _build_top_rows(frequencyData.get("path_freq", {}), 15)
        alertTypeRows = _build_top_rows(suspiciousData.get("alerts_by_type", {}), 10)

        log.status = Log.Status.PROCESSED
        log.save(update_fields=["status"])

        return render(
            request,
            "log_analysis.html",
            {
                "log": log,
                "parsedCount": len(parsedLog),
                "frequencyData": frequencyData,
                "suspiciousData": suspiciousData,
                "topIpRows": topIpRows,
                "topStatusRows": topStatusRows,
                "topMethodRows": topMethodRows,
                "topPathRows": topPathRows,
                "alertTypeRows": alertTypeRows,
                "errorMessage": "",
            },
        )
    except Exception as ex:
        log.status = Log.Status.ERROR
        log.save(update_fields=["status"])

        return render(
            request,
            "log_analysis.html",
            {
                "log": log,
                "parsedCount": 0,
                "frequencyData": {},
                "suspiciousData": {"n_alerts": 0, "n_ips_flagged": 0, "alerts_by_type": {}, "alerts": []},
                "topIpRows": [],
                "topStatusRows": [],
                "topMethodRows": [],
                "topPathRows": [],
                "alertTypeRows": [],
                "errorMessage": str(ex),
            },
        )

def process_log(log):
    log.status = Log.Status.PROCESSING
    log.save(update_fields=["status"])
    with log.file.open("r") as f:
        return parse_apache_file(f)

def delete_log(request, log_id):
    if request.method == "POST":
        log = get_object_or_404(Log, id=log_id)
        if log.file:
            log.file.delete(save=False)
        log.delete()
    return redirect("/logs/")

def delete_all_logs(request):
    if request.method == "POST":
        logs = Log.objects.all()
        for log in logs:
            if log.file:
                log.file.delete(save=False)
            log.delete()
    return redirect("/logs/")
