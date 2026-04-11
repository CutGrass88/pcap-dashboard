from django.shortcuts import render, redirect, get_object_or_404
from .models import Log,LogAnalysis,StatusCodes,IPs,Methods,Paths,Alerts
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

        print(frequencyData["n_valid_ips"])
        if not LogAnalysis.objects.filter(log_id=log.pk).exists():

            analysis = LogAnalysis(
                log = log,
                ValidIPs = frequencyData["n_valid_ips"],
                ValidLognames = frequencyData["n_valid_lognames"],
                ValidUsers = frequencyData["n_valid_users"],
                ValidTimestamps = frequencyData["n_valid_timestamps"],
                ValidTimezones = frequencyData["n_valid_timezones"],
                ValidMethods = frequencyData["n_valid_methods"],
                ValidPaths = frequencyData["n_valid_paths"],
                ValidProtocols = frequencyData["n_valid_protocols"],
                ValidStatusCodes = frequencyData["n_valid_status_codes"],
                ValidResponseSizes = frequencyData["n_valid_response_sizes"],
                ValidReferers = frequencyData["n_valid_referers"],
                ValidUserAgents = frequencyData["n_valid_user_agents"],
                ValidResponseTimes = frequencyData["n_valid_response_times"],
                ValidLines = frequencyData["n_valid_lines"],
                ParsedLines = len(parsedLog),
                SuspiciousAlerts = suspiciousData["n_alerts"],
                FlaggedIps = suspiciousData["n_ips_flagged"]
            )
            for row in topIpRows:
                IProw = IPs(
                    log = log,
                    value = row["value"],
                    count = row["count"]
                )
                IProw.save()
            for row in topStatusRows:
                Statusrow = StatusCodes(
                    log = log,
                    value = row["value"],
                    count = row["count"]
                )
                Statusrow.save()

            for row in topMethodRows:
                Methodrow = Methods(
                    log = log,
                    value = row["value"],
                    count = row["count"]
                )
                Methodrow.save()
                        
            for row in topPathRows:
                Pathrow = Paths(
                    log = log,
                    value = row["value"],
                    count = row["count"]
                )
                Pathrow.save()

            for alert in suspiciousData["alerts"] :
                AlertRow = Alerts(
                    log = log,
                    type = alert["type"],
                    severity = alert["severity"],
                    ip = alert["ip"],
                    count = alert["count"],
                    details = alert["details"]
                )
                AlertRow.save()

            analysis.save()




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
