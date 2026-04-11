from django.db import models

class Log(models.Model):
    class Status(models.TextChoices):
        UPLOADED = "UPLOADED", "Uploaded"
        PROCESSING = "PROCESSING", "Processing"
        PROCESSED = "PROCESSED", "Processed"
        ERROR = "ERROR", "Error"

    file = models.FileField(upload_to="logs/", null=False, blank=False)
    filename = models.CharField(max_length=255, blank=True)
    uploaded_by = models.CharField(max_length=255, blank=True)
    uploaded_at = models.DateTimeField(auto_now_add=True)
    file_size = models.PositiveIntegerField(null=False, default=0)
    status = models.CharField(
        max_length=50,
        choices=Status.choices,
        default=Status.UPLOADED
    )
    
    def __str__(self):
        return self.filename or self.file.name

class LogAnalysis(models.Model):
    class Meta:
        verbose_name = "Log Analysis"
        verbose_name_plural = "Log Anaylses"
    log = models.ForeignKey(Log, on_delete=models.CASCADE,null=True, blank=True)
    ValidIPs = models.PositiveIntegerField(null=False, default=0)
    ValidLognames = models.PositiveIntegerField(null=False, default=0)
    ValidUsers = models.PositiveIntegerField(null=False, default=0)
    ValidTimestamps = models.PositiveIntegerField(null=False, default=0)
    ValidTimezones = models.PositiveIntegerField(null=False, default=0)
    ValidMethods = models.PositiveIntegerField(null=False, default=0)
    ValidPaths = models.PositiveIntegerField(null=False, default=0)
    ValidProtocols = models.PositiveIntegerField(null=False, default=0)
    ValidStatusCodes = models.PositiveIntegerField(null=False, default=0)
    ValidResponseSizes = models.PositiveIntegerField(null=False, default=0)
    ValidReferers = models.PositiveIntegerField(null=False, default=0)
    ValidUserAgents = models.PositiveIntegerField(null=False, default=0)
    ValidResponseTimes = models.PositiveIntegerField(null=False, default=0)
    ValidLines = models.PositiveIntegerField(null=False, default=0)
    ParsedLines = models.PositiveIntegerField(null=False, default=0)
    SuspiciousAlerts = models.PositiveIntegerField(null=False, default=0)
    FlaggedIps = models.PositiveIntegerField(null=False, default=0)


class StatusCodes(models.Model):
    class Meta:
        verbose_name = "Status Code"
        verbose_name_plural = "Status Codes"
    log = models.ForeignKey(Log, on_delete=models.CASCADE,null=True, blank=True)
    value = models.CharField(max_length=255, blank=True)
    count = models.PositiveIntegerField(null=False, default=0)


class IPs(models.Model):
    class Meta:
        verbose_name = "IP address"
        verbose_name_plural = "IP addresses"
    log = models.ForeignKey(Log, on_delete=models.CASCADE,null=True, blank=True)
    value = models.CharField(max_length=255, blank=True)
    count = models.PositiveIntegerField(null=False, default=0)

class Methods(models.Model):
    class Meta:
        verbose_name = "Method"
        verbose_name_plural = "Methods"
    log = models.ForeignKey(Log, on_delete=models.CASCADE,null=True, blank=True)
    value = models.CharField(max_length=255, blank=True)
    count = models.PositiveIntegerField(null=False, default=0)
    
class Paths(models.Model):
    class Meta:
        verbose_name = "Path"
        verbose_name_plural = "Paths"
    log = models.ForeignKey(Log, on_delete=models.CASCADE,null=True, blank=True)
    value = models.CharField(max_length=255, blank=True)
    count = models.PositiveIntegerField(null=False, default=0)

class Alerts(models.Model):
    class Meta:
        verbose_name = "Alert"
        verbose_name_plural = "Alerts"
    log = models.ForeignKey(Log, on_delete=models.CASCADE,null=True, blank=True)
    type = models.CharField(max_length=255, blank=True)
    severity = models.CharField(max_length=255, blank=True)
    ip = models.CharField(max_length=255, blank=True)
    count = models.PositiveIntegerField(null=False, default=0)
    details = models.CharField(max_length=255, blank=True)