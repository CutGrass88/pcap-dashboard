from django.db import models

#Create the Log Model
class Log(models.Model):
    #Subclass which shows the Status of the log upload
    class Status(models.TextChoices):
        UPLOADED = "UPLOADED", "Uploaded"
        PROCESSING = "PROCESSING", "Processing"
        PROCESSED = "PROCESSED", "Processed"
        ERROR = "ERROR", "Error"
    #Intialise all of the data fields relating to the log file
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

#Create the LogAnalysis Model which holds the most of the data corresponding to the analysis results
class LogAnalysis(models.Model):
    #Define meta class to format how the model shows up in the admin page
    class Meta:
        verbose_name = "Log Analysis"
        verbose_name_plural = "Log Anaylses"
    #Intialise all of the data fields relating to the analysis of the log file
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

#Create the StatusCodes Model which holds the data corresponding to the status codes
class StatusCodes(models.Model):
    #Define meta class to format how the model shows up in the admin page
    class Meta:
        verbose_name = "Status Code"
        verbose_name_plural = "Status Codes"
    log = models.ForeignKey(Log, on_delete=models.CASCADE,null=True, blank=True)
    value = models.CharField(max_length=255, blank=True)
    count = models.PositiveIntegerField(null=False, default=0)

#Create the IPs Model which holds the data corresponding to the IP's
class IPs(models.Model):
    #Define meta class to format how the model shows up in the admin page
    class Meta:
        verbose_name = "IP address"
        verbose_name_plural = "IP addresses"
    log = models.ForeignKey(Log, on_delete=models.CASCADE,null=True, blank=True)
    value = models.CharField(max_length=255, blank=True)
    count = models.PositiveIntegerField(null=False, default=0)

#Create the Methods Model which holds the data corresponding to the Methods used in the log file
class Methods(models.Model):
    #Define meta class to format how the model shows up in the admin page
    class Meta:
        verbose_name = "Method"
        verbose_name_plural = "Methods"
    log = models.ForeignKey(Log, on_delete=models.CASCADE,null=True, blank=True)
    value = models.CharField(max_length=255, blank=True)
    count = models.PositiveIntegerField(null=False, default=0)

#Create the Paths Model which holds the data corresponding to the paths
class Paths(models.Model):
    #Define meta class to format how the model shows up in the admin page
    class Meta:
        verbose_name = "Path"
        verbose_name_plural = "Paths"
    log = models.ForeignKey(Log, on_delete=models.CASCADE,null=True, blank=True)
    value = models.CharField(max_length=255, blank=True)
    count = models.PositiveIntegerField(null=False, default=0)

#Create the Alerts Model which holds the data corresponding to the alerts
class Alerts(models.Model):
    #Define meta class to format how the model shows up in the admin page
    class Meta:
        verbose_name = "Alert"
        verbose_name_plural = "Alerts"
    log = models.ForeignKey(Log, on_delete=models.CASCADE,null=True, blank=True)
    type = models.CharField(max_length=255, blank=True)
    severity = models.CharField(max_length=255, blank=True)
    ip = models.CharField(max_length=255, blank=True)
    count = models.PositiveIntegerField(null=False, default=0)
    details = models.CharField(max_length=255, blank=True)