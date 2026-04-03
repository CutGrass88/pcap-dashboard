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
