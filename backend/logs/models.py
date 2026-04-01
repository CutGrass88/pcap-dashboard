from django.db import models

# Create your models here.

class Log(models.Model):
    id = models.BigAutoField(primary_key=True)
    filename = models.CharField(max_length=255)
    uploaded_by = models.CharField(max_length=100)
    upload_time = models.DateTimeField(auto_now_add=True)
    file_size = models.IntegerField()
    status = models.CharField(max_length=50)
    file = models.FileField(upload_to="logs/", null=True)
