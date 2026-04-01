from django import forms
from .models import Log

class LogUploadForm(forms.ModelForm):
    class Meta:
        model = Log
        fields = ["file", "uploaded_by"]