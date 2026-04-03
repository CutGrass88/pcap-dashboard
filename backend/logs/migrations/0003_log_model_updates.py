# Generated manually to align schema with updated Log model.
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("logs", "0002_log_file"),
    ]

    operations = [
        migrations.RenameField(
            model_name="log",
            old_name="upload_time",
            new_name="upload_at",
        ),
        migrations.AlterField(
            model_name="log",
            name="uploaded_by",
            field=models.CharField(blank=True, max_length=100),
        ),
        migrations.AlterField(
            model_name="log",
            name="file_size",
            field=models.PositiveIntegerField(default=0),
        ),
        migrations.AlterField(
            model_name="log",
            name="status",
            field=models.CharField(default="uploaded", max_length=50),
        ),
        migrations.AddField(
            model_name="log",
            name="test",
            field=models.CharField(default="should see test", max_length=200),
        ),
    ]
