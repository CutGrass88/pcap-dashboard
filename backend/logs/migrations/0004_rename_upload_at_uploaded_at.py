from django.db import migrations


class Migration(migrations.Migration):

    dependencies = [
        ("logs", "0003_log_model_updates"),
    ]

    operations = [
        migrations.RenameField(
            model_name="log",
            old_name="upload_at",
            new_name="uploaded_at",
        ),
    ]
