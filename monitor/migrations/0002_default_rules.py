from django.db import migrations


def add_rules(apps, schema_editor):
    apps.get_model("monitor", "Rule").objects.bulk_create(
        apps.get_model("monitor", "Rule")(metric=metric, threshold=90, minutes=minutes, severity=severity)
        for metric, minutes, severity in (("cpu", 10, "medium"), ("memory", 10, "medium"), ("disk", 5, "high"))
    )


class Migration(migrations.Migration):
    dependencies = [("monitor", "0001_initial")]
    operations = [migrations.RunPython(add_rules, migrations.RunPython.noop)]
