from pathlib import Path

from django.conf import settings
from django.core.management.base import CommandError
from django.db import connection
from django.db.migrations.executor import MigrationExecutor


def check_database():
    """Stops before anything else happens: a database that root creates here would lock the web interface out."""
    executor = Path(settings.DATABASES["default"]["NAME"]).exists() and MigrationExecutor(connection)
    if not executor or executor.migration_plan(executor.loader.graph.leaf_nodes()):
        raise CommandError("The database is not ready. Run `manage.py migrate` first, without sudo.")
