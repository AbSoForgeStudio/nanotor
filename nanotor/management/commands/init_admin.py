from django.contrib.auth.models import User
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Create the default admin account (admin/admin) if none exists."

    def handle(self, *args, **options):
        if User.objects.filter(is_superuser=True).exists():
            self.stdout.write(self.style.SUCCESS("Superuser already exists. Nothing to do."))
            return
        if User.objects.filter(username="admin").exists():
            self.stdout.write(self.style.WARNING("User 'admin' exists but is not a superuser. Fix it in /admin/."))
            return
        User.objects.create_superuser(username="admin", password="admin", email="admin@localhost")
        self.stdout.write(self.style.SUCCESS(
            "Created default superuser -> user: admin / pass: admin  (CHANGE THIS ASAP!)"
        ))
