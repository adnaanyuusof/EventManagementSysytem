from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand
from django.utils import timezone

from events.models import BudgetItem, Event, Guest, Invoice, TaskItem, VendorAssignment

User = get_user_model()


class Command(BaseCommand):
    help = "Seed demo users and an example wedding event for local development."

    def handle(self, *args, **options):
        admin, _ = User.objects.get_or_create(
            username="admin", defaults={"email": "admin@example.com", "role": User.Role.ADMIN, "is_staff": True, "is_superuser": True}
        )
        admin.set_password("password123")
        admin.save()

        planner, _ = User.objects.get_or_create(
            username="planner1", defaults={"email": "planner@example.com", "role": User.Role.PLANNER}
        )
        planner.set_password("password123")
        planner.save()

        client, _ = User.objects.get_or_create(
            username="client1", defaults={"email": "client@example.com", "role": User.Role.CLIENT}
        )
        client.set_password("password123")
        client.save()

        vendor, _ = User.objects.get_or_create(
            username="vendor1", defaults={"email": "vendor@example.com", "role": User.Role.VENDOR}
        )
        vendor.set_password("password123")
        vendor.save()

        guest_user, _ = User.objects.get_or_create(
            username="guest1", defaults={"email": "guest@example.com", "role": User.Role.GUEST}
        )
        guest_user.set_password("password123")
        guest_user.save()

        event, _ = Event.objects.get_or_create(
            name="Amina & Yusuf Wedding",
            defaults={
                "event_type": Event.EventType.WEDDING,
                "status": Event.Status.PLANNING,
                "planner": planner,
                "client": client,
                "venue": "Grand Ballroom, Hargeisa",
                "date": timezone.now() + timedelta(days=45),
                "budget_total": 15000,
            },
        )

        BudgetItem.objects.get_or_create(
            event=event, category="Catering", defaults={"estimated_cost": 5000}
        )
        TaskItem.objects.get_or_create(
            event=event, title="Confirm venue decoration",
            defaults={"assigned_to": planner, "status": TaskItem.Status.IN_PROGRESS},
        )
        assignment, _ = VendorAssignment.objects.get_or_create(
            event=event, vendor=vendor, service_type="Catering",
            defaults={"price": 5000, "status": VendorAssignment.Status.APPROVED},
        )
        Invoice.objects.get_or_create(
            vendor_assignment=assignment, defaults={"amount": 5000}
        )
        Guest.objects.get_or_create(
            event=event, full_name="Guest One", user=guest_user,
            defaults={"email": "guest@example.com"},
        )

        self.stdout.write(self.style.SUCCESS("Demo data seeded. Login with admin/planner1/client1/vendor1/guest1, password: password123"))
