from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    class Role(models.TextChoices):
        ADMIN = "ADMIN", "System Admin"
        PLANNER = "PLANNER", "Event Planner / Manager"
        CLIENT = "CLIENT", "Client (Couple / Host)"
        VENDOR = "VENDOR", "Vendor / Service Provider"
        GUEST = "GUEST", "Guest"

    role = models.CharField(max_length=20, choices=Role.choices, default=Role.GUEST)
    phone = models.CharField(max_length=20, blank=True)

    @property
    def is_admin(self):
        return self.role == self.Role.ADMIN

    @property
    def is_planner(self):
        return self.role == self.Role.PLANNER

    @property
    def is_client(self):
        return self.role == self.Role.CLIENT

    @property
    def is_vendor(self):
        return self.role == self.Role.VENDOR

    @property
    def is_guest_role(self):
        return self.role == self.Role.GUEST
