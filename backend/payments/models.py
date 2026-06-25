import uuid

from django.conf import settings
from django.db import models

from events.models import Event, Invoice


class Payment(models.Model):
    class Provider(models.TextChoices):
        ZAAD = "ZAAD", "ZAAD"
        EDAHAB = "EDAHAB", "eDahab"
        DAHABSHIIL = "DAHABSHIIL", "Dahabshiil"

    class Purpose(models.TextChoices):
        INVOICE = "INVOICE", "Vendor Invoice"
        GIFT = "GIFT", "Gift / Contribution"

    class Status(models.TextChoices):
        INITIATED = "INITIATED", "Initiated"
        SUCCESS = "SUCCESS", "Success"
        FAILED = "FAILED", "Failed"

    reference = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    payer = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, related_name="payments"
    )
    purpose = models.CharField(max_length=20, choices=Purpose.choices)
    invoice = models.ForeignKey(
        Invoice, on_delete=models.SET_NULL, null=True, blank=True, related_name="payments"
    )
    event = models.ForeignKey(
        Event, on_delete=models.SET_NULL, null=True, blank=True, related_name="gift_payments"
    )
    provider = models.CharField(max_length=20, choices=Provider.choices)
    phone_number = models.CharField(max_length=20)
    amount = models.DecimalField(max_digits=12, decimal_places=2)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.INITIATED)
    provider_transaction_id = models.CharField(max_length=100, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f"{self.provider} payment {self.reference} ({self.status})"
