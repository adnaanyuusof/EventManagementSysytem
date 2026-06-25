from rest_framework import serializers

from .models import BudgetItem, Event, Guest, Invoice, TaskItem, VendorAssignment


class TaskItemSerializer(serializers.ModelSerializer):
    class Meta:
        model = TaskItem
        fields = "__all__"


class BudgetItemSerializer(serializers.ModelSerializer):
    class Meta:
        model = BudgetItem
        fields = "__all__"


class InvoiceSerializer(serializers.ModelSerializer):
    class Meta:
        model = Invoice
        fields = "__all__"


class VendorAssignmentSerializer(serializers.ModelSerializer):
    invoices = InvoiceSerializer(many=True, read_only=True)

    class Meta:
        model = VendorAssignment
        fields = "__all__"


class GuestSerializer(serializers.ModelSerializer):
    class Meta:
        model = Guest
        fields = "__all__"
        read_only_fields = ["qr_code", "checked_in", "checked_in_at"]


class EventSerializer(serializers.ModelSerializer):
    tasks = TaskItemSerializer(many=True, read_only=True)
    budget_items = BudgetItemSerializer(many=True, read_only=True)
    vendor_assignments = VendorAssignmentSerializer(many=True, read_only=True)
    guests = GuestSerializer(many=True, read_only=True)
    guest_count = serializers.SerializerMethodField()

    class Meta:
        model = Event
        fields = "__all__"

    def get_guest_count(self, obj):
        return obj.guests.count()
