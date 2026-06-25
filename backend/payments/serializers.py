from rest_framework import serializers

from .models import Payment


class PaymentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Payment
        fields = "__all__"
        read_only_fields = [
            "reference", "payer", "status", "provider_transaction_id",
            "created_at", "completed_at",
        ]


class InitiatePaymentSerializer(serializers.Serializer):
    purpose = serializers.ChoiceField(choices=Payment.Purpose.choices)
    invoice = serializers.IntegerField(required=False)
    event = serializers.IntegerField(required=False)
    provider = serializers.ChoiceField(choices=Payment.Provider.choices)
    phone_number = serializers.CharField(max_length=20)
    amount = serializers.DecimalField(max_digits=12, decimal_places=2)

    def validate(self, attrs):
        if attrs["purpose"] == Payment.Purpose.INVOICE and not attrs.get("invoice"):
            raise serializers.ValidationError("invoice is required for INVOICE payments.")
        if attrs["purpose"] == Payment.Purpose.GIFT and not attrs.get("event"):
            raise serializers.ValidationError("event is required for GIFT payments.")
        return attrs
