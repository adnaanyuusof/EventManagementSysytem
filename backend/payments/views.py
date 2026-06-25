from django.utils import timezone
from rest_framework import permissions, status, viewsets
from rest_framework.response import Response
from rest_framework.views import APIView

from events.models import Event, Invoice

from .gateways import get_gateway
from .models import Payment
from .serializers import InitiatePaymentSerializer, PaymentSerializer


class PaymentViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = PaymentSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        user = self.request.user
        qs = Payment.objects.all().order_by("-created_at")
        if user.is_admin:
            return qs
        if user.is_planner:
            return qs.filter(
                invoice__vendor_assignment__event__planner=user
            ) | qs.filter(event__planner=user)
        if user.is_vendor:
            return qs.filter(invoice__vendor_assignment__vendor=user)
        return qs.filter(payer=user)


class InitiatePaymentView(APIView):
    """Initiate a mobile-money payment for a vendor invoice or an event gift/contribution."""

    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        serializer = InitiatePaymentSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        invoice = None
        event = None
        if data["purpose"] == Payment.Purpose.INVOICE:
            invoice = Invoice.objects.filter(id=data["invoice"]).first()
            if not invoice:
                return Response({"detail": "Invoice not found."}, status=status.HTTP_404_NOT_FOUND)
        else:
            event = Event.objects.filter(id=data["event"]).first()
            if not event:
                return Response({"detail": "Event not found."}, status=status.HTTP_404_NOT_FOUND)

        payment = Payment.objects.create(
            payer=request.user,
            purpose=data["purpose"],
            invoice=invoice,
            event=event,
            provider=data["provider"],
            phone_number=data["phone_number"],
            amount=data["amount"],
        )

        gateway = get_gateway(data["provider"])
        result = gateway.charge(data["phone_number"], data["amount"], str(payment.reference))

        if result.success:
            payment.status = Payment.Status.SUCCESS
            payment.provider_transaction_id = result.transaction_id
            payment.completed_at = timezone.now()
            if invoice:
                invoice.status = Invoice.Status.PAID
                invoice.save()
        else:
            payment.status = Payment.Status.FAILED
        payment.save()

        return Response(PaymentSerializer(payment).data, status=status.HTTP_201_CREATED)
