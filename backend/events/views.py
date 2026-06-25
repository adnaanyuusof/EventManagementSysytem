from django.db.models import Q
from django.utils import timezone
from rest_framework import permissions, status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response

from .models import BudgetItem, Event, Guest, Invoice, TaskItem, VendorAssignment
from .permissions import (
    EventPermission,
    GuestPermission,
    InvoicePermission,
    VendorAssignmentPermission,
)
from .serializers import (
    BudgetItemSerializer,
    EventSerializer,
    GuestSerializer,
    InvoiceSerializer,
    TaskItemSerializer,
    VendorAssignmentSerializer,
)


class EventViewSet(viewsets.ModelViewSet):
    serializer_class = EventSerializer
    permission_classes = [EventPermission]
    filterset_fields = ["event_type", "status"]

    def get_queryset(self):
        user = self.request.user
        qs = Event.objects.all().order_by("-date")
        if user.is_admin:
            return qs
        if user.is_planner:
            return qs.filter(planner=user)
        if user.is_client:
            return qs.filter(client=user)
        if user.is_vendor:
            return qs.filter(vendor_assignments__vendor=user).distinct()
        if user.is_guest_role:
            return qs.filter(guests__user=user).distinct()
        return qs.none()

    def perform_create(self, serializer):
        user = self.request.user
        if user.is_planner:
            serializer.save(planner=user)
        else:
            serializer.save()


class TaskItemViewSet(viewsets.ModelViewSet):
    serializer_class = TaskItemSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        user = self.request.user
        qs = TaskItem.objects.all().order_by("due_date")
        if user.is_admin:
            return qs
        if user.is_planner:
            return qs.filter(event__planner=user)
        return qs.filter(assigned_to=user)


class BudgetItemViewSet(viewsets.ModelViewSet):
    serializer_class = BudgetItemSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        user = self.request.user
        qs = BudgetItem.objects.all()
        if user.is_admin:
            return qs
        if user.is_planner:
            return qs.filter(event__planner=user)
        if user.is_client:
            return qs.filter(event__client=user)
        return qs.none()

    def check_permissions(self, request):
        super().check_permissions(request)
        if request.method not in permissions.SAFE_METHODS:
            user = request.user
            if not (user.is_authenticated and (user.is_admin or user.is_planner)):
                self.permission_denied(request, message="Only admin/planner can modify budget items.")


class VendorAssignmentViewSet(viewsets.ModelViewSet):
    serializer_class = VendorAssignmentSerializer
    permission_classes = [VendorAssignmentPermission]

    def get_queryset(self):
        user = self.request.user
        qs = VendorAssignment.objects.all().order_by("-created_at")
        if user.is_admin:
            return qs
        if user.is_planner:
            return qs.filter(event__planner=user)
        if user.is_client:
            return qs.filter(event__client=user)
        if user.is_vendor:
            return qs.filter(vendor=user)
        return qs.none()

    @action(detail=True, methods=["post"])
    def approve(self, request, pk=None):
        assignment = self.get_object()
        if not (request.user.is_admin or request.user.is_planner or
                (request.user.is_client and assignment.event.client_id == request.user.id)):
            return Response({"detail": "Not allowed."}, status=status.HTTP_403_FORBIDDEN)
        assignment.status = VendorAssignment.Status.APPROVED
        assignment.save()
        return Response(VendorAssignmentSerializer(assignment).data)

    @action(detail=True, methods=["post"])
    def reject(self, request, pk=None):
        assignment = self.get_object()
        if not (request.user.is_admin or request.user.is_planner or
                (request.user.is_client and assignment.event.client_id == request.user.id)):
            return Response({"detail": "Not allowed."}, status=status.HTTP_403_FORBIDDEN)
        assignment.status = VendorAssignment.Status.REJECTED
        assignment.save()
        return Response(VendorAssignmentSerializer(assignment).data)


class InvoiceViewSet(viewsets.ModelViewSet):
    serializer_class = InvoiceSerializer
    permission_classes = [InvoicePermission]

    def get_queryset(self):
        user = self.request.user
        qs = Invoice.objects.all().order_by("-created_at")
        if user.is_admin:
            return qs
        if user.is_planner:
            return qs.filter(vendor_assignment__event__planner=user)
        if user.is_client:
            return qs.filter(vendor_assignment__event__client=user)
        if user.is_vendor:
            return qs.filter(vendor_assignment__vendor=user)
        return qs.none()


class GuestViewSet(viewsets.ModelViewSet):
    serializer_class = GuestSerializer
    permission_classes = [GuestPermission]

    def get_queryset(self):
        user = self.request.user
        qs = Guest.objects.all().order_by("full_name")
        if user.is_admin:
            return qs
        if user.is_planner:
            return qs.filter(event__planner=user)
        if user.is_client:
            return qs.filter(event__client=user)
        if user.is_vendor:
            return qs.filter(event__vendor_assignments__vendor=user).distinct()
        if user.is_guest_role:
            return qs.filter(user=user)
        return qs.none()

    def perform_create(self, serializer):
        user = self.request.user
        serializer.save(added_by_client=user.is_client)

    @action(detail=True, methods=["post"], permission_classes=[permissions.IsAuthenticated])
    def rsvp(self, request, pk=None):
        """Guest updates their own RSVP status and meal choice."""
        guest = self.get_object()
        if not (request.user.is_guest_role and guest.user_id == request.user.id):
            return Response({"detail": "Not allowed."}, status=status.HTTP_403_FORBIDDEN)
        rsvp_status = request.data.get("rsvp_status")
        meal_choice = request.data.get("meal_choice", guest.meal_choice)
        if rsvp_status not in Guest.RsvpStatus.values:
            return Response({"detail": "Invalid rsvp_status."}, status=status.HTTP_400_BAD_REQUEST)
        guest.rsvp_status = rsvp_status
        guest.meal_choice = meal_choice
        guest.save()
        return Response(GuestSerializer(guest).data)

    @action(detail=True, methods=["post"])
    def checkin(self, request, pk=None):
        """Staff (admin/planner/vendor) scans a guest's QR code to check them in."""
        guest = self.get_object()
        user = request.user
        if not (user.is_admin or user.is_planner or user.is_vendor):
            return Response({"detail": "Not allowed."}, status=status.HTTP_403_FORBIDDEN)
        guest.checked_in = True
        guest.checked_in_at = timezone.now()
        guest.save()
        return Response(GuestSerializer(guest).data)

    @action(detail=False, methods=["get"], url_path="checkin-by-qr/(?P<qr_code>[^/.]+)")
    def checkin_by_qr(self, request, qr_code=None):
        user = request.user
        if not (user.is_admin or user.is_planner or user.is_vendor):
            return Response({"detail": "Not allowed."}, status=status.HTTP_403_FORBIDDEN)
        try:
            guest = Guest.objects.get(qr_code=qr_code)
        except Guest.DoesNotExist:
            return Response({"detail": "Guest not found."}, status=status.HTTP_404_NOT_FOUND)
        guest.checked_in = True
        guest.checked_in_at = timezone.now()
        guest.save()
        return Response(GuestSerializer(guest).data)
