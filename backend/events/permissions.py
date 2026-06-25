from rest_framework.permissions import BasePermission, SAFE_METHODS


class EventPermission(BasePermission):
    """Admin/Planner: full CRUD. Client/Vendor/Guest: read-only, scoped via queryset."""

    def has_permission(self, request, view):
        if not request.user.is_authenticated:
            return False
        if request.method in SAFE_METHODS:
            return True
        return request.user.is_admin or request.user.is_planner

    def has_object_permission(self, request, view, obj):
        user = request.user
        if request.method in SAFE_METHODS:
            return True
        return user.is_admin or (user.is_planner and obj.planner_id == user.id)


class GuestPermission(BasePermission):
    """Admin/Planner manage all guests. Client manages guests of their own event.
    Guests can only read/update their own record (handled via queryset + serializer field restriction)."""

    def has_permission(self, request, view):
        if not request.user.is_authenticated:
            return False
        return True

    def has_object_permission(self, request, view, obj):
        user = request.user
        if user.is_admin or user.is_planner:
            return True
        if user.is_client:
            return obj.event.client_id == user.id
        if user.is_guest_role:
            return obj.user_id == user.id
        return False


class VendorAssignmentPermission(BasePermission):
    """Admin/Planner full control. Client can approve/reject proposals for own event.
    Vendor can update status/delivery on their own assignment."""

    def has_permission(self, request, view):
        return request.user.is_authenticated

    def has_object_permission(self, request, view, obj):
        user = request.user
        if user.is_admin or user.is_planner:
            return True
        if user.is_client:
            return obj.event.client_id == user.id
        if user.is_vendor:
            return obj.vendor_id == user.id
        return False


class InvoicePermission(BasePermission):
    """Admin/Planner full control. Vendor can update status of own invoices (read/update only)."""

    def has_permission(self, request, view):
        return request.user.is_authenticated

    def has_object_permission(self, request, view, obj):
        user = request.user
        if user.is_admin or user.is_planner:
            return True
        if user.is_vendor:
            return obj.vendor_assignment.vendor_id == user.id
        if user.is_client:
            return obj.vendor_assignment.event.client_id == user.id
        return False
