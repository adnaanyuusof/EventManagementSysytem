from rest_framework.routers import DefaultRouter

from .views import (
    BudgetItemViewSet,
    EventViewSet,
    GuestViewSet,
    InvoiceViewSet,
    TaskItemViewSet,
    VendorAssignmentViewSet,
)

router = DefaultRouter()
router.register("events", EventViewSet, basename="event")
router.register("tasks", TaskItemViewSet, basename="task")
router.register("budget-items", BudgetItemViewSet, basename="budget-item")
router.register("vendor-assignments", VendorAssignmentViewSet, basename="vendor-assignment")
router.register("invoices", InvoiceViewSet, basename="invoice")
router.register("guests", GuestViewSet, basename="guest")

urlpatterns = router.urls
