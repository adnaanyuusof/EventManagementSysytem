from django.urls import path
from rest_framework.routers import DefaultRouter

from .views import InitiatePaymentView, PaymentViewSet

router = DefaultRouter()
router.register("payments", PaymentViewSet, basename="payment")

urlpatterns = [
    path("payments/initiate/", InitiatePaymentView.as_view(), name="initiate-payment"),
] + router.urls
