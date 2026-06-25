"""Pluggable mobile-money gateway interface.

Each provider (ZAAD, eDahab, Dahabshiil) implements `charge()`. Today these are
stubs that simulate a successful charge so the payment flow, models, and UI
can be built and tested end-to-end. Swap the stub body for a real HTTP call
to the provider's merchant API once credentials/API docs are available -
the calling code (views.py) does not need to change.
"""
import uuid
from abc import ABC, abstractmethod


class GatewayResult:
    def __init__(self, success: bool, transaction_id: str = "", message: str = ""):
        self.success = success
        self.transaction_id = transaction_id
        self.message = message


class BaseGateway(ABC):
    @abstractmethod
    def charge(self, phone_number: str, amount, reference: str) -> GatewayResult:
        ...


class StubGateway(BaseGateway):
    """Simulates a mobile money charge. Always succeeds unless the phone
    number ends in '0', which simulates a declined payment for testing."""

    provider_name = "STUB"

    def charge(self, phone_number: str, amount, reference: str) -> GatewayResult:
        if phone_number.endswith("0"):
            return GatewayResult(success=False, message="Payment declined by provider (simulated).")
        txn_id = f"{self.provider_name}-{uuid.uuid4().hex[:10].upper()}"
        return GatewayResult(success=True, transaction_id=txn_id)


class ZaadGateway(StubGateway):
    provider_name = "ZAAD"


class EDahabGateway(StubGateway):
    provider_name = "EDAHAB"


class DahabshiilGateway(StubGateway):
    provider_name = "DAHABSHIIL"


GATEWAYS = {
    "ZAAD": ZaadGateway(),
    "EDAHAB": EDahabGateway(),
    "DAHABSHIIL": DahabshiilGateway(),
}


def get_gateway(provider: str) -> BaseGateway:
    try:
        return GATEWAYS[provider]
    except KeyError:
        raise ValueError(f"Unsupported provider: {provider}")
