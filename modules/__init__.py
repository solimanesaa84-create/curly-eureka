from core.engine import BaseScannerModule
from modules.vampi import (
    AuthenticationScannerModule,
    BolaScannerModule,
    MisconfigurationScannerModule,
    PropertyAuthorizationScannerModule,
    ResourceConsumptionScannerModule,
)


def create_vampi_modules() -> list[BaseScannerModule]:
    """Create the opt-in, loopback-only VAmPI scanner modules."""
    return [
        BolaScannerModule(),
        AuthenticationScannerModule(),
        PropertyAuthorizationScannerModule(),
        ResourceConsumptionScannerModule(),
        MisconfigurationScannerModule(),
    ]


__all__ = [
    "AuthenticationScannerModule",
    "BolaScannerModule",
    "MisconfigurationScannerModule",
    "PropertyAuthorizationScannerModule",
    "ResourceConsumptionScannerModule",
    "create_vampi_modules",
]