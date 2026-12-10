"""Zerodha Kite Connect v3 (`ZERODHA___STK`) L1 venue provider for `bt_api_base` 1.x."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from bt_api_zerodha.direct_write_provider import (
        ZerodhaDirectWriteProvider,
        create_zerodha_direct_write_provider,
    )
    from bt_api_zerodha.environment import (
        ZerodhaEndpointProfile,
        ZerodhaEnvironment,
        parse_zerodha_environment,
        resolve_endpoint_profile,
    )
    from bt_api_zerodha.errors import ZerodhaErrorTranslator, classify_zerodha_error
    from bt_api_zerodha.exchange_data import ZerodhaExchangeData, ZerodhaExchangeDataStock
    from bt_api_zerodha.fake_provider import ZerodhaExplicitFakeProvider
    from bt_api_zerodha.feeds.stock import ZerodhaRequestDataStock
    from bt_api_zerodha.live_route_driver import (
        ZerodhaLiveRouteDriver,
        create_zerodha_live_route_driver,
    )
    from bt_api_zerodha.manifest import build_manifest
    from bt_api_zerodha.symbol_codec import InstrumentTokenRegistry, ZerodhaSymbolCodec
    from bt_api_zerodha.websocket import ZerodhaMarketStream

__version__ = "1.0.0"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "InstrumentTokenRegistry": ("bt_api_zerodha.symbol_codec", "InstrumentTokenRegistry"),
    "ZerodhaDirectWriteProvider": (
        "bt_api_zerodha.direct_write_provider",
        "ZerodhaDirectWriteProvider",
    ),
    "ZerodhaEndpointProfile": ("bt_api_zerodha.environment", "ZerodhaEndpointProfile"),
    "ZerodhaEnvironment": ("bt_api_zerodha.environment", "ZerodhaEnvironment"),
    "ZerodhaErrorTranslator": ("bt_api_zerodha.errors", "ZerodhaErrorTranslator"),
    "ZerodhaExchangeData": ("bt_api_zerodha.exchange_data", "ZerodhaExchangeData"),
    "ZerodhaExchangeDataStock": ("bt_api_zerodha.exchange_data", "ZerodhaExchangeDataStock"),
    "ZerodhaExplicitFakeProvider": ("bt_api_zerodha.fake_provider", "ZerodhaExplicitFakeProvider"),
    "ZerodhaLiveRouteDriver": ("bt_api_zerodha.live_route_driver", "ZerodhaLiveRouteDriver"),
    "ZerodhaMarketStream": ("bt_api_zerodha.websocket", "ZerodhaMarketStream"),
    "ZerodhaRequestDataStock": ("bt_api_zerodha.feeds.stock", "ZerodhaRequestDataStock"),
    "ZerodhaSymbolCodec": ("bt_api_zerodha.symbol_codec", "ZerodhaSymbolCodec"),
    "build_manifest": ("bt_api_zerodha.manifest", "build_manifest"),
    "classify_zerodha_error": ("bt_api_zerodha.errors", "classify_zerodha_error"),
    "create_zerodha_direct_write_provider": (
        "bt_api_zerodha.direct_write_provider",
        "create_zerodha_direct_write_provider",
    ),
    "create_zerodha_live_route_driver": (
        "bt_api_zerodha.live_route_driver",
        "create_zerodha_live_route_driver",
    ),
    "parse_zerodha_environment": ("bt_api_zerodha.environment", "parse_zerodha_environment"),
    "resolve_endpoint_profile": ("bt_api_zerodha.environment", "resolve_endpoint_profile"),
}

__all__ = [
    "InstrumentTokenRegistry",
    "ZerodhaDirectWriteProvider",
    "ZerodhaEndpointProfile",
    "ZerodhaEnvironment",
    "ZerodhaErrorTranslator",
    "ZerodhaExchangeData",
    "ZerodhaExchangeDataStock",
    "ZerodhaExplicitFakeProvider",
    "ZerodhaLiveRouteDriver",
    "ZerodhaMarketStream",
    "ZerodhaRequestDataStock",
    "ZerodhaSymbolCodec",
    "__version__",
    "build_manifest",
    "classify_zerodha_error",
    "create_zerodha_direct_write_provider",
    "create_zerodha_live_route_driver",
    "parse_zerodha_environment",
    "resolve_endpoint_profile",
]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = target
    module = importlib.import_module(mod_name)
    value = getattr(module, attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
