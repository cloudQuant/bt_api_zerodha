from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from bt_api_base.gateway.registrar import GatewayRuntimeRegistrar
    from bt_api_base.registry import ExchangeRegistry

from bt_api_base.plugins.protocol import PluginInfo

from bt_api_zerodha import __version__
from bt_api_zerodha.gateway.adapter import ZerodhaGatewayAdapter
from bt_api_zerodha.registry_registration import register_zerodha


def register_plugin(
    registry: type[ExchangeRegistry], runtime_factory: type[GatewayRuntimeRegistrar]
) -> PluginInfo:
    register_zerodha(registry)
    runtime_factory.register_adapter("ZERODHA", ZerodhaGatewayAdapter)

    return PluginInfo(
        name="bt_api_zerodha",
        version=__version__,
        core_requires=">=0.15,<1.0",
        supported_exchanges=("ZERODHA___STK",),
        supported_asset_types=("STK",),
    )
