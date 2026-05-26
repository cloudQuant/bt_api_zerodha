from bt_api_base.plugins.protocol import PluginInfo
from bt_api_base.registry import ExchangeRegistry

from bt_api_zerodha import __version__
from bt_api_zerodha.exchange_data import ZerodhaExchangeDataStock
from bt_api_zerodha.gateway.adapter import ZerodhaGatewayAdapter
from bt_api_zerodha.plugin import register_plugin
from bt_api_zerodha.runtime.feed import ZerodhaRequestDataStock


class _RuntimeFactory:
    adapters: dict[str, type] = {}

    @classmethod
    def register_adapter(cls, exchange: str, adapter: type) -> None:
        cls.adapters[exchange] = adapter


def test_register_plugin_returns_plugin_info() -> None:
    _RuntimeFactory.adapters = {}
    ExchangeRegistry.clear()

    info = register_plugin(ExchangeRegistry, _RuntimeFactory)

    assert isinstance(info, PluginInfo)
    assert info.name == "bt_api_zerodha"
    assert info.version == __version__
    assert info.core_requires == ">=0.15,<1.0"
    assert info.supported_exchanges == ("ZERODHA___STK",)
    assert info.supported_asset_types == ("STK",)
    assert _RuntimeFactory.adapters["ZERODHA"] is ZerodhaGatewayAdapter
    assert ExchangeRegistry.get_feed_class("ZERODHA___STK") is ZerodhaRequestDataStock
    assert ExchangeRegistry.get_exchange_data_class("ZERODHA___STK") is ZerodhaExchangeDataStock
    assert ExchangeRegistry.get_balance_handler("ZERODHA___STK") is not None
    assert ExchangeRegistry.get_stream_class("ZERODHA___STK", "subscribe") is not None
