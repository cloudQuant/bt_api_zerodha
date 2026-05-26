from bt_api_zerodha import ZerodhaExchangeDataStock
from bt_api_zerodha.exchange_data import ZerodhaExchangeData


def test_exchange_data_stock_exposes_expected_rest_url_and_exchange_name() -> None:
    data = ZerodhaExchangeDataStock()

    assert isinstance(data, ZerodhaExchangeData)
    assert data.exchange_name == "ZERODHA"
    assert data.rest_url.startswith("https://")
    assert data.wss_url.startswith("wss://")
