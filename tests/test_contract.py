from bt_api_zerodha.gateway.adapter import ZerodhaGatewayAdapter


def test_gateway_adapter_connect_balance_and_positions() -> None:
    adapter = ZerodhaGatewayAdapter(access_token="demo-token", paper=True)

    adapter.connect()
    balance = adapter.get_balance()
    positions = adapter.get_positions()
    adapter.disconnect()

    assert balance["cash"] == 250000.0
    assert balance["value"] == 250000.0
    assert balance["buying_power"] == 500000.0
    assert positions == []


def test_gateway_adapter_subscribe_place_and_cancel_order() -> None:
    adapter = ZerodhaGatewayAdapter(access_token="demo-token", paper=True)

    subscribed = adapter.subscribe_symbols(["INFY"])
    order = adapter.place_order({"symbol": "INFY", "side": "buy", "volume": 2, "price": 1548.5})
    cancelled = adapter.cancel_order({"order_id": order["order_id"]})

    assert subscribed == {"symbols": ["INFY"]}
    assert order["symbol"] == "INFY"
    assert order["status"] == "filled"
    assert cancelled["order_id"] == order["order_id"]
