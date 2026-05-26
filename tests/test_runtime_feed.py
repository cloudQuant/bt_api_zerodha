from bt_api_base.balance_utils import simple_balance_handler

from bt_api_zerodha.runtime.feed import ZerodhaRequestDataStock


def test_runtime_feed_balance_returns_request_data_with_account_container() -> None:
    feed = ZerodhaRequestDataStock(account_id="zerodha-paper")

    balance_data = feed.get_balance()
    balance_data.init_data()
    accounts = balance_data.get_data()
    value_result, cash_result = simple_balance_handler(accounts)

    assert len(accounts) == 1
    assert accounts[0].get_account_id() == "zerodha-paper"
    assert value_result["INR"]["value"] == 250000.0
    assert cash_result["INR"]["cash"] == 500000.0


def test_runtime_feed_kline_make_order_and_cancel_order_have_minimal_behavior() -> None:
    feed = ZerodhaRequestDataStock(account_id="zerodha-paper")

    bars = feed.get_kline("INFY", "1D", count=3)
    order = feed.make_order("INFY", 2, 1548.5, "limit")
    cancelled = feed.cancel_order("INFY", order["order_id"])

    bars.init_data()
    rows = bars.get_data()

    assert len(rows) == 3
    assert rows[0]["symbol"] == "INFY"
    assert order["symbol"] == "INFY"
    assert order["status"] == "filled"
    assert cancelled["status"] == "canceled"
