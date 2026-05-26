from bt_api_zerodha.transport import ZerodhaTransportConfig, build_request_context


def test_transport_config_uses_timeout_and_base_url() -> None:
    config = ZerodhaTransportConfig(base_url="https://api.kite.trade", timeout_sec=12.5)

    assert config.base_url == "https://api.kite.trade"
    assert config.timeout_sec == 12.5


def test_build_request_context_combines_method_path_headers_and_timeout() -> None:
    context = build_request_context(
        method="GET",
        path="/user/margins/equity",
        headers={"Authorization": "token demo"},
        timeout_sec=8.0,
    )

    assert context["method"] == "GET"
    assert context["path"] == "/user/margins/equity"
    assert context["headers"]["Authorization"] == "token demo"
    assert context["timeout_sec"] == 8.0
