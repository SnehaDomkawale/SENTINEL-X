from streamlit.testing.v1 import AppTest

def test_dashboard_loads():
    at = AppTest.from_file("../dashboard/app.py").run()
    assert not at.exception
    assert "SENTINEL-X" in at.title[0].value

def test_navigate_to_alerts():
    at = AppTest.from_file("../dashboard/app.py").run()
    at.sidebar.radio[0].set_value("Threat Intelligence & Alerts").run()
    assert not at.exception