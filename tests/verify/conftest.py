def pytest_configure(config):
    config.addinivalue_line("markers", "docker: requires real Docker and M1/M3 demo prerequisites")
