import importlib.util
import re
from pathlib import Path

import pytest


COMMON_CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
SCRIPT_DIR = Path(__file__).resolve().parent
RUNTIME_HARVEST = (SCRIPT_DIR / "runtime_harvest.js").read_text(encoding="utf-8")


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPT_DIR / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


harvest_static = load_script("harvest_static")
spider_mpa = load_script("spider_mpa")


class FakeResponse:
    status = 200
    headers = {"Content-Type": "text/html; charset=utf-8"}

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False

    def read(self):
        return b"<html></html>"


def run_bounded_main(monkeypatch, tmp_path, module):
    requests = []

    def fake_urlopen(request, **kwargs):
        requests.append(request)
        return FakeResponse()

    monkeypatch.setattr(module.urllib.request, "urlopen", fake_urlopen)
    argv = [module.__name__, "https://example.test/", str(tmp_path)]
    if module is spider_mpa:
        argv.extend(["--max", "1", "--depth", "0", "--delay", "0"])
    monkeypatch.setattr(module.sys, "argv", argv)

    module.main()

    assert len(requests) == 1
    return requests[0].get_header("User-agent")


@pytest.mark.parametrize("module", [harvest_static, spider_mpa], ids=["harvest_static", "spider_mpa"])
def test_bounded_entry_path_uses_common_chrome(monkeypatch, tmp_path, module):
    monkeypatch.delenv("OBSIDRA_HTTP_USER_AGENT", raising=False)

    assert run_bounded_main(monkeypatch, tmp_path, module) == COMMON_CHROME


@pytest.mark.parametrize("module", [harvest_static, spider_mpa], ids=["harvest_static", "spider_mpa"])
def test_bounded_entry_path_honors_environment_user_agent(monkeypatch, tmp_path, module):
    monkeypatch.setenv("OBSIDRA_HTTP_USER_AGENT", "environment-agent")

    assert run_bounded_main(monkeypatch, tmp_path, module) == "environment-agent"


# The runtime harvester is a Node script driving headless Chromium, so the
# assertions below are static source checks: puppeteer must resolve the same
# common UA as the Python harvesters and hand it to the browser, otherwise
# the wire banner is HeadlessChrome/<ver>, a banned token.


def test_runtime_harvest_resolves_the_common_user_agent():
    definition = re.search(
        r"const USER_AGENT = process\.env\.OBSIDRA_HTTP_USER_AGENT\s*\|\|\s*'([^']+)'", RUNTIME_HARVEST)

    assert definition, "runtime_harvest.js must resolve USER_AGENT from OBSIDRA_HTTP_USER_AGENT with a fallback"
    assert definition.group(1) == COMMON_CHROME


def test_runtime_harvest_launches_chrome_with_the_resolved_user_agent():
    assert "`--user-agent=${USER_AGENT}`" in RUNTIME_HARVEST
    assert "page.setUserAgent(USER_AGENT)" in RUNTIME_HARVEST


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))
