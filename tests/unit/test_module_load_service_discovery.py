import copy
import json

import nettacker.core.module as module_module
from nettacker.core.module import Module


def make_module(monkeypatch, payloads, events):
    monkeypatch.setattr(
        module_module.TemplateLoader,
        "load",
        lambda self: {"payloads": copy.deepcopy(payloads)},
    )
    monkeypatch.setattr(
        module_module.TemplateLoader,
        "parse",
        staticmethod(
            lambda step, inputs: {**step, "parsed_port": inputs["port"]}
        ),
    )
    monkeypatch.setattr(
        module_module,
        "find_events",
        lambda target, module_name, scan_id: [json.dumps(event) for event in events],
    )

    module = object.__new__(Module)
    module.module_name = "example_vuln"
    module.module_inputs = {}
    module.target = "127.0.0.1"
    module.scan_id = "scan-id"
    module.skip_service_discovery = False
    module.ignored_core_modules = []
    module.service_discovery_signatures = ["http", "ssh"]
    module.libraries = ["http", "ssh"]
    return module


def test_load_keeps_payloads_whose_library_port_scan_cannot_discover(monkeypatch):
    payloads = [
        {"library": "http", "steps": [{"path": "/"}], "keep": "discovered"},
        {"library": "custom", "steps": [{"path": "/custom"}], "keep": "unknown"},
        {"library": "ssh", "steps": [{"path": "/ssh"}], "keep": "missing"},
    ]
    events = [
        {
            "port": 443,
            "response": {"conditions_results": {"http": True}},
        }
    ]
    module = make_module(monkeypatch, payloads, events)

    module.load()

    remaining = module.module_content["payloads"]
    assert [payload["library"] for payload in remaining] == ["http", "custom"]
    assert remaining[0]["steps"][0]["parsed_port"] == [443]
    assert remaining[1]["steps"] == payloads[1]["steps"]

