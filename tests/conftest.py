import json
import os
import time
import urllib.error
import urllib.request

import pytest


class CriblClient:
    """Minimal client for the REST API of a Cribl Stream instance."""

    def __init__(self, url: str, username: str, password: str):
        self.api = url.rstrip("/") + "/api/v1"
        self.token = None
        self.wait_until_healthy()
        self.token = self.request("/auth/login", {"username": username, "password": password})[
            "token"
        ]

    def request(self, path: str, body=None):
        headers = {"Content-Type": "application/json"}
        if self.token is not None:
            headers["Authorization"] = "Bearer " + self.token
        request = urllib.request.Request(
            self.api + path,
            data=json.dumps(body).encode() if body is not None else None,
            headers=headers,
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)

    def wait_until_healthy(self, timeout: int = 120):
        deadline = time.monotonic() + timeout
        while True:
            try:
                if self.request("/health")["status"] == "healthy":
                    return
            except (OSError, ValueError, KeyError):
                pass
            if time.monotonic() > deadline:
                raise TimeoutError(f"Cribl instance at {self.api} did not get healthy")
            time.sleep(2)

    def run_pipeline(self, conf: dict, events: list) -> list:
        """Run events through a pipeline configuration and return the resulting events."""
        result = self.request(
            "/preview",
            {
                "mode": "pipe",
                "pipelineId": "sigma_test",
                "sampleId": "",
                "events": events,
                "pipelineConf": conf,
            },
        )
        return result["items"]

    def filter_matches(self, filter_expression: str, events: list) -> list:
        """Evaluate a filter expression for each event and return the list of results."""
        conf = {
            "functions": [
                {
                    "id": "eval",
                    "filter": filter_expression,
                    "conf": {"add": [{"name": "sigma_test_match", "value": "true"}]},
                }
            ]
        }
        # The event index is passed in a field because the preview doesn't guarantee the order.
        results = self.run_pipeline(
            conf, [{**event, "sigma_test_index": i} for i, event in enumerate(events)]
        )
        assert len(results) == len(events)
        return [
            item.get("sigma_test_match", False)
            for item in sorted(results, key=lambda item: item["sigma_test_index"])
        ]


@pytest.fixture(scope="session")
def cribl():
    """Client for the Cribl Stream instance defined by the environment variable CRIBL_URL."""
    url = os.environ.get("CRIBL_URL")
    if not url:
        pytest.skip("Environment variable CRIBL_URL is not set")
    return CriblClient(
        url,
        os.environ.get("CRIBL_USERNAME", "admin"),
        os.environ.get("CRIBL_PASSWORD", "admin"),
    )
