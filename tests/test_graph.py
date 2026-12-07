from types import SimpleNamespace

import pytest

from appgov.graph import GraphClient, GraphError


class FakeCredential:
    def __init__(self):
        self.calls = 0

    def get_token(self, scope):
        self.calls += 1
        return SimpleNamespace(token="t", expires_on=10**12)


class FakeResponse:
    def __init__(self, status, body=None, headers=None):
        self.status_code = status
        self._body = body or {}
        self.headers = headers or {}
        self.text = str(body)

    def json(self):
        return self._body


class FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.urls = []

    def get(self, url, headers=None, params=None, timeout=None):
        self.urls.append(url)
        return self.responses.pop(0)


def test_get_all_follows_next_link():
    session = FakeSession(
        [
            FakeResponse(200, {"value": [1, 2], "@odata.nextLink": "https://graph.microsoft.com/v1.0/applications?$skiptoken=x"}),
            FakeResponse(200, {"value": [3]}),
        ]
    )
    client = GraphClient(FakeCredential(), session=session)
    assert client.get_all("applications") == [1, 2, 3]
    assert session.urls[1].endswith("$skiptoken=x")


def test_retries_on_throttling(monkeypatch):
    monkeypatch.setattr("appgov.graph.time.sleep", lambda s: None)
    session = FakeSession(
        [
            FakeResponse(429, headers={"Retry-After": "1"}),
            FakeResponse(200, {"value": ["ok"]}),
        ]
    )
    client = GraphClient(FakeCredential(), session=session)
    assert client.get_all("servicePrincipals") == ["ok"]
    assert len(session.urls) == 2


def test_raises_graph_error_with_status():
    session = FakeSession([FakeResponse(403, {"error": {"message": "Insufficient privileges"}})])
    client = GraphClient(FakeCredential(), session=session)
    with pytest.raises(GraphError) as exc:
        client.get("reports/servicePrincipalSignInActivities", version="beta")
    assert exc.value.status == 403
    assert "Insufficient privileges" in str(exc.value)


def test_token_is_cached():
    cred = FakeCredential()
    session = FakeSession([FakeResponse(200, {"value": []}), FakeResponse(200, {"value": []})])
    client = GraphClient(cred, session=session)
    client.get("a")
    client.get("b")
    assert cred.calls == 1
