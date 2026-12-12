import pytest
from app import app


@pytest.fixture
def client(tmp_path):
    app.config.update(TESTING=True, SECRET_KEY="test-only-secret",
                      DATABASE=str(tmp_path / "test.sqlite"))
    return app.test_client()


def login(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})


def test_non_member_blocked_from_team_page(client):
    login(client)
    assert client.get("/team/2").status_code == 403


def test_non_member_blocked_from_activity_api(client):
    login(client)
    assert client.get("/api/team/2/activity").status_code == 403


def test_member_still_allowed(client):
    login(client)
    assert client.get("/team/1").status_code == 200
    assert client.get("/api/team/1/activity").status_code == 200