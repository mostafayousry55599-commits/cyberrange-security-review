import pytest
from app import app


@pytest.fixture
def client(tmp_path):
    app.config.update(TESTING=True, SECRET_KEY="test-only-secret",
                      DATABASE=str(tmp_path / "test.sqlite"))
    return app.test_client()


def test_same_flag_three_times_scores_once(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    for _ in range(3):
        client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
    html = client.get("/leaderboard/1").get_data(as_text=True)
    score = int(html.split("<td>NullPointers</td><td>")[1].split("</td>")[0])
    assert score == 100