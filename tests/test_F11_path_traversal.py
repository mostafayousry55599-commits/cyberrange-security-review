
import pytest

from app import app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """Use an isolated database and upload directory for each test."""
    project_root = tmp_path / "project"
    instance_dir = project_root / "instance"
    upload_dir = instance_dir / "uploads"
    instance_dir.mkdir(parents=True)
    upload_dir.mkdir()
    database = instance_dir / "cyberrange-test.sqlite"

    (project_root / "app.py").write_text("F11 traversal test sentinel", encoding="utf-8")

    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "SECRET_KEY", "f11-test-only-secret")
    monkeypatch.setitem(app.config, "DATABASE", str(database))
    monkeypatch.setitem(app.config, "UPLOAD_FOLDER", str(upload_dir))

    test_client = app.test_client()

    with test_client.session_transaction() as session:
        session["user_id"] = 2
        session["role"] = "player"

    return test_client, upload_dir, database


def test_challenge_file_download_stays_within_upload_directory(client):
    test_client, upload_dir, _database = client
    expected_content = b"safe challenge attachment"
    (upload_dir / "evidence.txt").write_bytes(expected_content)

    response = test_client.get("/challenge-file/evidence.txt")

    assert response.status_code == 200
    assert response.data == expected_content
    assert "attachment" in response.headers.get("Content-Disposition", "")


@pytest.mark.parametrize(
    "traversal_path",
    [
        "../cyberrange-test.sqlite",
        "../../app.py",
    ],
)
def test_challenge_file_download_rejects_path_traversal(client, traversal_path):
    test_client, _upload_dir, _database = client

    response = test_client.get(
        f"/challenge-file/{traversal_path}",
        environ_overrides={"RAW_URI": f"/challenge-file/{traversal_path}"},
    )

    assert response.status_code == 404
