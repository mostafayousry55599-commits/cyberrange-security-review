from app import app


def test_login_page_loads():
    app.config.update(TESTING=True, SECRET_KEY="test-only-secret")
    client = app.test_client()
    response = client.get("/login")
    assert response.status_code == 200


def test_login_blocks_sql_injection_bypass():
    app.config.update(TESTING=True, SECRET_KEY="test-only-secret")
    client = app.test_client()
    response = client.post(
        "/login",
        data={"identity": "' OR '1'='1' --", "password": "wrongpassword"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"Invalid credentials." in response.data
    assert b"CyberRange Operations Hub" not in response.data


def test_login_valid_credentials_succeeds():
    app.config.update(TESTING=True, SECRET_KEY="test-only-secret")
    client = app.test_client()
    response = client.post(
        "/login",
        data={"identity": "admin", "password": "AdminPass!2026"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"CyberRange Operations Hub" in response.data