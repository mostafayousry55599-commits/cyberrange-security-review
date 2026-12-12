from app import app


def test_profile_cannot_escalate_role_via_mass_assignment():
    app.config.update(TESTING=True, SECRET_KEY="test-only-secret")
    client = app.test_client()

    # Log in as a normal, non-admin user
    client.post(
        "/login",
        data={"identity": "maya", "password": "MayaPass!2026"},
        follow_redirects=True,
    )

    # Attempt to escalate privileges by injecting a "role" field
    response = client.post(
        "/profile",
        data={"email": "maya@cyberrange.local", "role": "admin"},
        follow_redirects=True,
    )
    assert response.status_code == 200

    # The admin-only management page must still be forbidden
    manage_response = client.get("/manage")
    assert manage_response.status_code == 403