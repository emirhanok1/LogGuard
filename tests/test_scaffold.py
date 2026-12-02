from logguard import create_app


def test_health_identifies_scaffold_without_claiming_protection():
    client = create_app({"TESTING": True}).test_client()
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json == {"status": "ok", "phase": 1, "implementation": "scaffold"}
    assert client.delete("/admin/audit-logs/1").status_code == 404


def test_landing_page_is_turkish_and_explains_unimplemented_features():
    response = create_app({"TESTING": True}).test_client().get("/")
    assert response.status_code == 200
    assert "lang='tr'" in response.text
    assert "henüz uygulanmadı" in response.text
