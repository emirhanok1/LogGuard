from logguard import create_app


def test_health_identifies_phase_without_claiming_integrity_protection(tmp_path):
    client = create_app({"TESTING": True, "SECRET_KEY": "test-only"}, instance_path=str(tmp_path)).test_client()
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json == {"status": "ok", "phase": 2, "mode": "baseline",
                             "implementation": "local-audit-lab", "integrity_verifier": False}
    assert client.delete("/admin/audit-logs/1").status_code == 401


def test_landing_page_is_turkish_and_points_to_the_separate_collector(tmp_path):
    response = create_app({"TESTING": True, "SECRET_KEY": "test-only"}, instance_path=str(tmp_path)).test_client().get("/")
    assert response.status_code == 200
    assert 'lang="tr"' in response.text
    assert "python -m logguard.collector" in response.text
