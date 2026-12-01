import importlib.util
from email.message import Message
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

spec = importlib.util.spec_from_file_location("publication_check", Path(__file__).with_name("check-catalog-publication.py"))
publication = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publication)

IMAGE = "ghcr.io/example/repo:1.2.3"
ARM64 = ("linux", "arm64", None)
AMD64 = ("linux", "amd64", None)


class ImageChecks(unittest.TestCase):
    def test_accepts_index_with_all_requested_platforms(self):
        index = {"manifests": [
            {"platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}},
            {"platform": {"os": "linux", "architecture": "amd64"}},
        ]}
        with patch.object(publication, "registry_get", return_value=index):
            publication.check_image(IMAGE, [ARM64, AMD64])

    def test_rejects_missing_platform_and_variant(self):
        index = {"manifests": [{"platform": {"os": "linux", "architecture": "arm", "variant": "v7"}}]}
        with patch.object(publication, "registry_get", return_value=index):
            with self.assertRaisesRegex(ValueError, "linux/arm/v6"):
                publication.check_image(IMAGE, [("linux", "arm", "v6")])

    def test_accepts_single_manifest_with_matching_config(self):
        with patch.object(publication, "registry_get", side_effect=[
            {"config": {"digest": "sha256:" + "a" * 64}},
            {"os": "linux", "architecture": "arm64"},
        ]):
            publication.check_image(IMAGE)

    def test_reports_denied_without_claiming_image_missing(self):
        error = HTTPError("https://registry.example", 401, "Unauthorized", Message(), None)
        with patch.object(publication, "registry_get", side_effect=error):
            with self.assertRaisesRegex(ValueError, "HTTP 401.*приватный или отсутствует"):
                publication.check_image(IMAGE)

    def test_explicit_registries_and_digest(self):
        self.assertEqual(publication.image_address("docker.io/nginx:latest"),
                         ("https://registry-1.docker.io/v2/library/nginx", "library/nginx", "latest"))
        self.assertEqual(publication.image_address("quay.io/team/app@sha256:" + "a" * 64)[1], "team/app")
        with self.assertRaisesRegex(ValueError, "явным registry"):
            publication.image_address("nginx")

    def test_challenge_requests_anonymous_pull_token(self):
        response_headers = Message()
        response_headers["WWW-Authenticate"] = 'Bearer realm="https://auth.example/token",service="registry.example"'
        unauthorized = HTTPError("https://registry.example/v2/repo/manifests/1", 401, "Unauthorized", response_headers, None)
        headers = {}
        with patch.object(publication, "get_json", side_effect=[unauthorized, {"token": "test"}, {"manifests": []}]) as get_json:
            publication.registry_get("https://registry.example/v2/repo/manifests/1", "repo", headers)
        token_url = get_json.call_args_list[1].args[0]
        self.assertIn("scope=repository%3Arepo%3Apull", token_url)
        self.assertEqual(headers, {"Authorization": "Bearer test"})

    def test_rejects_insecure_token_endpoint(self):
        with self.assertRaisesRegex(ValueError, "недопустимый адрес"):
            publication.bearer_token('Bearer realm="http://registry.example/token"', "repo")


if __name__ == "__main__":
    unittest.main()
