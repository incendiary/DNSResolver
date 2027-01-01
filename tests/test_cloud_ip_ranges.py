"""Hermetic tests for cloud catalogue fetching, validation, and caching."""

import http.client
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from imports.cloud_ip_ranges import (
    AZURE_PINNED_URL,
    MAX_CACHE_AGE,
    CatalogueFetchError,
    _cache_path,
    _get_json,
    _parse_azure,
    _parse_standard,
    _snapshot_id,
    fetch_aws_ip_ranges,
    fetch_azure_ip_ranges,
    fetch_google_cloud_ip_ranges,
)


def _response(status_code=200, body=None, text=None):
    response = MagicMock()
    response.status = status_code
    content = text if text is not None else json.dumps(body or {})
    response.read.return_value = content.encode()
    response.__enter__.return_value = response
    response.__exit__.return_value = False
    return response


def _standard(url):
    return _parse_standard(_get_json(url))


def _azure(url):
    return _parse_azure(_get_json(url))


STANDARD_PAYLOAD = {
    "prefixes": [
        {
            "ip_prefix": "3.5.140.0/22",
            "region": "eu-west-2",
            "service": "EC2",
            "network_border_group": "eu-west-2",
        },
        {
            "ipv6Prefix": "2600:1900::/28",
            "scope": "global",
            "service": "Google Cloud",
        },
    ]
}
AZURE_PAYLOAD = {
    "values": [
        {
            "name": "AzureCloud.uksouth",
            "properties": {
                "region": "uksouth",
                "systemService": "AzureCloud",
                "addressPrefixes": ["20.26.0.0/16", "2603:1000::/24"],
            },
        }
    ]
}


def test_standard_parser_preserves_ranges_and_metadata():
    with patch(
        "imports.cloud_ip_ranges.urlopen",
        return_value=_response(body=STANDARD_PAYLOAD),
    ):
        ipv4, ipv6, metadata = _standard("https://example.com/ranges.json")

    assert ipv4 == ["3.5.140.0/22"]
    assert ipv6 == ["2600:1900::/28"]
    assert metadata["3.5.140.0/22"] == [("eu-west-2", "EC2", "eu-west-2")]
    assert metadata["2600:1900::/28"] == [("global", "Google Cloud", "unknown")]


def test_aws_separate_ipv6_prefix_collection_is_loaded():
    payload = {
        "prefixes": [{"ip_prefix": "3.5.140.0/22", "region": "eu-west-2"}],
        "ipv6_prefixes": [
            {
                "ipv6_prefix": "2600:1f00::/40",
                "region": "us-east-1",
                "service": "EC2",
                "network_border_group": "us-east-1",
            }
        ],
    }
    with patch("imports.cloud_ip_ranges.urlopen", return_value=_response(body=payload)):
        _ipv4, ipv6, metadata = _standard("https://example.com/aws-ranges.json")
    assert ipv6 == ["2600:1f00::/40"]
    assert metadata["2600:1f00::/40"] == [("us-east-1", "EC2", "us-east-1")]


def test_duplicate_prefix_preserves_every_published_service():
    payload = {
        "prefixes": [
            {
                "ip_prefix": "192.0.2.0/24",
                "region": "ap-southeast-1",
                "service": "AMAZON",
                "network_border_group": "ap-southeast-1",
            },
            {
                "ip_prefix": "192.0.2.0/24",
                "region": "ap-southeast-1",
                "service": "EC2",
                "network_border_group": "ap-southeast-1",
            },
        ]
    }
    with patch("imports.cloud_ip_ranges.urlopen", return_value=_response(body=payload)):
        _ipv4, _ipv6, metadata = _standard("https://example.com/aws-ranges.json")

    assert metadata["192.0.2.0/24"] == [
        ("ap-southeast-1", "AMAZON", "ap-southeast-1"),
        ("ap-southeast-1", "EC2", "ap-southeast-1"),
    ]


def test_azure_parser_preserves_ranges_and_metadata():
    with patch(
        "imports.cloud_ip_ranges.urlopen",
        return_value=_response(body=AZURE_PAYLOAD),
    ):
        ipv4, ipv6, metadata = _azure("https://example.com/azure.json")

    assert ipv4 == ["20.26.0.0/16"]
    assert ipv6 == ["2603:1000::/24"]
    assert metadata["20.26.0.0/16"] == [("uksouth", "AzureCloud", "unknown")]


def test_azure_global_region():
    payload = {
        "values": [
            {
                "name": "AzureCloud",
                "properties": {"region": "", "addressPrefixes": ["13.64.0.0/16"]},
            }
        ]
    }
    with patch("imports.cloud_ip_ranges.urlopen", return_value=_response(body=payload)):
        _ipv4, _ipv6, metadata = _azure("https://example.com/azure.json")
    assert metadata["13.64.0.0/16"] == [("global", "AzureCloud", "unknown")]


@pytest.mark.parametrize(
    "response,expected_attempts",
    [
        (_response(status_code=503), 3),
        (_response(text="not-json"), 3),
        (_response(body={"other": []}), 1),
        (_response(body={"prefixes": [], "ipv6_prefixes": {}}), 1),
        (_response(body={"prefixes": [{"ip_prefix": "not-a-prefix"}]}), 1),
    ],
)
def test_http_parse_and_validation_failures_are_explicit(response, expected_attempts):
    with (
        patch("imports.cloud_ip_ranges.urlopen", return_value=response) as request,
        patch("imports.cloud_ip_ranges.sleep"),
        pytest.raises(CatalogueFetchError),
    ):
        _standard("https://example.com/ranges.json")
    assert request.call_count == expected_attempts


def test_transient_http_failure_is_retried_then_succeeds():
    with (
        patch(
            "imports.cloud_ip_ranges.urlopen",
            side_effect=[
                OSError("certificate failure"),
                _response(body=STANDARD_PAYLOAD),
            ],
        ) as request,
        patch("imports.cloud_ip_ranges.sleep"),
    ):
        ipv4, _ipv6, _metadata = _standard("https://example.com/ranges.json")
    assert ipv4 == ["3.5.140.0/22"]
    assert request.call_count == 2


def test_successful_provider_fetch_records_provenance_and_snapshot(tmp_path):
    with patch(
        "imports.cloud_ip_ranges._get_json",
        return_value={
            "prefixes": [
                {
                    "ip_prefix": "34.0.0.0/8",
                    "scope": "global",
                    "service": "Google Cloud",
                },
                {
                    "ipv6Prefix": "2600:1900::/28",
                    "scope": "global",
                    "service": "Google Cloud",
                },
            ]
        },
    ):
        catalogue = fetch_google_cloud_ip_ranges(str(tmp_path))

    assert catalogue.status == "complete"
    assert catalogue.usable is True
    assert catalogue.retrieved_at.endswith("Z")
    assert len(catalogue.snapshot_id) == 64
    artifact = json.loads((tmp_path / "gcp_ip_ranges.json").read_text())
    assert artifact["source_url"] == catalogue.source_url
    assert _cache_path(str(tmp_path), "gcp").exists()


def _write_cache(output_dir, provider, retrieved_at=None):
    cache = _cache_path(str(output_dir), provider)
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(
        json.dumps(
            {
                "provider": provider,
                "ipv4_ranges": ["192.0.2.0/24"],
                "ipv6_ranges": [],
                "metadata": {
                    "192.0.2.0/24": [["test-region", "test-service", "unknown"]]
                },
                "status": "complete",
                "usable": True,
                "source_url": f"https://example.com/{provider}.json",
                "retrieved_at": retrieved_at
                or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                "snapshot_id": _snapshot_id(
                    (
                        ["192.0.2.0/24"],
                        [],
                        {"192.0.2.0/24": [["test-region", "test-service", "unknown"]]},
                    )
                ),
                "error": None,
            }
        )
    )
    return cache


def test_live_failure_uses_fresh_cache_with_explicit_cached_state(tmp_path):
    _write_cache(tmp_path, "aws")
    with patch(
        "imports.cloud_ip_ranges._get_json",
        side_effect=CatalogueFetchError("TLS failure"),
    ):
        catalogue = fetch_aws_ip_ranges(str(tmp_path))
    assert catalogue.status == "cached"
    assert catalogue.usable is True
    assert catalogue.ipv4_ranges == ["192.0.2.0/24"]
    assert (tmp_path / "aws_ip_ranges.json").exists()


def test_live_failure_and_stale_cache_returns_unusable_state(tmp_path):
    stale = datetime.now(timezone.utc) - timedelta(days=2)
    _write_cache(tmp_path, "aws", stale.isoformat().replace("+00:00", "Z"))
    with patch(
        "imports.cloud_ip_ranges._get_json",
        side_effect=CatalogueFetchError("HTTP 503"),
    ):
        catalogue = fetch_aws_ip_ranges(str(tmp_path))
    assert catalogue.status == "failed"
    assert catalogue.usable is False
    assert "stale" in catalogue.error


def test_live_failure_and_malformed_cache_returns_unusable_state(tmp_path):
    cache = _cache_path(str(tmp_path), "gcp")
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text("not-json")
    with patch(
        "imports.cloud_ip_ranges._get_json",
        side_effect=CatalogueFetchError("malformed response"),
    ):
        catalogue = fetch_google_cloud_ip_ranges(str(tmp_path))
    assert catalogue.status == "failed"
    assert catalogue.usable is False
    assert "malformed response" in catalogue.error


def test_cache_with_mismatched_snapshot_id_is_unusable(tmp_path):
    cache = _write_cache(tmp_path, "gcp")
    payload = json.loads(cache.read_text())
    payload["snapshot_id"] = "wrong"
    cache.write_text(json.dumps(payload))
    with patch(
        "imports.cloud_ip_ranges._get_json",
        side_effect=CatalogueFetchError("HTTP 503"),
    ):
        catalogue = fetch_google_cloud_ip_ranges(str(tmp_path))
    assert catalogue.usable is False
    assert "snapshot ID does not match" in catalogue.error


def _urlopen_html(html):
    response = MagicMock()
    response.read.return_value = html
    response.__enter__.return_value = response
    response.__exit__.return_value = False
    return response


def test_azure_discovery_uses_current_download_url(tmp_path):
    html = b'<a href="https://download.microsoft.com/download/current.json">x</a>'
    with (
        patch("imports.cloud_ip_ranges.urlopen", return_value=_urlopen_html(html)),
        patch(
            "imports.cloud_ip_ranges._get_json",
            return_value={
                "values": [
                    {
                        "name": "AzureCloud",
                        "properties": {"addressPrefixes": ["20.0.0.0/8"]},
                    }
                ]
            },
        ) as fetch,
    ):
        catalogue = fetch_azure_ip_ranges(str(tmp_path))
    assert catalogue.status == "complete"
    assert catalogue.source_url.endswith("current.json")
    fetch.assert_called_once_with(catalogue.source_url)


def test_azure_discovery_failure_uses_pinned_source(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    with (
        patch("imports.cloud_ip_ranges.urlopen", side_effect=OSError("TLS failure")),
        patch("imports.cloud_ip_ranges.sleep"),
        patch(
            "imports.cloud_ip_ranges._get_json",
            return_value={
                "values": [
                    {
                        "name": "AzureCloud",
                        "properties": {"addressPrefixes": ["20.0.0.0/8"]},
                    }
                ]
            },
        ) as fetch,
    ):
        catalogue = fetch_azure_ip_ranges(str(out))
    assert catalogue.usable is True
    assert catalogue.source_url == AZURE_PINNED_URL
    fetch.assert_called_once_with(AZURE_PINNED_URL)


def test_documented_catalogue_freshness_matches_implementation():
    aws_hours = int(MAX_CACHE_AGE["aws"].total_seconds() / 3600)
    gcp_hours = int(MAX_CACHE_AGE["gcp"].total_seconds() / 3600)
    azure_days = MAX_CACHE_AGE["azure"].days
    assert aws_hours == gcp_hours

    readme = Path(__file__).resolve().parents[1] / "README.md"
    document = " ".join(readme.read_text(encoding="utf-8").split())
    assert f"AWS and GCP snapshots remain usable for {aws_hours} hours" in document
    assert f"Azure snapshots remain usable for {azure_days} days" in document


def test_truncated_download_falls_back_to_the_cache(tmp_path):
    _write_cache(tmp_path, "aws")
    response = _response()
    response.read.side_effect = http.client.IncompleteRead(b"{")
    with (
        patch("imports.cloud_ip_ranges.urlopen", return_value=response),
        patch("imports.cloud_ip_ranges.sleep"),
    ):
        catalogue = fetch_aws_ip_ranges(str(tmp_path))
    assert catalogue.status == "cached"


AZURE_LIVE = {
    "values": [
        {"name": "AzureCloud", "properties": {"addressPrefixes": ["20.0.0.0/8"]}}
    ]
}


def test_failed_discovery_prefers_a_fresh_cache_to_the_pinned_file(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    cache = _write_cache(out, "azure")
    before = cache.read_text()
    with (
        patch("imports.cloud_ip_ranges.urlopen", side_effect=OSError("TLS failure")),
        patch("imports.cloud_ip_ranges.sleep"),
        patch("imports.cloud_ip_ranges._get_json", return_value=AZURE_LIVE) as fetch,
    ):
        catalogue = fetch_azure_ip_ranges(str(out))
    assert catalogue.status == "cached"
    fetch.assert_not_called()
    assert cache.read_text() == before


def test_the_pinned_file_is_never_cached(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    with (
        patch("imports.cloud_ip_ranges.urlopen", side_effect=OSError("TLS failure")),
        patch("imports.cloud_ip_ranges.sleep"),
        patch("imports.cloud_ip_ranges._get_json", return_value=AZURE_LIVE),
    ):
        catalogue = fetch_azure_ip_ranges(str(out))
    assert catalogue.usable
    assert (out / "azure_ip_ranges.json").exists()
    assert not _cache_path(str(out), "azure").exists()


def test_the_pinned_file_is_dated_and_warned_about(tmp_path, capsys):
    out = tmp_path / "out"
    out.mkdir()
    with (
        patch("imports.cloud_ip_ranges.urlopen", side_effect=OSError("TLS failure")),
        patch("imports.cloud_ip_ranges.sleep"),
        patch("imports.cloud_ip_ranges._get_json", return_value=AZURE_LIVE),
    ):
        catalogue = fetch_azure_ip_ranges(str(out))
    assert catalogue.retrieved_at == "2026-05-04T00:00:00Z"
    assert "pinned Azure file of 2026-05-04" in capsys.readouterr().err
