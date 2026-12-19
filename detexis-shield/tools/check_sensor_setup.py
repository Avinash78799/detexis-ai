"""Check Shield's HTTPS collector and optional sensor credentials without sending telemetry."""
import argparse
import os
import ssl
from urllib.parse import urlsplit

import httpx


def collector_origin(value):
    try:
        url = urlsplit(value)
        port = url.port
        if (url.scheme == "https" and url.hostname and url.username is None
                and (port is None or port > 0)
                and url.path in ("", "/") and not url.query and not url.fragment
                and all(character.isprintable() and not character.isspace() and character not in "\\?#"
                        for character in value)):
            return f"https://{url.netloc}"
    except ValueError:
        pass
    raise ValueError("Set SHIELD_URL to an HTTPS origin such as https://localhost:8443")


def response_object(response):
    if response.status_code == 200:
        try:
            data = response.json()
            if isinstance(data, dict):
                return data
        except ValueError:
            pass
    return {}


def check_setup(environment, readiness_only=False, transport=None, *, expected_site=None):
    origin = collector_origin(environment.get("SHIELD_URL", ""))
    key = environment.get("SHIELD_API_KEY", "")
    if not readiness_only:
        if not key or any(character.isspace() or not character.isascii() for character in key):
            raise ValueError("Set SHIELD_API_KEY to the private key issued for the website")
        if not environment.get("SHIELD_SALT", "").strip():
            raise ValueError("Set SHIELD_SALT to the stable private salt issued for the website")

    try:
        context = httpx.create_ssl_context()
        if ca_file := environment.get("SHIELD_CA_FILE"):
            context.load_verify_locations(cafile=ca_file)
    except (OSError, ValueError):
        raise ValueError("Could not load HTTPS trust. Check the reviewed public certificate path") from None

    try:
        with httpx.Client(base_url=origin, verify=context, timeout=5, follow_redirects=False,
                          transport=transport) as client:
            readiness = client.get("/ready")
            if response_object(readiness) != {"ok": True}:
                raise ValueError("Shield readiness did not pass. Check the collector address and service status")
            if readiness_only:
                return "Shield is reachable over verified HTTPS."
            config = client.get("/v1/config", headers={"X-API-Key": key})
            if config.status_code in (401, 403):
                raise ValueError("Shield refused the sensor key. Confirm the website and replace a revoked key")
            settings = response_object(config)
            if settings.get("mode") != "monitor":
                raise ValueError("Shield did not return a valid sensor configuration")
            if expected_site is not None:
                if not settings.get("site_id"):
                    raise ValueError("Shield did not identify the website. Check the collector version")
                if settings["site_id"] != expected_site:
                    raise ValueError("The key belongs to a different website. Use the key issued for this website")
    except httpx.ConnectError as error:
        if isinstance(error.__cause__, ssl.SSLError) or "CERTIFICATE_VERIFY_FAILED" in str(error):
            raise ValueError("HTTPS verification failed. Check the collector hostname and its reviewed CA") from None
        raise ValueError("The collector could not be reached. Check SHIELD_URL and network access") from None
    except (httpx.HTTPError, httpx.InvalidURL):
        raise ValueError("The collector request failed. Check network access and service status") from None
    return ("Shield accepted the sensor key for the expected website over verified HTTPS." if expected_site is not None
            else "Shield accepted the sensor key over verified HTTPS.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group()
    options.add_argument("--readiness-only", action="store_true", help="Check HTTPS without using credentials")
    options.add_argument("--expected-site", help="Verify site.id from the website's downloaded monitoring summary")
    args = parser.parse_args()
    try:
        print(check_setup(os.environ, args.readiness_only, expected_site=args.expected_site))
    except ValueError as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    main()
