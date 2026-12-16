#!/usr/bin/env python3
"""DNSHE Domain Hub API CLI (Python 3 + Click) with Cloudflare 403 mitigation."""

from __future__ import annotations

import json
import os
import stat
import sys
import time
from pathlib import Path
from typing import Any

import click
import httpx

VERSION = "1.0.0"
BASE_URL = "https://api005.dnshe.com/index.php"
DEFAULT_MODULE = "domain_hub"
CONFIG_DIR = Path.home() / ".config" / "dnshe-tool"
CONFIG_FILE = CONFIG_DIR / "config.json"

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "application/json, text/plain, */*",
    "Accept-Language": "en-US,en;q=0.9,zh-CN;q=0.8,zh;q=0.7",
    "Referer": "https://my.dnshe.com/",
    "Connection": "keep-alive",
}


def load_config() -> dict[str, Any]:
    try:
        return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def save_config(data: dict[str, Any]) -> None:
    CONFIG_DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
    CONFIG_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.chmod(CONFIG_FILE, stat.S_IRUSR | stat.S_IWUSR)  # 0o600


def clear_config() -> None:
    try:
        CONFIG_FILE.unlink()
    except OSError:
        pass


def get_credentials() -> dict[str, str]:
    cfg = load_config()
    api_key = os.getenv("DNSHE_API_KEY") or cfg.get("apiKey")
    api_secret = os.getenv("DNSHE_API_SECRET") or cfg.get("apiSecret")
    if not api_key or not api_secret:
        raise click.ClickException("Not logged in. Run: dnshe-tool auth login")
    return {
        "X-API-Key": str(api_key),
        "X-API-Secret": str(api_secret),
    }


def get_ddns_token() -> str:
    cfg = load_config()
    token = os.getenv("DNSHE_DDNS_TOKEN") or cfg.get("ddnsToken")
    if not token:
        raise click.ClickException("Missing DNSHE DDNS token.")
    return str(token)


def parse_json_body(raw: str | None) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise click.ClickException("--data must contain valid JSON") from exc


def request_api(
    endpoint: str,
    action: str | None = None,
    *,
    method: str = "GET",
    params: dict[str, Any] | None = None,
    body: Any = None,
    auth: bool = True,
    extra_headers: dict[str, str] | None = None,
    proxy: str | None = None,
    retries: int = 3,
    backoff: float = 1.5,
) -> Any:
    cfg = load_config()
    effective_proxy = proxy or os.getenv("DNSHE_PROXY") or cfg.get("proxy")

    query: dict[str, Any] = {"m": DEFAULT_MODULE, "endpoint": endpoint}
    if action:
        query["action"] = action
    if params:
        for k, v in params.items():
            if v is not None:
                query[k] = str(v)

    headers = dict(DEFAULT_HEADERS)
    if auth:
        headers.update(get_credentials())
    if extra_headers:
        headers.update(extra_headers)
    if body is not None:
        headers["Content-Type"] = "application/json"

    client_kwargs: dict[str, Any] = {
        "timeout": httpx.Timeout(20.0, connect=10.0),
        "follow_redirects": True,
    }
    if effective_proxy:
        client_kwargs["proxy"] = effective_proxy

    last_exc: Exception | None = None

    for attempt in range(retries + 1):
        try:
            with httpx.Client(**client_kwargs) as client:
                resp = client.request(
                    method=method.upper(),
                    url=BASE_URL,
                    params=query,
                    headers=headers,
                    json=body if body is not None else None,
                )

            text = resp.text
            # Handle Cloudflare 403 / 429 / 503 with exponential backoff
            if resp.status_code in (403, 429, 502, 503, 520, 521, 522, 524):
                cf_ray = resp.headers.get("cf-ray", "n/a")
                is_cf_challenge = "cf-mitigated" in resp.headers or "Just a moment" in text
                if attempt < retries:
                    wait = backoff * (2**attempt)
                    click.echo(
                        f"HTTP {resp.status_code} (CF-Ray: {cf_ray}, challenge={is_cf_challenge}) "
                        f"— retrying in {wait:.1f}s ({attempt + 1}/{retries})...",
                        err=True,
                    )
                    time.sleep(wait)
                    continue
                raise click.ClickException(
                    f"HTTP {resp.status_code} (CF-Ray: {cf_ray}): {text[:500]}"
                )

            if resp.is_error:
                raise click.ClickException(f"HTTP {resp.status_code}: {text}")

            try:
                parsed = resp.json()
                click.echo(json.dumps(parsed, indent=2, ensure_ascii=False))
                return parsed
            except json.JSONDecodeError:
                click.echo(text)
                return text

        except httpx.HTTPError as exc:
            last_exc = exc
            if attempt < retries:
                wait = backoff * (2**attempt)
                click.echo(
                    f"Network error ({exc}) — retrying in {wait:.1f}s ({attempt + 1}/{retries})...",
                    err=True,
                )
                time.sleep(wait)
                continue
            raise click.ClickException(f"Request failed: {exc}") from exc

    raise click.ClickException(f"Request failed after retries: {last_exc}")


# ---------------- ROOT ----------------


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(VERSION, "-v", "--version", prog_name="dnshe-tool")
@click.option(
    "--proxy",
    default=None,
    help="HTTP/SOCKS5 proxy URL (e.g. http://127.0.0.1:7890 or socks5://127.0.0.1:1080)",
)
@click.option(
    "--retries",
    default=3,
    show_default=True,
    type=int,
    help="Retry count on HTTP 403/429/5xx or network errors",
)
@click.pass_context
def cli(ctx: click.Context, proxy: str | None, retries: int) -> None:
    """DNSHE Domain Hub API CLI."""
    ctx.ensure_object(dict)
    ctx.obj["proxy"] = proxy
    ctx.obj["retries"] = retries


def api_call(ctx: click.Context, endpoint: str, action: str | None = None, **kwargs: Any) -> Any:
    return request_api(
        endpoint,
        action,
        proxy=ctx.obj.get("proxy"),
        retries=ctx.obj.get("retries", 3),
        **kwargs,
    )


# ---------------- AUTH ----------------


@cli.group()
def auth() -> None:
    """Authentication."""


@auth.command("login")
@click.option("--api-key", default=None, help="DNSHE API Key")
@click.option("--api-secret", default=None, help="DNSHE API Secret")
@click.option("--ddns-token", default=None, help="DNSHE DDNS Token (optional)")
@click.option("--proxy", "cfg_proxy", default=None, help="Save default proxy URL")
def auth_login(
    api_key: str | None,
    api_secret: str | None,
    ddns_token: str | None,
    cfg_proxy: str | None,
) -> None:
    """Login and save DNSHE API credentials."""
    existing = load_config()
    key = api_key or os.getenv("DNSHE_API_KEY") or click.prompt("DNSHE API Key", type=str).strip()
    secret = (
        api_secret
        or os.getenv("DNSHE_API_SECRET")
        or click.prompt("DNSHE API Secret", hide_input=True, type=str).strip()
    )
    token = (
        ddns_token
        if ddns_token is not None
        else (
            os.getenv("DNSHE_DDNS_TOKEN")
            or click.prompt(
                "DNSHE DDNS Token (optional)",
                default=existing.get("ddnsToken", ""),
                show_default=False,
                type=str,
            ).strip()
        )
    )
    proxy_val = (
        cfg_proxy
        if cfg_proxy is not None
        else click.prompt(
            "Default Proxy URL (optional)",
            default=existing.get("proxy", ""),
            show_default=False,
            type=str,
        ).strip()
    )

    if not key or not secret:
        raise click.ClickException("API key and secret are required.")

    payload: dict[str, Any] = {"apiKey": key, "apiSecret": secret, "ddnsToken": token}
    if proxy_val:
        payload["proxy"] = proxy_val

    save_config(payload)
    click.echo("DNSHE credentials saved.")


@auth.command("status")
def auth_status() -> None:
    """Show local authentication status."""
    cfg = load_config()
    has_key = bool(os.getenv("DNSHE_API_KEY") or cfg.get("apiKey"))
    has_secret = bool(os.getenv("DNSHE_API_SECRET") or cfg.get("apiSecret"))
    has_token = bool(os.getenv("DNSHE_DDNS_TOKEN") or cfg.get("ddnsToken"))
    proxy_val = os.getenv("DNSHE_PROXY") or cfg.get("proxy") or "None"

    click.echo("DNSHE Authentication")
    click.echo(f"API Key: {'Configured' if has_key else 'Missing'}")
    click.echo(f"API Secret: {'Configured' if has_secret else 'Missing'}")
    click.echo(f"DDNS Token: {'Configured' if has_token else 'Missing'}")
    click.echo(f"Proxy: {proxy_val}")


@auth.command("logout")
def auth_logout() -> None:
    """Remove saved credentials."""
    clear_config()
    click.echo("Logged out. Saved credentials removed.")


# ---------------- DOMAINS ----------------


@cli.group()
def domains() -> None:
    """Manage subdomains."""


@domains.command("list")
@click.option("--search", default=None)
@click.option("--rootdomain", default=None)
@click.option("--status", default=None)
@click.option("--sort-by", default=None)
@click.option("--sort-dir", default=None)
@click.option("--per-page", default=None, type=int)
@click.option("--cursor-id", default=None, type=int)
@click.option("--fields", default=None)
@click.pass_context
def domains_list(
    ctx: click.Context,
    search: str | None,
    rootdomain: str | None,
    status: str | None,
    sort_by: str | None,
    sort_dir: str | None,
    per_page: int | None,
    cursor_id: int | None,
    fields: str | None,
) -> None:
    """List subdomains."""
    api_call(
        ctx,
        "subdomains",
        "list",
        params={
            "search": search,
            "rootdomain": rootdomain,
            "status": status,
            "sort_by": sort_by,
            "sort_dir": sort_dir,
            "per_page": per_page,
            "cursor_id": cursor_id,
            "fields": fields,
        },
    )


@domains.command("create")
@click.option("--subdomain", default=None, help="Subdomain label")
@click.option("--domain", default=None, help="Root domain")
@click.pass_context
def domains_create(ctx: click.Context, subdomain: str | None, domain: str | None) -> None:
    """Register a subdomain."""
    sub = subdomain or click.prompt("Subdomain", type=str).strip()
    root = domain or click.prompt("Root domain", type=str).strip()
    api_call(ctx, "subdomains", "create", method="POST", body={"subdomain": sub, "domain": root})


@domains.command("get")
@click.option("--id", "subdomain_id", required=True, help="Subdomain ID")
@click.pass_context
def domains_get(ctx: click.Context, subdomain_id: str) -> None:
    """Get subdomain details and DNS records."""
    api_call(ctx, "subdomains", "get", params={"subdomain_id": subdomain_id})


@domains.command("renew")
@click.option("--id", "subdomain_id", required=True, help="Subdomain ID")
@click.pass_context
def domains_renew(ctx: click.Context, subdomain_id: str) -> None:
    """Renew a subdomain."""
    api_call(ctx, "subdomains", "renew", method="POST", body={"subdomain_id": subdomain_id})


@domains.command("delete")
@click.option("--id", "subdomain_id", required=True, help="Subdomain ID")
@click.option("--yes", is_flag=True, help="Skip confirmation")
@click.pass_context
def domains_delete(ctx: click.Context, subdomain_id: str, yes: bool) -> None:
    """Delete a subdomain."""
    if not yes and not click.confirm(f"Delete subdomain {subdomain_id}?"):
        return
    api_call(ctx, "subdomains", "delete", method="POST", body={"subdomain_id": subdomain_id})


# ---------------- DNS RECORDS ----------------


@cli.group()
def dns() -> None:
    """Manage DNS records."""


@dns.command("list")
@click.option("--id", "subdomain_id", required=True, help="Subdomain ID")
@click.pass_context
def dns_list(ctx: click.Context, subdomain_id: str) -> None:
    """List DNS records for a subdomain."""
    api_call(ctx, "dns_records", "list", params={"subdomain_id": subdomain_id})


@dns.command("create")
@click.option("--data", "raw_data", default=None, help="JSON request body")
@click.pass_context
def dns_create(ctx: click.Context, raw_data: str | None) -> None:
    """Create DNS record."""
    body = parse_json_body(raw_data)
    if body is None:
        body = {
            "subdomain_id": click.prompt("Subdomain ID", type=str).strip(),
            "type": click.prompt("Record type (A/AAAA/CNAME/MX/TXT/NS/SRV/CAA)", type=str).strip(),
            "name": click.prompt("Record name (@ for root)", type=str).strip(),
            "content": click.prompt("Record content", type=str).strip(),
        }
    api_call(ctx, "dns_records", "create", method="POST", body=body)


@dns.command("update")
@click.option("--data", "raw_data", default=None, help="JSON request body")
@click.pass_context
def dns_update(ctx: click.Context, raw_data: str | None) -> None:
    """Modify DNS record."""
    body = parse_json_body(raw_data)
    if body is None:
        ttl_raw = click.prompt("TTL", default="600", show_default=True, type=str).strip()
        body = {
            "id": click.prompt("Record ID", type=str).strip(),
            "type": click.prompt("Record type", type=str).strip(),
            "content": click.prompt("Record content", type=str).strip(),
            "ttl": int(ttl_raw or 600),
        }
    api_call(ctx, "dns_records", "modify", method="POST", body=body)


@dns.command("delete")
@click.option("--id", "record_id_local", default=None, help="Record ID")
@click.option("--record-id", "provider_record_id", default=None, help="Provider record ID")
@click.option("--yes", is_flag=True, help="Skip confirmation")
@click.pass_context
def dns_delete(
    ctx: click.Context,
    record_id_local: str | None,
    provider_record_id: str | None,
    yes: bool,
) -> None:
    """Delete DNS record by ID or provider record ID."""
    if record_id_local:
        body: dict[str, Any] = {"id": record_id_local}
    elif provider_record_id:
        body = {"record_id": provider_record_id}
    else:
        raise click.ClickException("Provide --id or --record-id")

    if not yes and not click.confirm("Delete this DNS record?"):
        return
    api_call(ctx, "dns_records", "delete", method="POST", body=body)


# ---------------- DDNS ----------------


@cli.group()
def ddns() -> None:
    """Dynamic DNS."""


@ddns.command("update")
@click.option("--ip", default=None, help="Target IP address")
@click.pass_context
def ddns_update(ctx: click.Context, ip: str | None) -> None:
    """Update dynamic IP."""
    token = get_ddns_token()
    headers = {"X-DDNS-Token": token} if ip else {"Authorization": f"Bearer {token}"}
    api_call(
        ctx,
        "ddns",
        "update",
        method="POST",
        auth=False,
        extra_headers=headers,
        body={"ip": ip} if ip else None,
    )


# ---------------- API KEYS ----------------


@cli.group()
def keys() -> None:
    """Manage API keys."""


@keys.command("list")
@click.pass_context
def keys_list(ctx: click.Context) -> None:
    """List API keys."""
    api_call(ctx, "keys", "list")


@keys.command("create")
@click.option("--name", default=None, help="Key name")
@click.option("--whitelist", default=None, help="IP whitelist")
@click.pass_context
def keys_create(ctx: click.Context, name: str | None, whitelist: str | None) -> None:
    """Create an API key."""
    key_name = name or click.prompt("Key name", type=str).strip()
    ip_wl = whitelist if whitelist is not None else ""
    api_call(ctx, "keys", "create", method="POST", body={"key_name": key_name, "ip_whitelist": ip_wl})


@keys.command("regenerate")
@click.option("--id", "key_id", required=True, help="Key ID")
@click.pass_context
def keys_regenerate(ctx: click.Context, key_id: str) -> None:
    """Regenerate an API key."""
    api_call(ctx, "keys", "regenerate", method="POST", body={"key_id": key_id})


@keys.command("delete")
@click.option("--id", "key_id", required=True, help="Key ID")
@click.option("--yes", is_flag=True, help="Skip confirmation")
@click.pass_context
def keys_delete(ctx: click.Context, key_id: str, yes: bool) -> None:
    """Delete an API key."""
    if not yes and not click.confirm("Delete API key?"):
        return
    api_call(ctx, "keys", "delete", method="POST", body={"key_id": key_id})


# ---------------- DOMAIN GIFTS ----------------


@cli.group("domain-gifts")
def domain_gifts() -> None:
    """Domain gifts."""


@domain_gifts.command("list")
@click.pass_context
def gifts_list(ctx: click.Context) -> None:
    """List domain gifts."""
    api_call(ctx, "gifts", "list")


@domain_gifts.command("initiate")
@click.option("--id", "subdomain_id", required=True, help="Subdomain ID")
@click.pass_context
def gifts_initiate(ctx: click.Context, subdomain_id: str) -> None:
    """Initiate a domain gift."""
    api_call(ctx, "gifts", "initiate", method="POST", body={"subdomain_id": subdomain_id})


@domain_gifts.command("accept")
@click.option("--code", default=None, help="Gift code")
@click.pass_context
def gifts_accept(ctx: click.Context, code: str | None) -> None:
    """Accept a domain gift."""
    gift_code = code or click.prompt("Gift code", type=str).strip()
    api_call(ctx, "gifts", "accept", method="POST", body={"code": gift_code})


@domain_gifts.command("cancel")
@click.option("--id", "gift_id", required=True, help="Gift ID")
@click.pass_context
def gifts_cancel(ctx: click.Context, gift_id: str) -> None:
    """Cancel a domain gift."""
    api_call(ctx, "gifts", "cancel", method="POST", body={"gift_id": gift_id})


# ---------------- QUOTA & WHOIS ----------------


@cli.command("quota")
@click.pass_context
def quota_cmd(ctx: click.Context) -> None:
    """Show account quota."""
    api_call(ctx, "quota")


@cli.command("whois")
@click.option("--domain", required=True, help="Domain name")
@click.pass_context
def whois_cmd(ctx: click.Context, domain: str) -> None:
    """Look up domain WHOIS information."""
    api_call(ctx, "whois", None, auth=False, params={"domain": domain})


if __name__ == "__main__":
    try:
        cli()
    except click.ClickException as exc:
        click.echo(f"\nDNSHE Error: {exc.message}", err=True)
        sys.exit(exc.exit_code or 1)
