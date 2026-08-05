"""CLI for agent-secrets."""
from __future__ import annotations

import json
import os
import sys

import click
from rich.console import Console
from rich.table import Table

from ..engine import SecretsEngine
from ..storage import Vault, VaultError

console = Console()


def _get_engine(ctx) -> SecretsEngine:
    db_path = ctx.obj.get("db_path", os.path.expanduser("~/.agent-secrets/vault.db"))
    password = ctx.obj.get("password", os.environ.get("AGENT_SECRETS_PASSWORD", "default-password"))
    vault = Vault(db_path, password=password)
    return SecretsEngine(vault)


@click.group()
@click.option("--db", default=None, help="Database path")
@click.option("--password", default=None, help="Vault password")
@click.pass_context
def cli(ctx, db, password):
    """agent-secrets: Encrypted secrets management for AI agents."""
    ctx.ensure_object(dict)
    ctx.obj["db_path"] = db or os.path.expanduser("~/.agent-secrets/vault.db")
    ctx.obj["password"] = password or os.environ.get("AGENT_SECRETS_PASSWORD", "default-password")


@cli.command()
@click.argument("name")
@click.argument("value")
@click.option("--type", "stype", default="other", help="Secret type")
@click.option("--description", "-d", default="", help="Description")
@click.option("--tag", "-t", multiple=True, help="Tags")
@click.pass_context
def store(ctx, name, value, stype, description, tag):
    """Store a new secret."""
    engine = _get_engine(ctx)
    try:
        meta = engine.store(name, value, type=stype, description=description, tags=list(tag))
        console.print(f"[green]✓[/] Stored secret '{meta.name}' ({meta.type.value})")
    except VaultError as e:
        console.print(f"[red]✗ {e}[/]")


@cli.command()
@click.argument("name")
@click.option("--show", is_flag=True, help="Show the actual value")
@click.pass_context
def get(ctx, name, show):
    """Retrieve a secret."""
    engine = _get_engine(ctx)
    try:
        value, meta = engine.get(name)
        if show:
            console.print(f"[yellow]{value}[/]")
        else:
            console.print(f"[green]✓[/] Secret '{meta.name}' retrieved (use --show to view)")
        console.print(f"  Type: {meta.type.value}  Status: {meta.status.value}  Accesses: {meta.accessed_count}")
    except VaultError as e:
        console.print(f"[red]✗ {e}[/]")


@cli.command(name="list")
@click.option("--status", "-s", default=None, help="Filter by status")
@click.pass_context
def list_cmd(ctx, status):
    """List all secrets (metadata only)."""
    engine = _get_engine(ctx)
    secrets = engine.list(status=status)

    table = Table(title="Secrets Vault")
    table.add_column("Name", style="cyan")
    table.add_column("Type", style="yellow")
    table.add_column("Status")
    table.add_column("Accesses", justify="right")
    table.add_column("Rotations", justify="right")
    table.add_column("Tags", style="dim")

    for s in secrets:
        table.add_row(s.name, s.type.value, s.status.value, str(s.accessed_count),
                      str(s.rotation_count), ", ".join(s.tags))

    console.print(table)


@cli.command()
@click.argument("name")
@click.option("--value", prompt=True, hide_input=True, help="New value")
@click.pass_context
def update(ctx, name, value):
    """Update a secret's value."""
    engine = _get_engine(ctx)
    try:
        meta = engine.update(name, value=value)
        console.print(f"[green]✓[/] Updated '{meta.name}'")
    except VaultError as e:
        console.print(f"[red]✗ {e}[/]")


@cli.command()
@click.argument("name")
@click.option("--new-value", prompt=True, hide_input=True, help="New value after rotation")
@click.pass_context
def rotate(ctx, name, new_value):
    """Rotate a secret to a new value."""
    engine = _get_engine(ctx)
    try:
        meta = engine.rotate(name, new_value)
        console.print(f"[green]✓[/] Rotated '{meta.name}' (rotation #{meta.rotation_count})")
    except VaultError as e:
        console.print(f"[red]✗ {e}[/]")


@cli.command()
@click.argument("name")
@click.pass_context
def revoke(ctx, name):
    """Revoke a secret."""
    engine = _get_engine(ctx)
    try:
        meta = engine.revoke(name)
        console.print(f"[yellow]✓[/] Revoked '{meta.name}'")
    except VaultError as e:
        console.print(f"[red]✗ {e}[/]")


@cli.command()
@click.argument("name")
@click.confirmation_option(prompt="Are you sure you want to permanently delete this secret?")
@click.pass_context
def delete(ctx, name):
    """Permanently delete a secret."""
    engine = _get_engine(ctx)
    try:
        engine.delete(name)
        console.print(f"[red]✓[/] Deleted '{name}'")
    except VaultError as e:
        console.print(f"[red]✗ {e}[/]")


@cli.command()
@click.argument("query")
@click.option("--tag", "-t", default=None, help="Filter by tag")
@click.pass_context
def search(ctx, query, tag):
    """Search secrets."""
    engine = _get_engine(ctx)
    results = engine.search(query, tag=tag)
    if results:
        for s in results:
            console.print(f"  [cyan]{s.name}[/] ({s.type.value}) — {s.description}")
    else:
        console.print("[dim]No secrets found[/]")


@cli.command()
@click.option("--secret-name", "-s", default=None, help="Filter by secret")
@click.option("--limit", "-n", default=20, help="Max entries")
@click.pass_context
def audit(ctx, secret_name, limit):
    """View audit log."""
    engine = _get_engine(ctx)
    entries = engine.audit_log(secret_name=secret_name, limit=limit)

    table = Table(title="Audit Log")
    table.add_column("Time", style="dim")
    table.add_column("Secret", style="cyan")
    table.add_column("Action", style="yellow")
    table.add_column("Actor")

    for e in entries:
        table.add_row(e.timestamp[:19], e.secret_name, e.action, e.actor)

    console.print(table)


@cli.command()
@click.option("--name", "-n", required=True, help="Policy name")
@click.option("--allow", multiple=True, help="Allowed secret patterns")
@click.option("--deny", multiple=True, help="Denied secret patterns")
@click.option("--types", "-t", multiple=True, help="Allowed types")
@click.option("--description", "-d", default="", help="Description")
@click.pass_context
def policy(ctx, name, allow, deny, types, description):
    """Create an access policy."""
    engine = _get_engine(ctx)
    try:
        p = engine.create_policy(name, description=description,
                                  allowed_secrets=list(allow), denied_secrets=list(deny),
                                  allowed_types=list(types))
        console.print(f"[green]✓[/] Created policy '{p.name}'")
    except VaultError as e:
        console.print(f"[red]✗ {e}[/]")


@cli.command()
@click.pass_context
def stats(ctx):
    """Show vault statistics."""
    engine = _get_engine(ctx)
    s = engine.stats()

    table = Table(title="Vault Statistics")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", justify="right", style="yellow")
    for k, v in s.items():
        table.add_row(k.replace("_", " ").title(), str(v))
    console.print(table)


# ---- v0.2.0 Commands ----

@cli.group()
def versioning():
    """Secret version history operations."""


@versioning.command(name="list")
@click.argument("name")
@click.pass_context
def versioning_list(ctx, name):
    """Show version history of a secret."""
    engine = _get_engine(ctx)
    try:
        versions = engine.get_versions(name)
        table = Table(title=f"Version History: {name}")
        table.add_column("Version", style="cyan", justify="right")
        table.add_column("Created", style="dim")
        table.add_column("Current")
        for v in versions:
            current = "[green]✓[/]" if v.is_current else ""
            table.add_row(str(v.version), v.created_at[:19], current)
        console.print(table)
    except VaultError as e:
        console.print(f"[red]✗ {e}[/]")


@versioning.command(name="get")
@click.argument("name")
@click.argument("version", type=int)
@click.pass_context
def versioning_get(ctx, name, version):
    """Get the value of a specific version."""
    engine = _get_engine(ctx)
    try:
        value = engine.get_version_value(name, version)
        console.print(f"[yellow]{value}[/]")
    except VaultError as e:
        console.print(f"[red]✗ {e}[/]")


@versioning.command(name="rollback")
@click.argument("name")
@click.argument("version", type=int)
@click.pass_context
def versioning_rollback(ctx, name, version):
    """Roll back to a previous version."""
    engine = _get_engine(ctx)
    try:
        meta = engine.rollback_version(name, version)
        console.print(f"[green]✓[/] Rolled back '{name}' to version {version}")
    except VaultError as e:
        console.print(f"[red]✗ {e}[/]")


@versioning.command(name="delete")
@click.argument("name")
@click.argument("version", type=int)
@click.pass_context
def versioning_delete(ctx, name, version):
    """Delete a historical version."""
    engine = _get_engine(ctx)
    try:
        engine.delete_version(name, version)
        console.print(f"[red]✓[/] Deleted version {version} of '{name}'")
    except VaultError as e:
        console.print(f"[red]✗ {e}[/]")


@cli.group()
def expiry():
    """Secret expiration management."""


@expiry.command(name="check")
@click.option("--name", "-n", default=None, help="Check specific secret")
@click.option("--within", "-w", default=24.0, help="Hours threshold for 'expiring soon'")
@click.pass_context
def expiry_check(ctx, name, within):
    """Check expiry status of secrets."""
    engine = _get_engine(ctx)
    alerts = engine.check_expiry(secret_name=name, within_hours=within)

    table = Table(title="Expiry Status")
    table.add_column("Secret", style="cyan")
    table.add_column("Status")
    table.add_column("Hours Left", justify="right")
    table.add_column("Message", style="dim")

    for a in alerts:
        status_color = {"expired": "red", "expiring_soon": "yellow",
                        "active": "green", "no_expiry": "dim"}.get(a.status, "white")
        hours = f"{a.hours_remaining:.1f}" if a.hours_remaining is not None else "-"
        table.add_row(a.secret_name, f"[{status_color}]{a.status}[/]", hours, a.message)

    console.print(table)


@expiry.command(name="sweep")
@click.pass_context
def expiry_sweep(ctx):
    """Mark all expired secrets as expired."""
    engine = _get_engine(ctx)
    expired = engine.expire_secrets()
    if expired:
        for m in expired:
            console.print(f"[red]✗ Expired: {m.name}[/]")
        console.print(f"[yellow]Swept {len(expired)} secret(s)[/]")
    else:
        console.print("[green]✓ No secrets to expire[/]")


@cli.group(name="rotation")
def rotation_group():
    """Rotation policy management."""


@rotation_group.command(name="set")
@click.argument("name")
@click.argument("interval_days", type=int)
@click.option("--auto", is_flag=True, help="Enable auto-rotation flag")
@click.pass_context
def rotation_set(ctx, name, interval_days, auto):
    """Set a rotation policy for a secret."""
    engine = _get_engine(ctx)
    try:
        rp = engine.set_rotation_policy(name, interval_days, auto_rotate=auto)
        console.print(f"[green]✓[/] Rotation policy: '{name}' every {interval_days}d (next: {rp.next_rotation_due[:10]})")
    except VaultError as e:
        console.print(f"[red]✗ {e}[/]")


@rotation_group.command(name="list")
@click.pass_context
def rotation_list(ctx):
    """List all rotation policies."""
    engine = _get_engine(ctx)
    policies = engine.list_rotation_policies()

    table = Table(title="Rotation Policies")
    table.add_column("Secret", style="cyan")
    table.add_column("Interval", justify="right")
    table.add_column("Last Rotated", style="dim")
    table.add_column("Next Due", style="yellow")
    table.add_column("Auto")

    for p in policies:
        auto = "[green]✓[/]" if p.auto_rotate else ""
        table.add_row(p.secret_name, f"{p.interval_days}d",
                      (p.last_rotated_at or "-")[:10],
                      p.next_rotation_due[:10], auto)
    console.print(table)


@rotation_group.command(name="due")
@click.option("--name", "-n", default=None, help="Check specific secret")
@click.pass_context
def rotation_due(ctx, name):
    """Check which secrets are due for rotation."""
    engine = _get_engine(ctx)
    due = engine.check_rotation_due(secret_name=name)

    if not due:
        console.print("[dim]No rotation policies set[/]")
        return

    table = Table(title="Rotation Status")
    table.add_column("Secret", style="cyan")
    table.add_column("Interval", justify="right")
    table.add_column("Days Overdue", justify="right")
    table.add_column("Status")

    for d in due:
        overdue = d["days_overdue"]
        if d["is_due"]:
            status = f"[red]OVERDUE ({overdue:.1f}d)[/]"
        else:
            status = f"[green]OK ({-overdue:.1f}d)[/]"
        table.add_row(d["secret_name"], f"{d['interval_days']}d",
                      f"{overdue:.1f}", status)
    console.print(table)


@rotation_group.command(name="delete")
@click.argument("name")
@click.pass_context
def rotation_delete(ctx, name):
    """Delete a rotation policy."""
    engine = _get_engine(ctx)
    try:
        engine.delete_rotation_policy(name)
        console.print(f"[green]✓[/] Deleted rotation policy for '{name}'")
    except VaultError as e:
        console.print(f"[red]✗ {e}[/]")


@rotation_group.command(name="auto-rotate")
@click.option("--kind", "-k", default="password", type=click.Choice(["password", "api_key", "token", "passphrase", "uuid"]),
              help="Type of secret to generate for rotation")
@click.option("--length", "-l", type=int, default=None, help="Length of generated value")
@click.pass_context
def rotation_auto_rotate(ctx, kind, length):
    """Execute auto-rotation for all due secrets with auto_rotate enabled."""
    engine = _get_engine(ctx)

    def gen_fn() -> str:
        g = engine.generate(kind=kind, length=length)
        return g.value

    results = engine.run_auto_rotation(generator_fn=gen_fn)
    rotated = [r for r in results if r.get("rotated")]
    not_rotated = [r for r in results if not r.get("rotated")]

    if rotated:
        for r in rotated:
            console.print(f"[green]✓ Auto-rotated '{r['secret_name']}'[/] — {r['reason']}")
    if not_rotated:
        for r in not_rotated:
            console.print(f"  [dim]Skipped '{r['secret_name']}' — {r['reason']}[/]")
    console.print(f"\n[bold]{len(rotated)} rotated, {len(not_rotated)} skipped[/]")


@cli.group()
def security():
    """Security auditing."""


@security.command(name="strength")
@click.option("--min-entropy", "-m", type=float, default=60.0,
              help="Minimum entropy threshold in bits (default: 60)")
@click.option("--weak-only", "-w", is_flag=True, help="Show only weak secrets")
@click.pass_context
def audit_strength_cmd(ctx, min_entropy, weak_only):
    """Audit the cryptographic strength of all stored secrets."""
    engine = _get_engine(ctx)
    results = engine.audit_strength(min_entropy=min_entropy)

    if weak_only:
        results = [r for r in results if r.get("is_weak")]

    table = Table(title="Secret Strength Audit")
    table.add_column("Secret", style="cyan")
    table.add_column("Type", style="dim")
    table.add_column("Length", justify="right")
    table.add_column("Entropy", justify="right")
    table.add_column("Strength")
    table.add_column("Status")

    for r in results:
        strength_color = {"very_strong": "green", "strong": "green",
                          "fair": "yellow", "weak": "red", "unknown": "red"}.get(
            r.get("strength", ""), "white")
        weak_marker = " [red]⚠ WEAK[/]" if r.get("is_weak") else ""
        table.add_row(
            r["secret_name"], r.get("type", "-"),
            str(r.get("length", "-")),
            f"{r.get('entropy_bits', 0):.1f}",
            f"[{strength_color}]{r.get('strength', 'unknown')}[/]{weak_marker}",
            r.get("status", "-"),
        )
    console.print(table)

    weak_count = sum(1 for r in results if r.get("is_weak"))
    if weak_count:
        console.print(f"\n[red]⚠ {weak_count} secret(s) below {min_entropy} bits entropy[/]")


@cli.group()
def backup():
    """Vault backup and restore."""


@backup.command(name="export")
@click.option("--output", "-o", default="-", help="Output file (default: stdout)")
@click.pass_context
def backup_export(ctx, output):
    """Export the entire vault as a JSON backup."""
    engine = _get_engine(ctx)
    data = engine.backup()
    json_str = json.dumps(data, indent=2)

    if output == "-":
        console.print_json(json_str)
    else:
        with open(output, "w") as f:
            f.write(json_str)
        console.print(f"[green]✓[/] Backup exported to '{output}' ({data['secret_count']} secrets)")


@backup.command(name="import")
@click.argument("input_file")
@click.option("--mode", "-m", type=click.Choice(["merge", "replace"]), default="merge",
              help="merge (skip existing) or replace (wipe first)")
@click.pass_context
def backup_import(ctx, input_file, mode):
    """Restore vault from a JSON backup file."""
    engine = _get_engine(ctx)
    with open(input_file) as f:
        data = json.load(f)

    if data.get("format") != "agent-secrets-backup":
        console.print("[red]✗ Invalid backup format — expected 'agent-secrets-backup'[/]")
        return

    summary = engine.restore(data, mode=mode)
    console.print(f"[green]✓ Restored {summary['restored_secrets']} secret(s) "
                  f"({summary['skipped_secrets']} skipped, mode={mode})")
    console.print(f"  Policies: {summary['restored_policies']}, "
                  f"Versions: {summary['restored_versions']}, "
                  f"Rotation: {summary['restored_rotation_policies']}")


@cli.group()
def generate():
    """Generate strong secrets."""


@generate.command(name="password")
@click.option("--length", "-l", default=20, help="Password length")
@click.option("--no-upper", is_flag=True, help="Exclude uppercase")
@click.option("--no-digits", is_flag=True, help="Exclude digits")
@click.option("--no-symbols", is_flag=True, help="Exclude symbols")
@click.option("--safe-symbols", is_flag=True, help="Use config-safe symbols only")
@click.option("--store", "store_name", default=None, help="Store under this name")
@click.pass_context
def generate_password_cmd(ctx, length, no_upper, no_digits, no_symbols, safe_symbols, store_name):
    """Generate a strong random password."""
    engine = _get_engine(ctx)
    gen = engine.generate(
        kind="password", length=length,
        include_uppercase=not no_upper,
        include_digits=not no_digits,
        include_symbols=not no_symbols,
        safe_symbols=safe_symbols,
    )
    console.print(f"[yellow]{gen.value}[/]")
    console.print(f"  [dim]Entropy: {gen.entropy_bits} bits ({gen.strength})[/]")
    if store_name:
        engine.store(store_name, gen.value, type="password")
        console.print(f"  [green]✓ Stored as '{store_name}'[/]")


@generate.command(name="api-key")
@click.option("--length", "-l", default=40, help="Key length")
@click.option("--prefix", "-p", default="sk", help="Key prefix")
@click.option("--store", "store_name", default=None, help="Store under this name")
@click.pass_context
def generate_apikey_cmd(ctx, length, prefix, store_name):
    """Generate an API key."""
    engine = _get_engine(ctx)
    gen = engine.generate(kind="api_key", length=length, prefix=prefix)
    console.print(f"[yellow]{gen.value}[/]")
    console.print(f"  [dim]Entropy: {gen.entropy_bits} bits ({gen.strength})[/]")
    if store_name:
        engine.store(store_name, gen.value, type="api_key")
        console.print(f"  [green]✓ Stored as '{store_name}'[/]")


@generate.command(name="token")
@click.option("--length", "-l", default=32, help="Token length")
@click.option("--hex", "use_hex", is_flag=True, help="Hex encoding instead of URL-safe")
@click.option("--store", "store_name", default=None, help="Store under this name")
@click.pass_context
def generate_token_cmd(ctx, length, use_hex, store_name):
    """Generate a bearer token."""
    engine = _get_engine(ctx)
    gen = engine.generate(kind="token", length=length, url_safe=not use_hex)
    console.print(f"[yellow]{gen.value}[/]")
    console.print(f"  [dim]Entropy: {gen.entropy_bits} bits ({gen.strength})[/]")
    if store_name:
        engine.store(store_name, gen.value, type="token")
        console.print(f"  [green]✓ Stored as '{store_name}'[/]")


@generate.command(name="passphrase")
@click.option("--words", "-w", default=5, help="Number of words")
@click.option("--no-number", is_flag=True, help="Exclude trailing number")
@click.option("--store", "store_name", default=None, help="Store under this name")
@click.pass_context
def generate_passphrase_cmd(ctx, words, no_number, store_name):
    """Generate a memorable passphrase."""
    engine = _get_engine(ctx)
    gen = engine.generate(kind="passphrase", length=words, include_number=not no_number)
    console.print(f"[yellow]{gen.value}[/]")
    console.print(f"  [dim]Entropy: {gen.entropy_bits} bits ({gen.strength})[/]")
    if store_name:
        engine.store(store_name, gen.value, type="password")
        console.print(f"  [green]✓ Stored as '{store_name}'[/]")


@generate.command(name="uuid")
@click.option("--no-dashes", is_flag=True, help="Omit dashes")
@click.pass_context
def generate_uuid_cmd(ctx, no_dashes):
    """Generate a UUID v4."""
    engine = _get_engine(ctx)
    gen = engine.generate(kind="uuid", dashes=not no_dashes)
    console.print(f"[yellow]{gen.value}[/]")
    console.print(f"  [dim]Entropy: {gen.entropy_bits} bits ({gen.strength})[/]")


if __name__ == "__main__":
    cli()
