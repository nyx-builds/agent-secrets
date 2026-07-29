"""CLI for agent-secrets."""
from __future__ import annotations

import json
import os
import sys

import click
from rich.console import Console
from rich.table import Table

from ...engine import SecretsEngine
from ...storage import Vault, VaultError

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
@click.confirm_exposure_option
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


if __name__ == "__main__":
    cli()
