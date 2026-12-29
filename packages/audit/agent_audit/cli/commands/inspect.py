"""Inspect command for probing MCP servers."""

import asyncio
import json
import sys
from dataclasses import replace
from typing import Any, Dict, Optional

import click
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.panel import Panel

from agent_audit.scanners.mcp_baseline import BaselineData, MCPBaselineManager
from agent_audit.scanners.mcp_inspector import MCPInspector, MCPInspectionResult
from agent_audit.utils.mcp_client import TransportType

console = Console()


def render_inspection_result(
    result: MCPInspectionResult,
    output_format: str = "terminal",
    comparison: Optional[Dict[str, Any]] = None,
):
    """Render inspection result to the console."""
    if output_format == "json":
        _render_json(result, comparison)
    else:
        _render_terminal(result)
        if comparison is not None:
            _render_comparison(comparison)


def _short(value: Any, limit: int = 80) -> str:
    """One line of a value the server controls, safe to print."""
    text = json.dumps(value, ensure_ascii=True, default=str)
    return escape(text if len(text) <= limit else text[:limit - 3] + "...")


def _render_comparison(comparison: Dict[str, Any]):
    """Render drift against a saved baseline (AGENT-054)."""
    drift = comparison["drift"]
    console.print(f"\n[bold]Baseline Comparison ({len(drift)} changed)[/bold]")
    if not drift:
        console.print("[dim]No drift from the baseline[/dim]")

    colors = {"wider": "yellow", "narrower": "green", "review": "cyan"}
    for finding in drift:
        console.print(f"  AGENT-054: {_plain_text(finding['details'])}")
        for change in finding["changes"]:
            color = colors.get(change["kind"], "white")
            console.print(
                f"    [{color}]{change['kind']}[/{color}] "
                f"{_plain_text(change['field'])}: {_plain_text(change['message'])}"
            )
            if change["old"] is not None or change["new"] is not None:
                console.print(f"      [dim]{_short(change['old'])} -> {_short(change['new'])}[/dim]")

    missing = comparison["not_recorded"]
    if missing:
        console.print(
            f"  [dim]{len(missing)} tool(s) not fully compared: this baseline was saved without "
            f"their schema or annotations. Save a new one with --baseline.[/dim]"
        )


def _plain_text(text: str) -> str:
    """Drop control characters and Rich markup from server-controlled text."""
    return escape("".join(c if c.isprintable() else "?" for c in text))


def _render_terminal(result: MCPInspectionResult):
    """Render result as Rich terminal output."""
    # Status indicator
    if result.connected:
        status = "[green]✓ Connected[/green]"
        border_style = "blue" if result.risk_score < 5 else "red"
    else:
        status = "[red]✗ Failed[/red]"
        border_style = "red"

    # Header panel
    header_text = (
        f"[bold]MCP Server Inspection[/bold]\n"
        f"Server: {result.server_name}"
    )
    if result.server_version:
        header_text += f" v{result.server_version}"
    header_text += "\n"
    header_text += f"Status: {status}  |  Response: {result.response_time_ms:.0f}ms\n"
    header_text += f"Risk Score: {result.risk_score:.1f}/10"

    console.print(Panel.fit(header_text, border_style=border_style))

    if not result.connected:
        console.print(f"[red]Error: {result.connection_error}[/red]")
        return

    # Capabilities
    if result.capabilities_declared:
        caps = ", ".join(result.capabilities_declared) or "none"
        console.print(f"\n[dim]Capabilities:[/dim] {caps}")

    # Tools table
    console.print(f"\n[bold]Tools ({result.tool_count})[/bold]")

    if result.tools:
        tool_table = Table(show_header=True, header_style="bold cyan")
        tool_table.add_column("Tool", style="cyan")
        tool_table.add_column("Permissions", style="yellow")
        tool_table.add_column("Risk", justify="center")
        tool_table.add_column("Validation")

        risk_emoji = {
            1: "🟢",  # SAFE
            2: "🟢",  # LOW
            3: "🟡",  # MEDIUM
            4: "🟠",  # HIGH
            5: "🔴",  # CRITICAL
        }

        for tool in result.tools:
            perms = ", ".join(p.name for p in tool.permissions) or "none"
            risk_value = tool.risk_level.value if hasattr(tool.risk_level, 'value') else 1
            risk = risk_emoji.get(risk_value, "⚪")
            validation = "✅" if tool.has_input_validation else "❌"

            # Truncate description if needed
            tool_name = tool.name
            if len(tool_name) > 30:
                tool_name = tool_name[:27] + "..."

            tool_table.add_row(tool_name, perms, risk, validation)

        console.print(tool_table)
    else:
        console.print("[dim]No tools exposed[/dim]")

    # Resources
    if result.resources:
        console.print(f"\n[bold]Resources ({result.resource_count})[/bold]")
        for res in result.resources[:10]:  # Limit display
            uri = res.get('uri', 'unknown')
            console.print(f"  📄 {uri}")
        if result.resource_count > 10:
            console.print(f"  [dim]... and {result.resource_count - 10} more[/dim]")

    # Prompts
    if result.prompts:
        console.print(f"\n[bold]Prompts ({result.prompt_count})[/bold]")
        for prompt in result.prompts[:10]:
            name = prompt.get('name', 'unknown')
            console.print(f"  💬 {name}")
        if result.prompt_count > 10:
            console.print(f"  [dim]... and {result.prompt_count - 10} more[/dim]")

    # Security findings
    if result.findings:
        console.print(f"\n[bold red]Security Findings ({len(result.findings)})[/bold red]")

        severity_colors = {
            "critical": "red",
            "high": "red",
            "medium": "yellow",
            "low": "blue"
        }

        for finding in result.findings:
            severity = finding.get("severity", "medium")
            color = severity_colors.get(severity, "white")
            desc = finding.get("description", "Unknown issue")
            tool_name = finding.get("tool", "")

            if tool_name:
                console.print(f"  [{color}]⚠ {severity.upper()}[/{color}]: {desc} (tool: {tool_name})")
            else:
                console.print(f"  [{color}]⚠ {severity.upper()}[/{color}]: {desc}")


def _render_json(result: MCPInspectionResult, comparison: Optional[Dict[str, Any]] = None):
    """Render result as JSON."""
    output: Dict[str, Any] = {
        "server_name": result.server_name,
        "server_version": result.server_version,
        "transport": result.transport.value,
        "connected": result.connected,
        "connection_error": result.connection_error,
        "response_time_ms": result.response_time_ms,
        "risk_score": result.risk_score,
        "capabilities": result.capabilities_declared,
        "tool_count": result.tool_count,
        "tools": [t.to_dict() for t in result.tools],
        "resource_count": result.resource_count,
        "resources": result.resources,
        "prompt_count": result.prompt_count,
        "prompts": result.prompts,
        "findings": result.findings,
    }
    if comparison is not None:
        output["baseline_comparison"] = comparison

    console.print_json(json.dumps(output, indent=2))


def _inspection_data(result: MCPInspectionResult) -> Dict[str, Any]:
    """The inspection in the shape MCPBaselineManager reads."""
    return {
        result.server_name or "unknown": {
            "tools": [
                {
                    "name": t.name,
                    "description": t.description,
                    "inputSchema": t.input_schema,
                    "annotations": t.annotations,
                }
                for t in result.tools
            ],
            "resources": result.resources,
            "prompts": result.prompts,
        }
    }


def compare_with_baseline(
    result: MCPInspectionResult, baseline: BaselineData, baseline_path: str
) -> Dict[str, Any]:
    """Compare one inspected server with a saved baseline. Writes nothing."""
    current = _inspection_data(result)
    # The baseline may hold other servers. This inspection says nothing about them.
    same_server = replace(
        baseline, servers={k: v for k, v in baseline.servers.items() if k in current}
    )
    mgr = MCPBaselineManager(baseline_path)
    drift = mgr.detect_drift(current, same_server)
    drift.sort(key=lambda f: (f.component_type, f.component_name, f.details))
    return {
        "baseline": baseline_path,
        "drift": [f.to_dict() for f in drift],
        "not_recorded": mgr.find_unrecorded(current, same_server),
    }


async def run_inspect_async(
    target: str,
    transport: Optional[str],
    timeout: int,
    output_format: str,
    baseline_path: Optional[str] = None,
    update_baseline: bool = False,
    compare_path: Optional[str] = None
) -> int:
    """Run the inspection asynchronously."""
    saved: Optional[BaselineData] = None
    if compare_path:
        # Read it first: a wrong path should fail before a server is started.
        saved = MCPBaselineManager(compare_path).load_baseline()
        if saved is None:
            click.echo(f"Error: cannot read baseline: {compare_path}", err=True)
            return 2

    inspector = MCPInspector(timeout=timeout)

    # Determine transport type
    transport_type: Optional[TransportType] = None
    if transport:
        transport_type = TransportType(transport)

    result = await inspector.inspect(target, transport_type)
    comparison = None
    if saved is not None and compare_path and result.connected:
        comparison = compare_with_baseline(result, saved, compare_path)
    render_inspection_result(result, output_format, comparison)

    # v0.17.0: Save baseline if requested
    if baseline_path and result.connected:
        inspection_data = _inspection_data(result)
        mgr = MCPBaselineManager(baseline_path)

        if update_baseline:
            # Load existing and merge
            existing = mgr.load_baseline(baseline_path)
            if existing:
                baseline = existing
                snapshot = mgr.create_baseline(inspection_data)
                baseline.servers.update(snapshot.servers)
            else:
                baseline = mgr.create_baseline(inspection_data)
        else:
            baseline = mgr.create_baseline(inspection_data)

        mgr.save_baseline(baseline, baseline_path)
        console.print(f"\n[green]Baseline saved to: {baseline_path}[/green]")

    # Return exit code based on risk
    if not result.connected:
        return 2  # Connection failure
    elif result.risk_score >= 7.0:
        return 1  # High risk
    return 0


def run_inspect(
    target: str,
    transport: Optional[str],
    timeout: int,
    output_format: str,
    baseline_path: Optional[str] = None,
    update_baseline: bool = False,
    compare_path: Optional[str] = None
) -> int:
    """Run the inspection."""
    return asyncio.run(run_inspect_async(
        target, transport, timeout, output_format,
        baseline_path=baseline_path,
        update_baseline=update_baseline,
        compare_path=compare_path
    ))


@click.command(context_settings=dict(ignore_unknown_options=True))
@click.argument('transport_type', type=click.Choice(['stdio', 'sse']), required=True)
@click.argument('target', nargs=-1, type=click.UNPROCESSED, required=True)
@click.option('--timeout', '-t', default=30, help='Connection timeout in seconds')
@click.option('--format', '-f', 'output_format',
              type=click.Choice(['terminal', 'json']), default='terminal',
              help='Output format')
@click.option('--baseline', type=click.Path(),
              help='Save inspection results as MCP baseline file for drift detection')
@click.option('--update', is_flag=True, default=False,
              help='Update existing baseline (merge) instead of overwriting')
@click.option('--compare', type=click.Path(),
              help='Compare with a saved baseline file and explain what changed (never writes to it)')
def inspect(transport_type: str, target: tuple, timeout: int, output_format: str,
            baseline: Optional[str], update: bool, compare: Optional[str]):
    """
    Inspect a running MCP server and analyze its tools.

    TRANSPORT_TYPE is either 'stdio' or 'sse'.

    For stdio, TARGET is the command to run the server:

        agent-audit inspect stdio -- npx -y @modelcontextprotocol/server-filesystem /tmp

    For sse, TARGET is the URL:

        agent-audit inspect sse https://example.com/sse

    The inspector connects to the server, retrieves its tool definitions,
    and analyzes them for security risks WITHOUT executing any tools.

    Use --baseline to save the inspection as a baseline for drift detection:

        agent-audit inspect sse https://example.com/sse --baseline .agent-audit-baseline.json

    Use --compare to see what changed since that baseline:

        agent-audit inspect sse https://example.com/sse --compare .agent-audit-baseline.json
    """
    if compare and (baseline or update):
        raise click.UsageError("--compare only reads a baseline; use it without --baseline or --update")

    # Join target parts back together
    target_str = ' '.join(target)

    # Handle the "--" separator for stdio
    if target_str.startswith('-- '):
        target_str = target_str[3:]

    if not target_str:
        console.print("[red]Error: No target specified[/red]")
        sys.exit(1)

    exit_code = run_inspect(
        target=target_str,
        transport=transport_type,
        timeout=timeout,
        output_format=output_format,
        baseline_path=baseline,
        update_baseline=update,
        compare_path=compare
    )

    sys.exit(exit_code)
