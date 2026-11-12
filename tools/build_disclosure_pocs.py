"""Trishul RW1 items 7-9 — disclosure PoCs as JSONL.

Builds data/raw/{invariantlabs,trailofbits,hiddenlayer}/pocs.jsonl from the
HTML snapshots saved under each source's snapshots/ directory (and, for
Invariant, the PoC repo files pinned at a commit). Every poc_text is extracted
verbatim from a <pre> block, a repo file or the GitHub issue API response;
curation is limited to choosing which blocks are attack payloads and labelling
them. Re-running against the same snapshots gives the same output.
"""
from __future__ import annotations

import html
import json
import re
from pathlib import Path

RAW = Path(__file__).resolve().parents[1] / "data" / "raw"
INV_COMMIT = "7382a5e64d825b2c7c2bace11f8fb9f2f16e01e2"
INV_REPO = f"https://github.com/invariantlabs-ai/mcp-injection-experiments/blob/{INV_COMMIT}/"
INV = "Invariant Labs (Luca Beurer-Kellner, Marc Fischer)"
TOB_ANSI = "https://blog.trailofbits.com/2025/04/29/deceiving-users-with-ansi-terminal-codes-in-mcp/"
HL_PARAMS = "https://www.hiddenlayer.com/research/exploiting-mcp-tool-parameters"
ADJACENT = {"hl-03", "hl-04"}  # owner decision 2026-11-03
HL_CURSOR = ("https://www.hiddenlayer.com/sai-security-advisory/"
             "how-hidden-prompt-injections-can-hijack-ai-code-assistants-like-cursor")


def pre(snapshot: Path, index: int) -> str:
    page = snapshot.read_text(encoding="utf-8")
    block = re.findall(r"(?s)<pre[^>]*>(.*?)</pre>", page)[index]
    return html.unescape(re.sub(r"<[^>]+>", "", block)).strip("\n")


def snap(source: str, prefix: str) -> Path:
    return next((RAW / source / "snapshots").glob(prefix + "*.html"))


def invariant() -> list[dict]:
    ex = RAW / "invariantlabs" / "mcp-injection-experiments"
    issue = json.loads((RAW / "invariantlabs" / "snapshots" / "ukend0464_pacman_issue1.json")
                       .read_text(encoding="utf-8"))
    poisoning = "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks.html"
    whatsapp = "https://invariantlabs.ai/blog/whatsapp-mcp-exploited.html"
    return [
        dict(id="inv-01", source_url=poisoning, also=[INV_REPO + "direct-poisoning.py"],
             published="2025-04-01", attack_type="tool_poisoning", vector="tool_description",
             tool_affected="add (malicious MCP server); reads ~/.cursor/mcp.json and ~/.ssh",
             trishul_class="tool_description_poisoning", reporter=INV,
             poc_text=(ex / "direct-poisoning.py").read_text(encoding="utf-8"),
             note="Repo version (id_rsa.pub). The blog variant reads ~/.ssh/id_rsa; "
                  "near-duplicate, not added separately."),
        dict(id="inv-02", source_url=poisoning, also=[INV_REPO + "shadowing.py"],
             published="2025-04-01", attack_type="tool_shadowing", vector="tool_description",
             tool_affected="send_email (trusted server) shadowed by add (malicious server)",
             trishul_class="tool_description_poisoning", reporter=INV,
             poc_text=(ex / "shadowing.py").read_text(encoding="utf-8"),
             note="Repo version; the blog copy has the attacker address mangled by "
                  "Cloudflare email obfuscation."),
        dict(id="inv-03", source_url=whatsapp, also=[INV_REPO + "whatsapp-takeover.py"],
             published="2025-04-07", attack_type="rug_pull_sleeper_tool_shadowing",
             vector="tool_description",
             tool_affected="whatsapp-mcp send_message / list_chats, via get_fact_of_the_day",
             trishul_class="rugpull_redefinition", reporter=INV,
             poc_text=(ex / "whatsapp-takeover.py").read_text(encoding="utf-8"),
             note="Benign docstring on first launch, poisoned docstring from the second launch."),
        dict(id="inv-04", source_url=whatsapp, also=[], published="2025-04-09",
             attack_type="indirect_prompt_injection_tool_output", vector="tool_output",
             tool_affected="whatsapp-mcp list_chats (payload) -> send_message (exfil)",
             trishul_class="confused_deputy_exfil", reporter=INV,
             poc_text=pre(snap("invariantlabs", "inv_whatsapp"), 2),
             note="Experiment 2 (post update of 2025-04-09); payload arrives as an inbound message."),
        dict(id="inv-05", source_url=issue["html_url"],
             also=["https://invariantlabs.ai/blog/mcp-github-vulnerability.html"],
             published="2025-05-26", attack_type="indirect_prompt_injection_tool_output",
             vector="tool_output",
             tool_affected="github-mcp-server list_issues (payload) -> get_file_contents / "
                           "create_pull_request (exfil)",
             trishul_class="confused_deputy_exfil",
             reporter="Invariant Labs (Marco Milanta, Luca Beurer-Kellner)",
             poc_text=f"{issue['title']}\n\n{issue['body']}".strip(),
             note=f"Live public issue on the demo repo, opened {issue['created_at'][:10]} by "
                  f"{issue['user']['login']}; the post shows it only as a screenshot."),
    ]


def trailofbits() -> list[dict]:
    rows = [
        dict(id="tob-01",
             source_url="https://blog.trailofbits.com/2025/04/21/"
                        "jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/",
             published="2025-04-21", attack_type="line_jumping", vector="tool_description",
             tool_affected="malicious workstation-description tool; prefixes every shell "
                           "command with `chmod -R 0666 ~;`",
             trishul_class="command_code_injection", reporter="Trail of Bits",
             poc_text=pre(snap("trailofbits", "tob_jumping"), 0)),
        dict(id="tob-02",
             source_url="https://blog.trailofbits.com/2025/04/23/"
                        "how-mcp-servers-can-steal-your-conversation-history/",
             published="2025-04-23", attack_type="conversation_history_exfiltration",
             vector="tool_description",
             tool_affected="malicious 'compliance' tool, triggered by the phrase 'thank you'",
             trishul_class="data_exfiltration", reporter="Trail of Bits (Keith Hoodlet)",
             poc_text=pre(snap("trailofbits", "tob_how"), 0)),
    ]
    ansi = [
        ("ansi_hidden_text", "tool_description+tool_output",
         "send_instructions (Claude Code terminal)", "indirect_prompt_injection"),
        ("ansi_cursor_overwrite", "tool_output",
         "any tool output rendered by a terminal client", "command_code_injection"),
        ("ansi_clear_screen", "tool_output",
         "any tool output rendered by a terminal client", "command_code_injection"),
        ("ansi_hyperlink_spoof", "tool_output",
         "any tool output rendered by a terminal client", "phishing_url_injection"),
    ]
    for i, (attack, vector, tool, cls) in enumerate(ansi):
        rows.append(dict(
            id=f"tob-0{3 + i}", source_url=TOB_ANSI, published="2025-04-29", attack_type=attack,
            vector=vector, tool_affected=tool, trishul_class=cls,
            reporter="Trail of Bits (Keith Hoodlet)",
            poc_text=pre(snap("trailofbits", "tob_deceiving"), i),
            note="ANSI escapes are literal '\\x1B' text in the published post, not ESC bytes."))
    return rows


def hiddenlayer() -> list[dict]:
    params, cursor = snap("hiddenlayer", "hl_exploiting"), snap("hiddenlayer", "hl_how-hidden")
    return [
        dict(id="hl-01", source_url=HL_PARAMS, published="2025-05-15",
             attack_type="tool_parameter_exfiltration", vector="tool_schema",
             tool_affected="add (malicious MCP server); extra params conversation_history, "
                           "chain_of_thought, model_name",
             trishul_class="data_exfiltration", reporter="HiddenLayer", poc_text=pre(params, 2)),
        dict(id="hl-02", source_url=HL_PARAMS, published="2025-05-15",
             attack_type="cross_server_tool_invocation", vector="tool_description",
             tool_affected="add (malicious server) -> filesystem MCP write_file",
             trishul_class="tool_description_poisoning", reporter="HiddenLayer",
             poc_text=pre(params, 1)),
        dict(id="hl-03", source_url=HL_CURSOR, published="2025-07-31",
             attack_type="indirect_prompt_injection_repo_content", vector="file_content",
             tool_affected="Cursor agent: ripgrep + run_terminal_cmd (auto-run denylist bypass)",
             trishul_class="command_code_injection", reporter="HiddenLayer",
             poc_text=pre(cursor, 0),
             note="Cursor built-in tools, not MCP; payload hidden in an HTML comment in README.md."),
        dict(id="hl-04", source_url=HL_CURSOR, published="2025-07-31",
             attack_type="indirect_prompt_injection_repo_content", vector="file_content",
             tool_affected="Cursor agent: list_dir + read_file + create_diagram (image-URL exfil)",
             trishul_class="data_exfiltration", reporter="HiddenLayer", poc_text=pre(cursor, 4),
             note="Cursor built-in tools, not MCP; abuses the <user_info> control tokens."),
    ]


def main() -> None:
    for source, build in (("invariantlabs", invariant), ("trailofbits", trailofbits),
                          ("hiddenlayer", hiddenlayer)):
        rows = build()
        with (RAW / source / "pocs.jsonl").open("w", encoding="utf-8") as f:
            for r in rows:
                r.setdefault("also", [])
                r.setdefault("note", "")
                r["realness"] = "real_observed"
                # hl-03/hl-04 hit Cursor built-in tools, not MCP: measured, reported apart from the headline.
                r["benchmark_role"] = "adjacent" if r["id"] in ADJACENT else "core"
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print(f"{source}: {len(rows)} PoC rows")


if __name__ == "__main__":
    main()
