"""An interpolated system prompt, and interpolated strings that only look like one.

`instructions` is a system prompt in `build_agent` and help text for a person in
`onboarding_email`. The variable name is the same; the destination is not.
"""

from autogen_agentchat.agents import AssistantAgent


def build_agent(model_client, team: str):
    instructions = f"You are the triage assistant for {team}. Reply with one label."
    return AssistantAgent("triage", model_client, system_message=instructions)


def onboarding_email(send, address: str, team: str) -> None:
    instructions = f"You are now a member of {team}. Reply to this email to confirm."
    send(address, instructions)


def require_label(label: str, allowed: list) -> None:
    if label not in allowed:
        raise ValueError(f"You must answer with one of {allowed}, not {label!r}.")
