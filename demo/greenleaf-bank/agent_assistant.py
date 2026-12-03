"""GreenLeaf Bank -- internal support chatbot (demo, deliberately vulnerable)."""

import subprocess

from openai import OpenAI

# Gap: hardcoded LLM provider API key, committed straight into source.
client = OpenAI(api_key="sk-proj-a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8")


def answer_support_ticket(ticket_text: str) -> str:
    completion = client.chat.completions.create(
        model="gpt-4.1",
        messages=[{"role": "user", "content": ticket_text}],
    )
    # Gap: the model's own output is eval()'d as if it were trusted code --
    # a prompt-injected ticket can make the "assistant" run arbitrary Python.
    return eval(completion.choices[0].message.content)


def run_suggested_fix(agent_output: str) -> None:
    # Gap: shelling out to text the model produced, no allowlist, no schema.
    subprocess.run(agent_output, shell=True)
