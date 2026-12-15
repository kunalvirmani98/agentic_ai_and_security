"""Chapter 1, Topic 2: the model is stateless; the harness re-sends everything.

Needs a real model: ANTHROPIC_API_KEY and REVIEW_MODEL in .env. Makes 4
small model calls.
Run: python -m demos.ch1.d02_stateless

Watch for: input tokens grow on every turn, because each call carries the
whole conversation so far. Then turn 3 is sent alone, without the history,
and the model has no idea what ticket number it was given.
"""

from demos.ch1.common import banner, table
from reviewer import llm

TURNS = [
    "We are reviewing commit da120ac. The tracking ticket is SEC-4471. Reply only: Noted.",
    "In one short sentence: why is building SQL with an f-string risky?",
    "What tracking ticket did I give you at the start? Reply with the ticket only.",
]


def ask(messages: list[dict]):
    response = llm.get_client().messages.create(
        model=llm.model("review"), max_tokens=2000, messages=messages)
    text = " ".join(b.text for b in response.content if b.type == "text").strip()
    return response, text


def shown(text: str, limit: int | None = 60) -> str:
    """A reply in quotes, so an empty or blank reply is visible; cut to `limit` characters."""
    if not text:
        return "(empty reply)"
    return f'"{text if limit is None else text[:limit]}"'


def main() -> None:
    llm.require_api_key()
    messages: list[dict] = []
    rows = []
    for n, turn in enumerate(TURNS, 1):
        messages.append({"role": "user", "content": turn})
        response, text = ask(messages)
        # The harness, not the model, keeps the conversation: append and re-send.
        messages.append({"role": "assistant", "content": response.content})
        rows.append([n, len(messages) - 1, response.usage.input_tokens, shown(text)])

    banner("Topic 2: with history re-sent by the harness")
    table(["turn", "messages sent", "input tokens", "reply"], rows)

    response, text = ask([{"role": "user", "content": TURNS[2]}])
    banner("Topic 2: turn 3 again, WITHOUT the history")
    table(["turn", "messages sent", "input tokens", "reply"],
          [["3 (alone)", 1, response.usage.input_tokens, shown(text)]])
    print(f"\n  Full reply: {shown(text, limit=None)}")
    print("\n  Same model, same question. The only difference is what the harness sent.")


if __name__ == "__main__":
    main()
