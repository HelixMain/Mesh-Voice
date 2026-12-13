#!/usr/bin/env python3
"""Documented local agent command for mesh-voice (no hosted LLM).

Contract (same for any --agent-cmd): read the transcript on stdin,
print one reply on stdout. This built-in responder handles a few
deterministic intents and echoes everything else, so --speech works
end-to-end locally. Replace it with --agent-cmd "<your agent command>"
to wire a real local brain.

    ./venv/bin/python mesh_voice.py ... --speech \
        --agent-cmd "./venv/bin/python local_agent.py"
"""

import sys
from datetime import datetime


def reply(text: str) -> str:
    t = (text or "").strip()
    low = t.lower().rstrip(".!")
    if not t:
        return "I did not catch that. Please say again, or say help."
    if "your name" in low:
        return "I am Mesh Voice, the local voice bot on this host."
    if low in ("help", "what can you do") or "what can you do" in low:
        return ("I can take a message and say it back. Try asking me the "
                "time, my name, or just talk to me.")
    if "time" in low:
        return "The time is " + datetime.now().strftime("%H:%M") + "."
    if "date" in low or "today" in low:
        return "Today is " + datetime.now().strftime("%A, %d %B %Y") + "."
    if low.startswith(("hello", "hi", "hey")):
        return "Hello! I can hear you. Ask me the time, or say help."
    return f"You said: {t}"


def main():
    print(reply(sys.stdin.read()))


if __name__ == "__main__":
    main()
