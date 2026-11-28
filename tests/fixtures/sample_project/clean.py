"""Clean sample module — nothing for AgentSeeker to fix here."""


def add(a, b):
    return a + b


def greet(name):
    if not isinstance(name, str) or not name:
        raise ValueError("name must be a non-empty string")
    return f"Hello {name}"
