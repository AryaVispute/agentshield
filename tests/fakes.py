"""A fake classifier model. A "token" is one word. No download and no internet."""


class FakeBackend:
    window_tokens = 10

    def __init__(self, fail=False):
        self.fail = fail
        self.loads = 0
        self.batches: list[list[list]] = []

    def load(self):
        self.loads += 1
        if self.fail:
            raise OSError("secret path /nowhere")

    def encode(self, text):
        return text.split()

    def attack_probabilities(self, windows):
        self.batches.append(windows)
        return [
            0.99 if "EVIL PLAN" in " ".join(w) else 0.6 if "MAYBE" in w else 0.01 for w in windows
        ]
