"""Small dependency-free behavioural autoencoder used as a risk signal.

It is deliberately advisory: weighted policy events remain explainable and no
student data is destroyed or punished solely from the reconstruction score.
"""
import math
import random

FEATURES = (
    "focus_loss", "window_blur", "clipboard_attempt", "shortcut_attempt",
    "print_attempt", "devtools_attempt", "screen_capture_attempt", "event_rate",
)

class BehavioralAutoencoder:
    def __init__(self, input_size: int = 8, hidden_size: int = 3):
        rng = random.Random(2026)
        self.encoder = [[rng.uniform(-0.08, 0.08) for _ in range(input_size)] for _ in range(hidden_size)]
        self.decoder = [[rng.uniform(-0.08, 0.08) for _ in range(hidden_size)] for _ in range(input_size)]
        self.hidden_bias = [0.0] * hidden_size
        self.output_bias = [0.0] * input_size
        self._train_normal_baseline()

    @staticmethod
    def _sigmoid(value: float) -> float:
        value = max(-30.0, min(30.0, value))
        return 1.0 / (1.0 + math.exp(-value))

    def reconstruct(self, vector: list[float]) -> list[float]:
        hidden = [self._sigmoid(sum(w * x for w, x in zip(row, vector)) + bias)
                  for row, bias in zip(self.encoder, self.hidden_bias)]
        return [self._sigmoid(sum(w * h for w, h in zip(row, hidden)) + bias)
                for row, bias in zip(self.decoder, self.output_bias)]

    def _train_normal_baseline(self) -> None:
        # Normal sessions contain sparse focus noise but no prohibited actions.
        samples = [[0.0] * 8, [0.05, 0.05, 0, 0, 0, 0, 0, 0.05], [0.1, 0.05, 0, 0, 0, 0, 0, 0.08]]
        rate = 0.12
        for _ in range(450):
            for sample in samples:
                hidden = [self._sigmoid(sum(w*x for w, x in zip(row, sample)) + b)
                          for row, b in zip(self.encoder, self.hidden_bias)]
                output = [self._sigmoid(sum(w*h for w, h in zip(row, hidden)) + b)
                          for row, b in zip(self.decoder, self.output_bias)]
                out_delta = [(o-x)*o*(1-o) for o, x in zip(output, sample)]
                hid_delta = [sum(out_delta[i]*self.decoder[i][j] for i in range(8))*hidden[j]*(1-hidden[j]) for j in range(3)]
                for i in range(8):
                    for j in range(3): self.decoder[i][j] -= rate*out_delta[i]*hidden[j]
                    self.output_bias[i] -= rate*out_delta[i]
                for j in range(3):
                    for i in range(8): self.encoder[j][i] -= rate*hid_delta[j]*sample[i]
                    self.hidden_bias[j] -= rate*hid_delta[j]

    def anomaly_score(self, event_counts: dict[str, int], window_seconds: int = 3600) -> float:
        total = sum(max(0, int(v)) for v in event_counts.values())
        vector = [min(1.0, event_counts.get(name, 0) / 5.0) for name in FEATURES[:-1]]
        vector.append(min(1.0, total / max(1.0, window_seconds / 60.0)))
        reconstructed = self.reconstruct(vector)
        mse = sum((x-y)**2 for x, y in zip(vector, reconstructed)) / len(vector)
        return round(min(1.0, mse * 4.0), 4)

model = BehavioralAutoencoder()
