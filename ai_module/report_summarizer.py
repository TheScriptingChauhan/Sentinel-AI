"""
report_summarizer.py

Wraps a local Ollama model (default: qwen2.5:3b) behind a clean,
stable interface for summarizing investigation report text.

Talks to Ollama over its local HTTP API (http://localhost:11434) rather
than requiring the `ollama` pip package, so there's one fewer dependency
to manage — just `requests`, which you likely already have.

Usage:
    from report_summarizer import ReportSummarizer

    summarizer = ReportSummarizer()
    result = summarizer.summarize(report_text)
    print(result["summary"])
"""

import logging
import requests

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

DEFAULT_MODEL = "qwen2.5:3b"
DEFAULT_BASE_URL = "http://localhost:11434"


class ReportSummarizer:
    """
    Thin, stable wrapper around a local Ollama model for summarizing
    investigation reports.

    Design goals:
    - .summarize() is the only method other team members should need.
    - Never raises requests/Ollama-specific exceptions outward — wraps
      them so callers get a consistent error type.
    - Fails fast with a clear message if Ollama isn't running, rather
      than a cryptic connection error.
    """

    def __init__(self, model: str = DEFAULT_MODEL, base_url: str = DEFAULT_BASE_URL,
                 timeout: int = 120):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._check_connection()

    def _check_connection(self):
        """Verify Ollama is reachable and the target model is pulled."""
        try:
            resp = requests.get(f"{self.base_url}/api/tags", timeout=5)
            resp.raise_for_status()
        except requests.exceptions.ConnectionError as e:
            raise RuntimeError(
                f"Could not reach Ollama at {self.base_url}. "
                f"Is Ollama running? Try: ollama serve (or just 'ollama run "
                f"{self.model}' once, which starts the server too)."
            ) from e
        except requests.exceptions.RequestException as e:
            raise RuntimeError(f"Error checking Ollama status: {e}") from e

        available_models = [m["name"] for m in resp.json().get("models", [])]
        # Ollama model names sometimes include a tag suffix like ":latest" —
        # do a loose prefix check rather than requiring an exact match.
        if not any(m.startswith(self.model.split(":")[0]) for m in available_models):
            logger.warning(
                f"Model '{self.model}' not found in Ollama's pulled models "
                f"({available_models}). Run: ollama pull {self.model}"
            )
        else:
            logger.info(f"Ollama reachable. Using model '{self.model}'.")

    def summarize(self, report_text: str, max_words: int = 100) -> dict:
        """
        Summarizes a piece of investigation report text.

        Args:
            report_text: The raw report paragraph(s) to summarize.
            max_words: Rough target length for the summary (the model is
                instructed to aim for this, not hard-enforced).

        Returns:
            dict with keys: summary, input_length_chars, model
        """
        if not report_text or not report_text.strip():
            raise ValueError("report_text must be a non-empty string")

        prompt = (
            "You are assisting a cybercrime investigation team. Summarize "
            "the following investigation report text in clear, factual, "
            "neutral language. Focus on: what happened, who/what was "
            f"involved, and any key evidence or findings. Keep it under "
            f"{max_words} words. Do not add speculation beyond what's "
            "stated in the text.\n\n"
            f"REPORT TEXT:\n{report_text}\n\nSUMMARY:"
        )

        try:
            resp = requests.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {"temperature": 0.3},  # lower temp for factual consistency
                },
                timeout=self.timeout,
            )
            resp.raise_for_status()
            data = resp.json()
        except requests.exceptions.Timeout as e:
            raise RuntimeError(
                f"Ollama request timed out after {self.timeout}s. "
                f"The model may be slow on this hardware, or the input too long."
            ) from e
        except requests.exceptions.RequestException as e:
            raise RuntimeError(f"Ollama request failed: {e}") from e

        summary_text = data.get("response", "").strip()
        if not summary_text:
            raise RuntimeError("Ollama returned an empty response")

        return {
            "summary": summary_text,
            "input_length_chars": len(report_text),
            "model": self.model,
        }

    def summarize_batch(self, report_texts: list, max_words: int = 100) -> list:
        """
        Summarizes multiple reports. Ollama's HTTP API doesn't batch
        natively, so this just loops — fine for now, revisit if volume
        becomes a bottleneck.
        """
        return [self.summarize(text, max_words=max_words) for text in report_texts]


if __name__ == "__main__":
    summarizer = ReportSummarizer()
    sample = (
        "On 2026-07-25, the victim Hardik received a message from an "
        "unidentified sender requesting an OTP under the pretense of "
        "urgent account verification. Shortly after, unauthorized login "
        "attempts were logged from IP 192.168.1.15, followed by a "
        "phishing attempt from 103.45.67.89 traced to the United States. "
        "A related email from fake@sbi-bank.com impersonating SBI Bank "
        "was also received, directing the victim to a fraudulent link."
    )
    print(summarizer.summarize(sample)["summary"])
