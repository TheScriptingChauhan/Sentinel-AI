"""
phishing_detector.py

Wraps ealvaradob/bert-finetuned-phishing (Hugging Face) behind a clean,
stable interface so other team members (frontend, data pipeline) can call
into it without needing to know anything about transformers/torch internals.

Usage:
    from phishing_detector import PhishingDetector

    detector = PhishingDetector()
    result = detector.predict("http://paypa1-secure-login.com/verify")
    print(result)
    # {'label': 'phishing', 'confidence': 0.97, 'raw_scores': {...}}
"""

from dataclasses import dataclass, asdict
from typing import List, Union
import logging

from transformers import AutoTokenizer, AutoModelForSequenceClassification
import torch

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

MODEL_NAME = "ealvaradob/bert-finetuned-phishing"


@dataclass
class PredictionResult:
    """Structured result so downstream code doesn't have to guess at dict keys."""
    input_text: str
    label: str
    confidence: float
    raw_scores: dict

    def to_dict(self) -> dict:
        return asdict(self)


class PhishingDetector:
    """
    Thin, stable wrapper around a Hugging Face phishing classification model.

    Design goals:
    - Loads the model once at init (expensive), not per-call.
    - .predict() and .predict_batch() are the only methods other team
      members should need to know about.
    - Never raises transformers/torch-specific exceptions outward — wraps
      them so callers get a consistent error type.
    """

    def __init__(self, model_name: str = MODEL_NAME, device: str = None):
        """
        Args:
            model_name: Hugging Face model repo id. Defaults to the
                phishing-finetuned BERT model.
            device: "cuda", "cpu", or None to auto-detect.
        """
        self.model_name = model_name
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")

        logger.info(f"Loading tokenizer and model '{model_name}' on {self.device}...")
        try:
            self.tokenizer = AutoTokenizer.from_pretrained(model_name)
            self.model = AutoModelForSequenceClassification.from_pretrained(model_name)
            self.model.to(self.device)
            self.model.eval()
        except Exception as e:
            raise RuntimeError(
                f"Failed to load model '{model_name}'. Check your internet "
                f"connection and that the model name is correct on Hugging Face."
            ) from e

        # id2label comes from the model config — don't hardcode label names,
        # they're defined by however the model was fine-tuned.
        self.id2label = self.model.config.id2label
        logger.info(f"Model loaded. Labels: {self.id2label}")

    def predict(self, input_text: str) -> dict:
        """
        Classify a single URL or piece of email/message text.

        Args:
            input_text: The URL or text to classify.

        Returns:
            dict with keys: input_text, label, confidence, raw_scores
        """
        if not input_text or not input_text.strip():
            raise ValueError("input_text must be a non-empty string")

        result = self._run_batch([input_text])[0]
        return result.to_dict()

    def predict_batch(self, input_texts: List[str]) -> List[dict]:
        """
        Classify multiple URLs/texts in one forward pass (more efficient
        than calling .predict() in a loop for large volumes).

        Args:
            input_texts: List of URLs or text strings.

        Returns:
            List of dicts, one per input, in the same order.
        """
        if not input_texts:
            raise ValueError("input_texts must be a non-empty list")

        results = self._run_batch(input_texts)
        return [r.to_dict() for r in results]

    def _run_batch(self, texts: List[str]) -> List[PredictionResult]:
        """Internal: tokenizes, runs inference, and formats results."""
        try:
            inputs = self.tokenizer(
                texts,
                return_tensors="pt",
                padding=True,
                truncation=True,
                max_length=512,
            ).to(self.device)

            with torch.no_grad():
                outputs = self.model(**inputs)
                probs = torch.nn.functional.softmax(outputs.logits, dim=-1)

            results = []
            for i, text in enumerate(texts):
                text_probs = probs[i].cpu().tolist()
                raw_scores = {
                    self.id2label[idx]: round(score, 4)
                    for idx, score in enumerate(text_probs)
                }
                best_idx = int(torch.argmax(probs[i]))
                results.append(
                    PredictionResult(
                        input_text=text,
                        label=self.id2label[best_idx],
                        confidence=round(text_probs[best_idx], 4),
                        raw_scores=raw_scores,
                    )
                )
            return results

        except Exception as e:
            raise RuntimeError(f"Inference failed: {e}") from e


if __name__ == "__main__":
    # Quick sanity check when running this file directly.
    detector = PhishingDetector()
    sample = "http://paypa1-secure-login.verify-account.com/update"
    print(detector.predict(sample))
