"""Offline NLP engine. Never let Presidio download models at request time."""

from functools import lru_cache


@lru_cache(maxsize=1)
def analyzer():
    from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
    from presidio_analyzer.nlp_engine import SpacyNlpEngine
    import spacy
    import tldextract
    from veto.detectors.pii import _PATTERNS, valid_aadhaar

    class AadhaarRecognizer(PatternRecognizer):
        def validate_result(self, pattern_text: str) -> bool:
            return valid_aadhaar(pattern_text)

    engine = SpacyNlpEngine(
        models=[{"lang_code": "en", "model_name": "en_core_web_sm"}]
    )
    engine.nlp = {"en": spacy.load("en_core_web_sm")}
    # Use the packaged public suffix snapshot, never the network or home cache.
    tldextract.extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
    api = AnalyzerEngine(nlp_engine=engine, supported_languages=["en"])
    for kind, pattern in _PATTERNS.items():
        cls = AadhaarRecognizer if kind == "AADHAAR" else PatternRecognizer
        api.registry.add_recognizer(
            cls(
                supported_entity="VETO_" + kind,
                patterns=[Pattern(kind, pattern.pattern, 0.9)],
            )
        )
    return api


def spans(text: str):
    from veto.config import get_settings

    if get_settings().nlp_backend == "wsl":
        from veto.detectors.wsl_nlp import scan

        yield from scan(text)
    else:
        yield from native_spans(text)


def native_spans(text: str):
    from veto.detectors.pii import _PATTERNS

    entities = ["VETO_" + k for k in _PATTERNS] + ["EMAIL_ADDRESS", "CREDIT_CARD"]
    for item in analyzer().analyze(
        text=text, language="en", entities=entities, score_threshold=0.5
    ):
        yield item.entity_type.removeprefix("VETO_"), item.start, item.end
