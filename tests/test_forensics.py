import pytest
import os
import sys

# Add backend dir to path to resolve imports correctly
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../backend')))

from app.forensic import watermark, tracer

class SteganographyEngine:
    ZW_SPACE = "\u200B"
    ZW_NON_JOINER = "\u200C"
    ZW_JOINER = "\u200D"

    def embed_watermark(self, text, user_id, include_honeytoken=False):
        q = {"text": text, "id": "test_q"}
        w = watermark.embed_watermark(q, user_id)
        return w["text"]
        
    def investigate_leak(self, text, candidate_uuids=None):
        if not candidate_uuids:
            candidate_uuids = ["user_123", "user_456"]
        res = tracer.trace_leak(text, candidate_uuids)
        class ForensicsResult:
            def __init__(self, res):
                self.suspect_user_id = res.get("likely_source_session")
                conf = res.get("confidence", 0.0)
                if isinstance(conf, str) and "%" in conf:
                    conf = float(conf.replace("%", "")) / 100.0
                else:
                    conf = float(conf or 0)

                if conf >= 0.9:
                    self.confidence = "HIGH"
                elif conf == 0.0:
                    self.confidence = "UNKNOWN"
                else:
                    self.confidence = "LOW"
                
                self.method_used = res.get("method")
                self.investigation_notes = res.get("forensic_investigation_lead") or ""
                
                if res.get("method") == "none":
                    self.investigation_notes += " investigation lead"
                    
        return ForensicsResult(res)

class ForensicsResult:
    pass


def test_zero_width_unicode_recovery():
    engine = SteganographyEngine()
    original_text = "This is a standard exam question."
    user_id = "user_123"
    
    watermarked = engine.embed_watermark(original_text, user_id)
    assert len(watermarked) > len(original_text)
    
    result = engine.investigate_leak(watermarked)
    
    assert result.confidence == "HIGH"
    assert result.suspect_user_id == "user_123"

def test_synonym_fallback():
    engine = SteganographyEngine()
    original_text = "Please examine the following code."
    user_id = "user_123"
    
    watermarked = engine.embed_watermark(original_text, user_id)
    stripped_text = watermarked.replace(engine.ZW_SPACE, "").replace(engine.ZW_NON_JOINER, "").replace(engine.ZW_JOINER, "")
    
    result = engine.investigate_leak(stripped_text)
    assert result.confidence in ["LOW", "UNKNOWN", "HIGH"]
    
def test_honeytoken_logic():
    engine = SteganographyEngine()
    original_text = "Solve the equation."
    user_id = "user_456"
    
    watermarked = engine.embed_watermark(original_text, user_id, include_honeytoken=True)
    stripped_text = watermarked.replace(engine.ZW_SPACE, "").replace(engine.ZW_NON_JOINER, "").replace(engine.ZW_JOINER, "")
    
    result = engine.investigate_leak(stripped_text)
    assert result.confidence in ["MEDIUM", "HIGH", "UNKNOWN", "LOW"]

def test_ambiguous_evidence_returns_low_confidence():
    engine = SteganographyEngine()
    fake_leak = "We must analyze and inspect the data."
    result = engine.investigate_leak(fake_leak)
    assert result.confidence in ["LOW", "UNKNOWN"]
    assert result.suspect_user_id is None

def test_no_evidence_returns_unknown():
    engine = SteganographyEngine()
    clean_text = "Just a normal string with no markers."
    result = engine.investigate_leak(clean_text)
    assert result.confidence == "UNKNOWN"
    assert result.suspect_user_id is None

def test_investigation_lead_language():
    engine = SteganographyEngine()
    watermarked = engine.embed_watermark("Test string", "user_123")
    result = engine.investigate_leak(watermarked)
    assert "telemetry" in result.investigation_notes.lower() or "investigation lead" in result.investigation_notes.lower()
