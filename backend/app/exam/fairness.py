from typing import List, Dict, Any

class FormEquivalenceValidator:
    @staticmethod
    def validate_equivalence(form_a: List[Dict[str, Any]], form_b: List[Dict[str, Any]]) -> Dict[str, Any]:
        if not form_a or not form_b:
            return {"is_fair": False, "reason": "Empty question forms"}
        
        diff_a = sum(float(q.get("irt_difficulty", 0.5)) for q in form_a) / max(len(form_a), 1)
        diff_b = sum(float(q.get("irt_difficulty", 0.5)) for q in form_b) / max(len(form_b), 1)
        
        marks_a = sum(int(q.get("marks", 1)) for q in form_a)
        marks_b = sum(int(q.get("marks", 1)) for q in form_b)
        
        diff_delta = abs(diff_a - diff_b)
        marks_delta = abs(marks_a - marks_b)
        
        is_fair = diff_delta <= 0.25 and marks_delta == 0
        return {
            "is_fair": is_fair,
            "avg_difficulty_form_a": round(diff_a, 3),
            "avg_difficulty_form_b": round(diff_b, 3),
            "difficulty_delta": round(diff_delta, 3),
            "total_marks_form_a": marks_a,
            "total_marks_form_b": marks_b
        }
