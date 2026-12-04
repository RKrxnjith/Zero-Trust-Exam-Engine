import hashlib
import random
import re
import unicodedata
from typing import List, Dict, Any

class FairExamFormGenerator:
    @staticmethod
    def question_identity(question: Dict[str, Any]) -> str:
        """Return a normalized prompt key for duplicate-question protection."""
        text = str(question.get('text') or question.get('question_text') or '')
        text = unicodedata.normalize('NFKC', text).lower()
        # Do not allow zero-width forensic marks to disguise duplicate content.
        text = re.sub(r'[\u200b-\u200f\ufeff]', '', text)
        return re.sub(r'\W+', '', text, flags=re.UNICODE)

    @staticmethod
    def generate_deterministic_paper(questions: List[Dict[str, Any]], student_uuid: str, target_count: int = 10) -> List[Dict[str, Any]]:
        if not questions:
            return []

        # A paper must never contain the same vault question twice.  This also
        # protects existing installations that may have legacy duplicate links
        # in Exam_Questions.
        unique_questions = {}
        for question in questions:
            question_id = question.get('id')
            content_key = FairExamFormGenerator.question_identity(question)
            # Different vault IDs can still be the same prompt.
            identity = f"content:{content_key}" if content_key else f"id:{question_id}"
            if question_id is not None and identity not in unique_questions:
                unique_questions[identity] = question
        questions = list(unique_questions.values())
        if not questions:
            return []
            
        target_count = min(target_count, len(questions))
        
        # Group by topic to ensure distribution
        topics = {}
        for q in questions:
            topic = q.get('topic', 'general')
            if topic not in topics:
                topics[topic] = []
            topics[topic].append(q)
            
        # Deterministic sort
        for topic in topics:
            topics[topic] = sorted(topics[topic], key=lambda x: str(x.get('id', 0)))
            
        seed = int(hashlib.md5(student_uuid.encode()).hexdigest(), 16)
        rng = random.Random(seed)
        
        selected = []
        selected_ids = set()
        topic_keys = sorted(list(topics.keys()))
        
        if not topic_keys:
            return []
            
        idx = 0
        while len(selected) < target_count:
            current_topic = topic_keys[idx % len(topic_keys)]
            available = topics[current_topic]
            
            if available:
                q_idx = rng.randrange(len(available))
                candidate = available.pop(q_idx)
                # Defence in depth in case callers supply malformed rows.
                if candidate.get('id') not in selected_ids:
                    selected.append(candidate)
                    selected_ids.add(candidate.get('id'))
                
            idx += 1
            if all(len(t) == 0 for t in topics.values()):
                break
                
        rng.shuffle(selected)
        return selected
