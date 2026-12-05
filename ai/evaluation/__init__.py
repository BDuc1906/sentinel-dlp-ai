"""ai.evaluation: Bộ Evaluation Harness kiểm thử chất lượng, an toàn và quyền riêng tư của Local AI Agent."""

__all__ = ["AIEvaluationRunner"]


def __getattr__(name: str):
    if name == "AIEvaluationRunner":
        from .evaluator import AIEvaluationRunner
        return AIEvaluationRunner
    raise AttributeError(name)
