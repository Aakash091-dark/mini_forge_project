from typing import Any


class PolicyEngine:
    def __init__(self, config: dict[str, Any]):
        self.default = config.get("default", "deny")
        self.rules = config.get("rules", [])
        self.queues = config.get("work_queues", {})

    def authorize(
        self, tool: str, context: dict[str, Any], args: dict[str, Any]
    ) -> tuple[bool, list[str], str]:
        for rule in self.rules:
            if rule.get("tool") != tool:
                continue
            if rule.get("effect") != "allow":
                return False, [], "explicit_deny"
            conditions = rule.get("when", {})
            category = conditions.get("category")
            if category and context.get("category") != category:
                return False, [], "condition_category_mismatch"
            maximum = conditions.get("billed_amount_max")
            if maximum is not None:
                amount = context.get("billed_amount")
                if amount is None or amount > float(maximum):
                    return False, [], "condition_amount_exceeded"
            return True, list(rule.get("detokenize", [])), "allowed"
        return False, [], "default_deny"
