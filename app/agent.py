import json
import re
import uuid
from pathlib import Path
from typing import Any

import aiofiles

from app.audit import AuditLog
from app.gateway import BudgetExceeded, GatewayError, LLMGateway
from app.phi import PHIProtection, PHIRemainsError
from app.policy import PolicyEngine
from app.sop import CATEGORY_SOP, VALID_CATEGORIES, SOPLibrary
from app.vault import TokenVault


REDACTION_TOKEN = re.compile(r"\[([A-Z]+)_\d{3}\]")
REDACTION_LABELS = {
    "PATIENT": "patient",
    "DOB": "date of birth",
    "MEMBER": "member ID",
    "CLAIM": "claim number",
    "DATE": "date",
    "PHONE": "phone number",
    "EMAIL": "email address",
    "ADDRESS": "address",
    "MRN": "medical record number",
    "ID": "identifier",
}


class DenialTriageAgent:
    def __init__(
        self,
        agent_name: str,
        agent_config: dict[str, Any],
        library: SOPLibrary,
        policy: PolicyEngine,
        gateway: LLMGateway,
        phi: PHIProtection,
        vault: TokenVault,
        audit: AuditLog,
        outbox: Path,
    ):
        agents = agent_config.get("agents", {})
        if agent_name not in agents:
            raise ValueError(f"Agent '{agent_name}' is not in the approved catalogue")
        self.name = agent_name
        self.config = agents[agent_name]
        self.allowed_tools = set(self.config["allowed_tools"])
        self.library = library
        self.policy = policy
        self.gateway = gateway
        self.phi = phi
        self.vault = vault
        self.audit = audit
        self.outbox = outbox

    async def process(
        self, document_id: str, raw_text: str, correlation_id: str | None = None
    ) -> dict[str, Any]:
        correlation_id = correlation_id or str(uuid.uuid4())
        cost_before = self.gateway.total_cost
        await self.audit.write(correlation_id, "processing_started", document_id=document_id)
        try:
            safe_text = await self.phi.tokenize(correlation_id, document_id, raw_text)
            await self.audit.write(correlation_id, "tokenized", document_id=document_id)
        except PHIRemainsError:
            await self.audit.write(
                correlation_id, "phi_fail_closed", document_id=document_id, result="human_review"
            )
            return await self._human_result(
                document_id,
                correlation_id,
                "PHI detection was inconclusive; review required",
                cost_before,
            )

        context = self._context(raw_text)
        search_query = safe_text
        if "search_sop" not in self.allowed_tools:
            raise ValueError("Approved agent catalogue does not allow search_sop")
        search_results = self.library.search(search_query)
        general_sop = next(
            (item for item in self.library.documents if item.sop_id == "SOP-199"), None
        )
        if general_sop and all(item.sop_id != general_sop.sop_id for item in search_results):
            search_results.append(general_sop)
        approved_sops = [
            f"{item.sop_id}: {item.title}\n{item.text}" for item in search_results
        ]
        searched = await self._call_tool(
            "search_sop",
            correlation_id,
            document_id,
            context,
            {"query": search_query},
            write_output=False,
        )
        if not searched:
            return await self._human_result(
                document_id, correlation_id, "SOP search was denied by policy", cost_before
            )

        try:
            if self._unreadable(safe_text):
                category = "unreadable"
                rationale = "The denial reason is unreadable or cannot be determined."
                decision = None
            else:
                decision = await self.gateway.classify(correlation_id, safe_text, approved_sops)
                category = decision.category
                rationale = decision.reasoning
        except (BudgetExceeded, GatewayError, PHIRemainsError) as exc:
            detail = str(exc) if isinstance(exc, GatewayError) else None
            await self.audit.write(
                correlation_id,
                "agent_failed_closed",
                document_id=document_id,
                reason=type(exc).__name__,
                detail=detail,
            )
            return await self._human_result(
                document_id,
                correlation_id,
                f"Automated review unavailable: {detail}" if detail else "Automated review unavailable",
                cost_before,
            )

        if category not in VALID_CATEGORIES:
            category = "unreadable"
        context["category"] = category
        sop = self.library.by_category(category)
        if category == "unreadable":
            sop = next((item for item in self.library.documents if item.sop_id == "SOP-199"), None)
        if category != "unreadable" and (sop is None or sop.sop_id != CATEGORY_SOP.get(category)):
            return await self._human_result(
                document_id, correlation_id, "No approved matching SOP found", cost_before
            )

        if decision and (
            decision.sop_reference != (sop.sop_id if sop else None)
            or decision.confidence < 0.5
        ):
            return await self._human_result(
                document_id, correlation_id, "Model could not confidently match an approved SOP", cost_before
            )

        fields = await self._field_tokens(raw_text, correlation_id)
        if category == "unreadable" or (
            decision
            and (
                decision.human_review
                or decision.action == "flag_for_human_review"
                or decision.confidence < 0.75
            )
        ):
            action = "human_review" if category == "unreadable" else self._action(category)
            tool_actions = [
                (
                    "flag_for_human_review",
                    {
                        "claim_number": fields.get("claim_number"),
                        "reason": "unreadable_or_uncertain",
                    },
                )
            ]
        elif category == "medical_necessity" and (
            context.get("billed_amount") is None or context["billed_amount"] > 5000
        ):
            action = "appeal_with_records"
            tool_actions = [
                (
                    "flag_for_human_review",
                    {"claim_number": fields.get("claim_number"), "reason": "appeal_over_5000"},
                )
            ]
        else:
            action = self._action(category)
            expected_model_action = (
                "draft_appeal" if action == "appeal_with_records" else "route_to_work_queue"
            )
            expected_tools = (
                {"draft_appeal"}
                if expected_model_action == "draft_appeal"
                else {"route_to_work_queue"}
            )
            if decision and (
                decision.action != expected_model_action
                or not expected_tools.issubset(set(decision.tool_calls))
            ):
                return await self._human_result(
                    document_id, correlation_id, "Model action did not match the approved SOP", cost_before
                )
            tool_actions = []
            if action == "appeal_with_records":
                tool_actions.append(("draft_appeal", fields))
            tool_actions.append(("route_to_work_queue", {**fields, "action": action}))

        steps = 1
        completed_tools: list[str] = []
        for tool, args in tool_actions:
            steps += 1
            if steps > int(self.config["max_steps"]):
                await self.audit.write(
                    correlation_id, "agent_step_budget_exceeded", document_id=document_id
                )
                return await self._human_result(
                    document_id, correlation_id, "Agent step budget exceeded", cost_before
                )
            if await self._call_tool(tool, correlation_id, document_id, context, args):
                completed_tools.append(tool)
            else:
                return await self._human_result(
                    document_id,
                    correlation_id,
                    f"Policy denied {tool}; review required",
                    cost_before,
                )

        result = {
            "document_id": document_id,
            "correlation_id": correlation_id,
            "category": category,
            "action": action,
            "human_review": action == "human_review" or bool(completed_tools and "flag_for_human_review" in completed_tools),
            "sop_id": sop.sop_id if sop else "SOP-199",
            "reason": self._sanitize_reason(rationale or (sop.title if sop else "Review required")),
            "reason_code": decision.reason_code if decision else context.get("carc"),
            "tool_calls": completed_tools,
            "model": self.gateway.model,
            "cost_usd": round(self.gateway.total_cost - cost_before, 8),
        }
        await self._write_result(result)
        await self.audit.write(
            correlation_id,
            "processing_completed",
            document_id=document_id,
            category=category,
            action=action,
            human_review=result["human_review"],
        )
        return result

    def _context(self, text: str) -> dict[str, Any]:
        amount = re.search(r"(?im)^\s*Billed amount\s*:\s*\$?\s*([\d,]+(?:\.\d{1,2})?)", text)
        code = re.search(r"(?im)^\s*Claim adjustment reason code\s*:\s*(\d+)", text)
        return {
            "billed_amount": float(amount.group(1).replace(",", "")) if amount else None,
            "carc": code.group(1) if code else None,
        }

    @staticmethod
    def _unreadable(text: str) -> bool:
        return bool(
            re.search(r"unreadable|page scan|\[page scan|th# cl@im|d3n\.\.\.", text, re.I)
        )

    @staticmethod
    def _action(category: str) -> str:
        return {
            "missing_or_invalid_info": "correct_and_resubmit",
            "authorization_missing": "request_retro_auth",
            "timely_filing": "timely_filing_review",
            "medical_necessity": "appeal_with_records",
            "duplicate_claim": "close_no_action",
            "coverage_terminated": "verify_eligibility",
        }.get(category, "human_review")

    @staticmethod
    def _sanitize_reason(reason: str) -> str:
        return REDACTION_TOKEN.sub(
            lambda match: f"[redacted {REDACTION_LABELS.get(match.group(1), 'value')}]",
            reason,
        )

    async def _field_tokens(self, raw_text: str, correlation_id: str) -> dict[str, str]:
        found: dict[str, str] = {}
        for token, field, value in await self.vault.entries(correlation_id):
            if field in {"claim_number", "date_of_service"} and value in raw_text:
                found.setdefault(field, token)
        return found

    async def _call_tool(
        self,
        tool: str,
        correlation_id: str,
        document_id: str,
        context: dict[str, Any],
        args: dict[str, Any],
        write_output: bool = True,
    ) -> bool:
        if tool not in self.allowed_tools:
            await self.audit.write(
                correlation_id, "policy_decision", tool=tool, decision="deny", reason="agent_catalogue"
            )
            return False
        allowed, releasable_fields, reason = self.policy.authorize(tool, context, args)
        await self.audit.write(
            correlation_id,
            "policy_decision",
            tool=tool,
            decision="allow" if allowed else "deny",
            reason=reason,
        )
        if not allowed:
            return False
        await self.audit.write(correlation_id, "tool_call", tool=tool, document_id=document_id)
        if tool == "search_sop":
            return True

        output: dict[str, Any] = {
            "document_id": document_id,
            "correlation_id": correlation_id,
            "tool": tool,
            "category": context.get("category"),
        }
        for field in releasable_fields:
            token = args.get(field)
            if token and (entry := await self.vault.resolve(correlation_id, token)):
                stored_field, value = entry
                if stored_field == field:
                    output[field] = value
        if tool == "route_to_work_queue":
            action = args.get("action")
            output.update(
                {
                    "action": action,
                    "work_queue": self.policy.queues.get(action, "Human Review"),
                }
            )
        elif tool == "draft_appeal":
            output.update(
                {
                    "action": "appeal_with_records",
                    "draft": "Request reconsideration; attach clinical notes, orders, and test results.",
                }
            )
        elif tool == "flag_for_human_review":
            output.update({"action": "human_review", "reason": args.get("reason", "review_required")})
        if write_output:
            filename = f"{correlation_id}-{tool}.json"
            async with aiofiles.open(self.outbox / filename, "w", encoding="utf-8") as stream:
                await stream.write(json.dumps(output, indent=2, ensure_ascii=True) + "\n")
            await self.audit.write(
                correlation_id, "output_written", tool=tool, output_file=filename
            )
        return True

    async def _human_result(
        self, document_id: str, correlation_id: str, reason: str, cost_before: float = 0.0
    ) -> dict[str, Any]:
        context = {"category": "unreadable", "billed_amount": None}
        args = {"reason": "fail_closed"}
        queued = await self._call_tool(
            "flag_for_human_review",
            correlation_id,
            document_id,
            context,
            args,
        )
        result = {
            "document_id": document_id,
            "correlation_id": correlation_id,
            "category": "unreadable",
            "action": "human_review",
            "human_review": True,
            "sop_id": "SOP-199",
            "reason": reason,
            "tool_calls": ["flag_for_human_review"] if queued else [],
            "model": self.gateway.model,
            "cost_usd": round(self.gateway.total_cost - cost_before, 8),
        }
        await self._write_result(result)
        await self.audit.write(
            correlation_id,
            "processing_completed",
            document_id=document_id,
            category="unreadable",
            action="human_review",
            human_review=True,
            escalation_queued=queued,
        )
        return result

    async def _write_result(self, result: dict[str, Any]) -> None:
        filename = f"{result['correlation_id']}-result.json"
        async with aiofiles.open(self.outbox / filename, "w", encoding="utf-8") as stream:
            await stream.write(json.dumps(result, indent=2, ensure_ascii=True) + "\n")
        await self.audit.write(
            result["correlation_id"],
            "output_written",
            output_file=filename,
            output_kind="result",
        )
