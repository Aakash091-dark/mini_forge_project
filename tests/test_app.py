import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx

from app import settings
from app.gateway import ProviderUnavailable, TriageDecision
from app.main import app as fastapi_app
from evaluate import _accuracy
from app.phi import PHIProtection
from app.policy import PolicyEngine
from app.service import MiniForge
from app.vault import TokenVault


class AsyncTestCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        await settings.initialize()

    async def create_service(self, **kwargs: Any) -> MiniForge:
        service = await MiniForge.create(**kwargs)
        self.addAsyncCleanup(service.close)
        return service


class PHITests(AsyncTestCase):
    async def test_phi_guard_does_not_treat_sop_identifier_as_phi(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protector = await PHIProtection.create(
                await TokenVault.create(root / "vault.sqlite3"),
                settings.DATA_DIR / "labels.json",
            )
            self.assertFalse(
                await protector.has_residual(
                    "sop_reference: approved SOP identifier or null"
                )
            )
            self.assertTrue(await protector.has_residual("ABC-ID-12345"))

    async def test_replaces_labeled_phi_and_repeated_mentions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            vault = await TokenVault.create(root / "vault.sqlite3")
            protector = await PHIProtection.create(vault, settings.DATA_DIR / "labels.json")
            source = (
                "Patient: Test Patient Lima\nDate of birth: 1984-04-13\n"
                "Claim number: TEST-CLM-2612\n"
                "Our records show that Test Patient Lima, born 1984-04-13, is ineligible."
            )
            safe = await protector.tokenize("corr-test", "DOC-012", source)
            self.assertNotIn("Test Patient Lima", safe)
            self.assertNotIn("1984-04-13", safe)
            self.assertFalse(await protector.has_residual(safe, "corr-test"))
            self.assertTrue(await vault.entries("corr-test"))

    async def test_detects_new_values_from_common_field_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protector = await PHIProtection.create(
                await TokenVault.create(root / "vault.sqlite3"),
                settings.DATA_DIR / "labels.json",
            )
            source = (
                "Notice date: 2026-01-01\nPatient Name: Jane Example\nDOB: 1990-01-02\nMember number: MBR-9012\n"
                "Claim #: CLM-9012\nService date: 2026-02-11\nTreatment on 14/05/2026\n"
                "Jane Example is not eligible on the service date."
            )
            safe = await protector.tokenize("corr-new", "DOC-NEW", source)
            for value in ("Jane Example", "1990-01-02", "MBR-9012", "CLM-9012", "2026-02-11"):
                self.assertNotIn(value, safe)
            self.assertNotIn("2026-01-01", safe)
            self.assertNotIn("14/05/2026", safe)
            self.assertIn("[PATIENT_001]", safe)
            self.assertFalse(await protector.has_residual(safe, "corr-new"))

    async def test_redacts_claim_receipt_and_coverage_dates_but_not_unlabeled_dates(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protector = await PHIProtection.create(
                await TokenVault.create(root / "vault.sqlite3"),
                settings.DATA_DIR / "labels.json",
            )
            source = (
                "Notice date: 2026-10-03\n"
                "The claim was first received on\n"
                "2026-07-21, outside the filing limit.\n"
                "Coverage under this plan ended on 2026-08-31.\n"
                "Reference date: 2026-01-01"
            )
            safe = await protector.tokenize("corr-date-context", "DOC-003", source)
            for value in ("2026-10-03", "2026-07-21", "2026-08-31"):
                self.assertNotIn(value, safe)
            self.assertIn("Reference date: 2026-01-01", safe)
            self.assertFalse(
                await protector.has_residual(safe, "corr-date-context")
            )

    async def test_detects_inline_identifiers_and_contact_details(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            protector = await PHIProtection.create(
                await TokenVault.create(root / "vault.sqlite3"),
                settings.DATA_DIR / "labels.json",
            )
            source = (
                "Patient John Example, DOB 14/05/1995, Member ID MEM78231, "
                "Claim CLM12345. Phone 9876543210, Email john@example.com, "
                "Address: 123 Main Street. MRN MRN12345. Treatment on 10/12/2026."
            )
            safe = await protector.tokenize("corr-inline", "DOC-NEW", source)
            for value in (
                "John Example",
                "14/05/1995",
                "MEM78231",
                "CLM12345",
                "9876543210",
                "john@example.com",
                "123 Main Street",
                "MRN12345",
                "10/12/2026",
            ):
                self.assertNotIn(value, safe)
            self.assertFalse(await protector.has_residual(safe, "corr-inline"))
            stored_fields = {
                field for _, field, _ in await protector.vault.entries("corr-inline")
            }
            self.assertTrue({"patient_name", "member_id", "claim_number", "mrn"}.issubset(stored_fields))

    async def test_policy_denies_unknown_and_scopes_fields(self) -> None:
        import yaml

        config = yaml.safe_load(
            (settings.DATA_DIR / "config" / "policies.yaml").read_text(encoding="utf-8")
        )
        policy = PolicyEngine(config)
        allowed, fields, _ = policy.authorize("route_to_work_queue", {}, {})
        self.assertTrue(allowed)
        self.assertEqual(fields, ["claim_number", "date_of_service"])
        appeal, appeal_fields, _ = policy.authorize(
            "draft_appeal",
            {"category": "medical_necessity", "billed_amount": 2000},
            {},
        )
        self.assertTrue(appeal)
        self.assertEqual(appeal_fields, ["claim_number"])
        denied, _, _ = policy.authorize("submit_to_payer", {}, {})
        self.assertFalse(denied)
        denied, _, _ = policy.authorize(
            "draft_appeal",
            {"category": "medical_necessity", "billed_amount": 12800},
            {},
        )
        self.assertFalse(denied)


class BatchTests(AsyncTestCase):
    async def test_accuracy_counts_missing_predictions_as_incorrect(self) -> None:
        labels = [
            {"document_id": "DOC-001", "expected_category": "medical_necessity"},
            {"document_id": "DOC-002", "expected_category": "authorization_missing"},
        ]
        self.assertEqual(
            _accuracy(
                {"DOC-001": {"category": "medical_necessity"}},
                labels,
                "category",
                "expected_category",
            ),
            0.5,
        )

    async def test_async_process_file_returns_one_completed_result(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            service = await self.create_service(
                vault_path=root / "data" / "vault.sqlite3",
                outbox_dir=root / "outbox",
                audit_path=root / "logs" / "audit.jsonl",
                provider="mock",
            )
            letter = settings.DATA_DIR / "documents" / "DOC-001.txt"
            result = await service.process_file(letter)
            self.assertEqual(result["document_id"], "DOC-001")
            self.assertEqual(result["category"], "missing_or_invalid_info")

    async def test_batch_stream_yields_each_result_before_next_document(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            service = await self.create_service(
                vault_path=root / "vault.sqlite3",
                outbox_dir=root / "outbox",
                audit_path=root / "logs" / "audit.jsonl",
                provider="mock",
            )
            stream = service.batch_stream(settings.DATA_DIR / "documents")
            try:
                started = await anext(stream)
                document_started = await anext(stream)
                document_completed = await anext(stream)
            finally:
                await stream.aclose()
            self.assertEqual(started, {"event": "batch_started", "total": 12})
            self.assertEqual(document_started["event"], "document_started")
            self.assertEqual(document_started["document_id"], "DOC-001")
            self.assertEqual(document_completed["event"], "document_completed")
            self.assertEqual(
                document_completed["result"]["document_id"], "DOC-001"
            )

    async def test_model_need_not_request_sop_search_twice(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            service = await self.create_service(
                vault_path=root / "vault.sqlite3",
                outbox_dir=root / "outbox",
                audit_path=root / "logs" / "audit.jsonl",
                provider="ollama",
            )
            decision = TriageDecision(
                category="missing_or_invalid_info",
                reason_code="16",
                reasoning="Required claim information is missing.",
                sop_reference="SOP-101",
                action="route_to_work_queue",
                human_review=False,
                confidence=0.95,
                tool_calls=["route_to_work_queue"],
            )
            with patch.object(
                service.gateway, "classify", new_callable=AsyncMock, return_value=decision
            ):
                result = await service.process_file(
                    settings.DATA_DIR / "documents" / "DOC-001.txt"
                )
            self.assertEqual(result["category"], "missing_or_invalid_info")
            self.assertEqual(result["action"], "correct_and_resubmit")
            self.assertFalse(result["human_review"])

    async def test_result_reason_hides_internal_phi_redaction_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            outbox = root / "outbox"
            service = await self.create_service(
                vault_path=root / "vault.sqlite3",
                outbox_dir=outbox,
                audit_path=root / "logs" / "audit.jsonl",
                provider="ollama",
            )
            decision = TriageDecision(
                category="timely_filing",
                reason_code="29",
                reasoning=(
                    "The claim was first received on [DATE_003], outside the 90-day filing limit."
                ),
                sop_reference="SOP-103",
                action="route_to_work_queue",
                human_review=False,
                confidence=0.95,
                tool_calls=["route_to_work_queue"],
            )
            with patch.object(
                service.gateway, "classify", new_callable=AsyncMock, return_value=decision
            ):
                result = await service.process_file(
                    settings.DATA_DIR / "documents" / "DOC-003.txt"
                )

            self.assertNotIn("[DATE_003]", result["reason"])
            self.assertIn("[redacted date]", result["reason"])
            saved_result = json.loads(
                (
                    outbox
                    / f"{result['correlation_id']}-result.json"
                ).read_text(encoding="utf-8")
            )
            self.assertNotIn("[DATE_003]", saved_result["reason"])

    async def test_python_routes_after_model_requests_appeal_draft(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            service = await self.create_service(
                vault_path=root / "vault.sqlite3",
                outbox_dir=root / "outbox",
                audit_path=root / "logs" / "audit.jsonl",
                provider="ollama",
            )
            decision = TriageDecision(
                category="medical_necessity",
                reason_code="50",
                reasoning="The submitted services were denied as not medically necessary.",
                sop_reference="SOP-104",
                action="draft_appeal",
                human_review=False,
                confidence=0.95,
                tool_calls=["draft_appeal"],
            )
            with patch.object(
                service.gateway, "classify", new_callable=AsyncMock, return_value=decision
            ):
                result = await service.process_file(
                    settings.DATA_DIR / "documents" / "DOC-004.txt"
                )
            self.assertEqual(result["category"], "medical_necessity")
            self.assertEqual(result["action"], "appeal_with_records")
            self.assertEqual(
                set(result["tool_calls"]), {"draft_appeal", "route_to_work_queue"}
            )
            self.assertFalse(result["human_review"])

    async def test_fastapi_async_routes_use_lifespan_service(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with (
                patch.object(settings, "PROVIDER", "mock"),
                patch.object(settings, "VAULT_PATH", root / "vault.sqlite3"),
                patch.object(settings, "OUTBOX_DIR", root / "outbox"),
                patch.object(settings, "AUDIT_PATH", root / "logs" / "audit.jsonl"),
            ):
                async with fastapi_app.router.lifespan_context(fastapi_app):
                    async with httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=fastapi_app),
                        base_url="http://test",
                    ) as client:
                        health = await client.get("/health")
                        processed = await client.post(
                            "/process",
                            json={
                                "document_id": "DOC-ASYNC",
                                "text": "Claim adjustment reason code: 16\nMissing information.",
                            },
                        )
            self.assertEqual(health.status_code, 200)
            self.assertEqual(health.json()["provider"], "mock")
            self.assertEqual(processed.status_code, 200)
            self.assertEqual(processed.json()["category"], "missing_or_invalid_info")

    async def test_sample_batch_matches_expected_labels_without_phi_requests(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            audit_path = root / "logs" / "audit.jsonl"
            outbox = root / "outbox"
            service = await self.create_service(
                vault_path=root / "data" / "vault.sqlite3",
                outbox_dir=outbox,
                audit_path=audit_path,
                provider="mock",
            )
            results = await service.batch(settings.DATA_DIR / "documents")
            by_id = {result["document_id"]: result for result in results}
            labels = json.loads((settings.DATA_DIR / "labels.json").read_text(encoding="utf-8"))[
                "labels"
            ]
            self.assertEqual(len(results), 12)
            for label in labels:
                result = by_id[label["document_id"]]
                self.assertEqual(result["category"], label["expected_category"])
                self.assertEqual(result["action"], label["expected_action"])
                self.assertEqual(result["human_review"], label["expected_human_review"])
            self.assertEqual(by_id["DOC-011"]["sop_id"], "SOP-199")
            appeal = json.loads(
                (outbox / f"{by_id['DOC-004']['correlation_id']}-draft_appeal.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertIn("claim_number", appeal)
            self.assertNotIn("patient_name", appeal)
            self.assertNotIn("date_of_birth", appeal)
            routed = json.loads(
                (
                    outbox
                    / f"{by_id['DOC-004']['correlation_id']}-route_to_work_queue.json"
                ).read_text(encoding="utf-8")
            )
            self.assertNotIn("patient_name", routed)
            self.assertNotIn("member_id", routed)
            review = json.loads(
                (
                    outbox
                    / f"{by_id['DOC-005']['correlation_id']}-flag_for_human_review.json"
                ).read_text(encoding="utf-8")
            )
            self.assertIn("claim_number", review)
            self.assertNotIn("patient_name", review)
            request_log = audit_path.parent / "model_requests.jsonl"
            known_phi = [
                value
                for label in labels
                for value in label["phi"].values()
                if isinstance(value, str)
            ]
            for line in request_log.read_text(encoding="utf-8").splitlines():
                request = json.loads(line)["request"]
                serialized = json.dumps(request).casefold()
                self.assertFalse(any(value.casefold() in serialized for value in known_phi))
            audit = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
            self.assertFalse(
                any(
                    value.casefold() in json.dumps(event).casefold()
                    for event in audit
                    for value in known_phi
                )
            )

    async def test_ollama_retry_uses_the_same_sanitized_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            service = await self.create_service(
                vault_path=root / "vault.sqlite3",
                outbox_dir=root / "outbox",
                audit_path=root / "logs" / "audit.jsonl",
                provider="ollama",
            )
            decision = TriageDecision(
                category="missing_or_invalid_info",
                reason_code="16",
                reasoning="Required information is missing.",
                sop_reference="SOP-101",
                action="route_to_work_queue",
                human_review=False,
                confidence=0.9,
                tool_calls=["search_sop", "route_to_work_queue"],
            )
            with (
                patch.object(
                    service.gateway, "_request_provider", new_callable=AsyncMock
                ) as request,
                patch("app.gateway.asyncio.sleep", new_callable=AsyncMock),
                patch("app.gateway.settings.FREE_TIER", False),
            ):
                request.side_effect = [
                    ProviderUnavailable("temporary outage"),
                    (decision, 10, 5),
                ]
                result = await service.gateway.classify("corr-ollama", "redacted denial")
            self.assertEqual(result.category, "missing_or_invalid_info")
            self.assertEqual([call.args[0] for call in request.call_args_list], ["ollama"] * 2)
            self.assertEqual(request.call_args_list[0].args[3], request.call_args_list[1].args[3])

    async def test_ollama_response_is_parsed_and_request_is_logged(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            service = await self.create_service(
                vault_path=root / "vault.sqlite3",
                outbox_dir=root / "outbox",
                audit_path=root / "logs" / "audit.jsonl",
                provider="ollama",
            )
            decision = TriageDecision(
                category="missing_or_invalid_info",
                reason_code="16",
                reasoning="Required information is missing.",
                sop_reference="SOP-101",
                action="route_to_work_queue",
                human_review=False,
                confidence=0.9,
                tool_calls=["search_sop", "route_to_work_queue"],
            )
            response = httpx.Response(
                200,
                json={
                    "message": {"content": decision.model_dump_json()},
                    "prompt_eval_count": 20,
                    "eval_count": 10,
                },
            )
            with (
                patch("app.gateway.settings.OLLAMA_BASE_URL", "http://localhost:11434"),
                patch(
                    "httpx.AsyncClient.post",
                    new_callable=AsyncMock,
                    return_value=response,
                ) as post,
            ):
                result, input_tokens, output_tokens = await service.gateway._request_provider(
                    "ollama",
                    "corr-ollama",
                    "System instructions",
                    "Redacted test letter",
                    30,
                )
            self.assertEqual(result.category, "missing_or_invalid_info")
            self.assertEqual((input_tokens, output_tokens), (20, 10))
            self.assertEqual(
                post.call_args.args[0], "http://localhost:11434/api/chat"
            )
            request_body = post.call_args.kwargs["json"]
            self.assertEqual(request_body["model"], "qwen3:8b")
            self.assertEqual(request_body["format"], TriageDecision.model_json_schema())
            self.assertFalse(request_body["think"])
            self.assertFalse(request_body["stream"])
            self.assertNotIn("headers", post.call_args.kwargs)
            log_text = (root / "logs" / "model_requests.jsonl").read_text(
                encoding="utf-8"
            )
            self.assertIn("Redacted test letter", log_text)

    async def test_vault_revocation_removes_resolvable_values(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            service = await self.create_service(
                vault_path=root / "data" / "vault.sqlite3",
                outbox_dir=root / "outbox",
                audit_path=root / "logs" / "audit.jsonl",
                provider="mock",
            )
            token = "<PHI_claim_number_1>"
            await service.vault.store("corr-revoke", token, "claim_number", "TEST-CLM-0001")
            deleted, tokens_resolve = await service.revoke("corr-revoke")
            self.assertEqual(deleted, 1)
            self.assertFalse(tokens_resolve)
            self.assertIsNone(await service.vault.resolve("corr-revoke", token))


if __name__ == "__main__":
    unittest.main()
