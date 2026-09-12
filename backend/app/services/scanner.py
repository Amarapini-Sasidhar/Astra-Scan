import asyncio
import concurrent.futures
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import parse_qsl, urlparse

from app.core.config import settings
from app.runtime.scan_registry import ScanRecord, ScanStopped, scan_registry
from app.services.advanced_abuse_review import AdvancedAbuseReviewEngine
from app.services.cve_intelligence import enrich_with_cves
from app.services.crawler import SameDomainCrawler
from app.services.detectors import NativeDetectors
from app.services.email_alerts import email_alert_service
from app.services.exploit_intelligence import enrich_with_exploit_intelligence
from app.services.form_attack_engine import FormAttackEngine
from app.services.ml_classifier import classify_finding
from app.services.ml_pipeline import dataset_summary, persist_labeled_findings
from app.services.module_registry import initialize_modules, module_complete, module_fail, module_start
from app.services.passive_rules import PassiveRuleEngine
from app.services.payloads import custom_payload_scope, import_custom_payloads
from app.services.port_probe import PortProbeEngine
from app.services.posture_scoring import build_posture_scores, overall_posture_score
from app.services.report_store import report_store
from app.services.request_engine import RequestEngine
from app.services.surface_assessment import analyze_authorization_posture
from app.services.surface_probe_engine import SurfaceProbeEngine
from app.services.soft404 import build_soft404_baseline, looks_like_soft_404
from app.services.taxonomy import build_owasp_top10_summary
from app.services.technology_fingerprint import fingerprint_technologies


@asynccontextmanager
async def no_timeout():
    yield


class AstraNativeScanner:
    _PROGRESS_RANGES: dict[str, tuple[int, int]] = {
        "target-normalization": (1, 4),
        "port-assessment": (4, 12),
        "auth-bootstrap": (12, 16),
        "passive-analysis": (16, 22),
        "crawling": (22, 38),
        "surface-probing": (38, 46),
        "passive-surface-analysis": (46, 54),
        "authorization-posture": (54, 60),
        "advanced-abuse-review": (60, 66),
        "active-validation": (66, 90),
        "form-validation": (90, 97),
        "summarizing": (97, 99),
        "reporting": (99, 100),
    }

    def __init__(self) -> None:
        self.passive_rules = PassiveRuleEngine()
        self.port_probe = PortProbeEngine()

    async def _verify_discovered_routes(
        self,
        record: ScanRecord,
        engine: RequestEngine,
        routes: list[dict[str, Any]],
        concurrency: int = 8,
    ) -> list[dict[str, Any]]:
        if not routes:
            return []

        baseline = await build_soft404_baseline(engine, record.target)
        semaphore = asyncio.Semaphore(max(1, concurrency))

        async def probe(row: dict[str, Any]) -> dict[str, Any] | None:
            route_url = str(row.get("url") or "").strip()
            if not route_url:
                return None
            async with semaphore:
                try:
                    response = await self._request_with_retry(
                        record,
                        engine,
                        route_url,
                        follow_redirects=False,
                        retry_attempts=1,
                        retry_backoff_ms=100,
                    )
                except Exception:
                    return None
                if looks_like_soft_404(response, baseline):
                    return None
                return row

        tasks = [asyncio.create_task(probe(row)) for row in routes]
        verified: list[dict[str, Any]] = []
        try:
            for future in asyncio.as_completed(tasks):
                result = await future
                if result:
                    verified.append(result)
        finally:
            await asyncio.gather(*tasks, return_exceptions=True)
        return verified

    async def run(self, record: ScanRecord, config: dict[str, Any] | None = None) -> None:
        config = config or {}
        engine = RequestEngine(use_headless_fallback=bool(config.get("use_headless_browser", False)))
        crawler = SameDomainCrawler(engine, use_headless_for_ajax=bool(config.get("use_headless_for_ajax", True)))
        enable_time_probes = bool(config.get("enable_time_probes", True))
        detectors = NativeDetectors(engine, enable_time_probes=enable_time_probes)
        form_attack_engine = FormAttackEngine(engine, enable_time_probes=enable_time_probes)
        surface_probe_engine = SurfaceProbeEngine(engine, self.passive_rules)
        advanced_abuse_review = AdvancedAbuseReviewEngine(engine)
        all_findings: list[dict[str, Any]] = []
        max_raw_findings = int(config.get("max_raw_findings", 500))
        timeout_value = config.get("scan_timeout_seconds")
        timeout_enabled = timeout_value is not None and float(timeout_value) > 0
        payload_scope = None
        try:
            custom_payloads, custom_payload_summary = import_custom_payloads(config.get("custom_payload_files"))
            if custom_payload_summary:
                record.summary["custom_payload_imports"] = custom_payload_summary
                record.summary["custom_payloads_loaded"] = len(custom_payloads)
            payload_scope = custom_payload_scope(custom_payloads)
            payload_scope.__enter__()
            timeout_guard = asyncio.timeout(float(timeout_value)) if timeout_enabled else no_timeout()
            async with timeout_guard:
                initialize_modules(record)
                record.summary["ml_dataset"] = dataset_summary()
                record.summary["use_headless_browser"] = bool(config.get("use_headless_browser", False))
                record.summary["use_headless_for_ajax"] = bool(config.get("use_headless_for_ajax", True))
                record.status = "running"
                record.phase = "normalizing-target"
                self._set_progress(record, "target-normalization", 0.02)
                record.log("info", "Normalizing target")
                module_start(record, "target_normalization")
                target = engine.normalize(record.target)
                self._validate_scope(record, target)
                parsed_target = urlparse(target)
                scope_prefix = parsed_target.path or "/"
                if not scope_prefix.startswith("/"):
                    scope_prefix = f"/{scope_prefix}"
                if "." in scope_prefix.rsplit("/", 1)[-1]:
                    scope_prefix = scope_prefix.rsplit("/", 1)[0] or "/"
                crawler.scope_prefix = scope_prefix or "/"
                self._set_progress(record, "target-normalization", 1)
                module_complete(record, "target_normalization", target=target)
                scan_registry.save(record.id)
                await scan_registry.checkpoint(record.id)

                record.phase = "port-assessment"
                self._set_progress(record, "port-assessment", 0.01)
                record.log("phase", "Assessing enterprise port exposure")
                module_start(record, "port_assessment")
                port_findings, open_ports = await self.port_probe.assess(
                    target,
                    ports=[int(item) for item in (config.get("port_probe_ports") or [])] or None,
                    profile=str(config.get("port_probe_profile") or "enterprise-likely"),
                    progress_callback=lambda completed, total, port, row: self._on_port_progress(record, completed, total, port, row),
                    concurrency=int(config.get("port_probe_concurrency", 48)),
                )
                self._extend_findings(all_findings, [finding.to_dict() for finding in port_findings], max_raw_findings, record)
                record.summary["open_ports"] = open_ports
                record.summary["open_ports_count"] = len(open_ports)
                record.summary["port_probe_profile"] = "custom" if config.get("port_probe_ports") else str(config.get("port_probe_profile") or "enterprise-likely")
                record.summary["port_probe_range"] = "1-49151" if record.summary["port_probe_profile"] in {"well-known-registered", "iana", "full-registered"} else record.summary["port_probe_profile"]
                self._set_progress(record, "port-assessment", 1)
                module_complete(record, "port_assessment", open_ports=len(open_ports))
                scan_registry.save(record.id)
                await scan_registry.checkpoint(record.id)

                auth_context = config.get("auth_context")
                if auth_context:
                    record.phase = "auth-bootstrap"
                    self._set_progress(record, "auth-bootstrap", 0.2)
                    record.log("phase", "Applying authenticated target context")
                    await engine.apply_auth_context(target, auth_context)
                    record.log("info", "Authenticated target context applied")
                    self._set_progress(record, "auth-bootstrap", 1)
                    scan_registry.save(record.id)
                    await scan_registry.checkpoint(record.id)

                record.phase = "passive-analysis"
                self._set_progress(record, "passive-analysis", 0.05)
                record.log("phase", "Collecting baseline response")
                module_start(record, "passive_analysis")
                baseline = await self._request_with_retry(record, engine, target)
                if config.get("enable_passive", True):
                    self._extend_findings(all_findings, [finding.to_dict() for finding in self.passive_rules.evaluate(str(baseline.url), baseline)], max_raw_findings, record)
                record.summary["technology_fingerprints"] = fingerprint_technologies(response=baseline, crawl_summary=record.summary)
                self._set_progress(record, "passive-analysis", 1)
                module_complete(record, "passive_analysis", findings=len(all_findings))
                scan_registry.save(record.id)
                await scan_registry.checkpoint(record.id)

                record.phase = "crawling"
                self._set_progress(record, "crawling", 0.01)
                record.log("phase", "Starting native same-domain crawl")
                module_start(record, "crawler", max_pages=int(config.get("max_pages", 30)))
                crawler.max_pages = int(config.get("max_pages", 30))
                crawl = await crawler.crawl(
                    target,
                    progress_callback=lambda completed, total, page: self._on_crawl_progress(record, completed, total, page),
                )
                record.endpoints = [{"url": page, "source": "crawl"} for page in crawl.pages]
                seen_endpoints = {endpoint["url"] for endpoint in record.endpoints}
                verified_js_routes = await self._verify_discovered_routes(record, engine, crawl.js_routes)
                for row in verified_js_routes:
                    route_url = row.get("url")
                    if route_url and route_url not in seen_endpoints:
                        record.endpoints.append({"url": route_url, "source": row.get("source", "javascript")})
                        seen_endpoints.add(route_url)
                record.summary["pages_discovered"] = len(crawl.pages)
                record.summary["forms_discovered"] = len(crawl.forms)
                record.summary["javascript_assets"] = crawl.js_assets[:50]
                record.summary["javascript_routes"] = verified_js_routes[:100]
                record.summary["javascript_assets_discovered"] = len(crawl.js_assets)
                record.summary["javascript_routes_discovered"] = len(crawl.js_routes)
                record.summary["javascript_routes_verified"] = len(verified_js_routes)
                self._set_progress(record, "crawling", 1)
                record.log("info", f"Discovered {len(crawl.pages)} pages, {len(crawl.forms)} forms, {len(crawl.js_assets)} JS assets, and {len(crawl.js_routes)} JS routes")
                record.summary["technology_fingerprints"] = fingerprint_technologies(response=baseline, crawl_summary=record.summary)
                module_complete(record, "crawler", pages=len(crawl.pages), forms=len(crawl.forms), js_assets=len(crawl.js_assets), js_routes=len(crawl.js_routes))
                scan_registry.save(record.id)
                await scan_registry.checkpoint(record.id)

                record.phase = "surface-probing"
                self._set_progress(record, "surface-probing", 0.15)
                record.log("phase", "Probing common enterprise web surfaces")
                module_start(record, "surface_probe")
                probe_findings, reviewed_surfaces = await surface_probe_engine.probe(target)
                self._extend_findings(all_findings, [finding.to_dict() for finding in probe_findings], max_raw_findings, record)
                record.summary["surface_probe_pages_reviewed"] = len(reviewed_surfaces)
                record.summary["surface_probe_inventory"] = reviewed_surfaces[:25]
                self._set_progress(record, "surface-probing", 1)
                module_complete(record, "surface_probe", reviewed=len(reviewed_surfaces), findings=len(probe_findings))
                scan_registry.save(record.id)
                await scan_registry.checkpoint(record.id)
                if self._should_short_circuit(record):
                    await self._finalize_partial(record, all_findings, "Scan completed early after reaching the configured raw findings cap.")
                    return

                if config.get("enable_passive", True):
                    record.phase = "passive-surface-analysis"
                    self._set_progress(record, "passive-surface-analysis", 0.05)
                    record.log("phase", "Reviewing crawled pages for passive surface findings")
                    passive_pages = 0
                    pages_for_review = [page for page in crawl.pages if page != str(baseline.url)]
                    concurrency = int(config.get("passive_analysis_concurrency", 16))
                    semaphore = asyncio.Semaphore(max(1, concurrency))
                    
                    # Create a dedicated thread pool for CPU-bound parsing
                    passive_pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(4, concurrency))

                    def _eval_rules(page_url: str, resp) -> list[dict[str, Any]]:
                        return [finding.to_dict() for finding in self.passive_rules.evaluate(page_url, resp)]

                    async def run_passive_review(page: str):
                        async with semaphore:
                            try:
                                page_response = await self._request_with_retry(record, engine, page, follow_redirects=False)
                                loop = asyncio.get_running_loop()
                                findings_dict = await loop.run_in_executor(
                                    passive_pool, _eval_rules, str(page_response.url), page_response
                                )
                                return page, findings_dict, None
                            except Exception as exc:
                                return page, [], exc

                    tasks = [asyncio.create_task(run_passive_review(page)) for page in pages_for_review]
                    completed = 0
                    try:
                        for future in asyncio.as_completed(tasks):
                            await scan_registry.checkpoint(record.id)
                            page, findings_dict, exc = await future
                            completed += 1
                            if exc:
                                record.log("warning", "Passive review skipped for crawled page", url=page, error=str(exc))
                            else:
                                passive_pages += 1
                                self._extend_findings(all_findings, findings_dict, max_raw_findings, record)
                            
                            self._set_progress(record, "passive-surface-analysis", completed / max(1, len(pages_for_review)))
                            
                            if self._should_short_circuit(record):
                                for task in tasks:
                                    task.cancel()
                                break
                    finally:
                        passive_pool.shutdown(wait=False)
                        await asyncio.gather(*tasks, return_exceptions=True)

                    record.summary["passive_pages_reviewed"] = passive_pages
                    self._set_progress(record, "passive-surface-analysis", 1)
                    scan_registry.save(record.id)
                    await scan_registry.checkpoint(record.id)
                    if self._should_short_circuit(record):
                        await self._finalize_partial(record, all_findings, "Scan completed early after reaching the configured raw findings cap during passive surface review.")
                        return

                record.phase = "authorization-posture"
                self._set_progress(record, "authorization-posture", 0.2)
                record.log("phase", "Assessing authorization posture and route mapping")
                module_start(record, "authorization_posture")
                authz_findings, authz_summary = analyze_authorization_posture(target, crawl)
                self._extend_findings(all_findings, [finding.to_dict() for finding in authz_findings], max_raw_findings, record)
                record.summary["authorization_posture"] = authz_summary
                self._set_progress(record, "authorization-posture", 1)
                module_complete(record, "authorization_posture", findings=len(authz_findings))
                scan_registry.save(record.id)
                await scan_registry.checkpoint(record.id)
                if self._should_short_circuit(record):
                    await self._finalize_partial(record, all_findings, "Scan completed early after reaching the configured raw findings cap during authorization posture assessment.")
                    return

                if config.get("enable_advanced_abuse_review", True):
                    record.phase = "advanced-abuse-review"
                    self._set_progress(record, "advanced-abuse-review", 0.2)
                    record.log("phase", "Reviewing advanced abuse-case posture")
                    module_start(record, "advanced_abuse_review")
                    abuse_findings, abuse_summary = await advanced_abuse_review.review(target, crawl, auth_context)
                    self._extend_findings(all_findings, [finding.to_dict() for finding in abuse_findings], max_raw_findings, record)
                    record.summary["advanced_abuse_review"] = abuse_summary
                    self._set_progress(record, "advanced-abuse-review", 1)
                    module_complete(record, "advanced_abuse_review", findings=len(abuse_findings), categories=abuse_summary.get("advanced_categories", []))
                    scan_registry.save(record.id)
                    await scan_registry.checkpoint(record.id)
                    if self._should_short_circuit(record):
                        await self._finalize_partial(record, all_findings, "Scan completed early after reaching the configured raw findings cap during advanced posture review.")
                        return

            candidates = prioritize_parameterized_candidates(
                crawl.parameterized,
                limit=int(config.get("max_candidates", 20)),
            )
            record.summary["parameterized_candidate_preview"] = [
                row.get("url", "") for row in candidates[:12]
            ]
            record.phase = "active-validation"
            self._set_progress(record, "active-validation", 0.02)
            record.summary["parameterized_candidates"] = len(candidates)
            module_start(record, "active_parameter_validation", candidates=len(candidates))
            if config.get("enable_active", True):
                await self._run_active_validation(
                    record,
                    detectors,
                    candidates,
                    all_findings,
                    max_raw_findings,
                    int(config.get("active_validation_concurrency", 16)),
                )
            self._set_progress(record, "active-validation", 1)
            module_complete(record, "active_parameter_validation", candidates=len(candidates))
            if self._should_short_circuit(record):
                await self._finalize_partial(
                    record,
                    all_findings,
                    "Scan completed early after reaching the configured raw findings cap during active parameter validation.",
                )
                return

            if config.get("enable_form_attacks", True):
                record.phase = "form-validation"
                self._set_progress(record, "form-validation", 0.05)
                max_forms = int(config.get("max_forms", 10))
                forms = crawl.forms[:max_forms]
                record.summary["forms_tested"] = len(forms)
                module_start(record, "form_attack_engine", forms=len(forms))
                await self._run_form_validation(
                    record,
                    form_attack_engine,
                    forms,
                    all_findings,
                    max_raw_findings,
                    int(config.get("form_validation_concurrency", 8)),
                )
                if self._should_short_circuit(record):
                    record.log("warning", "Stopping further form validation after configured raw findings cap was reached")
                    module_complete(record, "form_attack_engine", forms=len(forms))
                    await self._finalize_partial(
                        record,
                        all_findings,
                        "Scan completed early after reaching the configured raw findings cap during form validation.",
                    )
                    return
                self._set_progress(record, "form-validation", 1)
                module_complete(record, "form_attack_engine", forms=len(forms))

            await self._finalize_partial(record, all_findings)
        except ScanStopped:
            record.status = "stopped"
            record.phase = "stopped"
            record.log("control", "Scan terminated by operator")
            scan_registry.save(record.id)
        except TimeoutError:
            if all_findings or record.findings or record.endpoints:
                record.log("warning", "Scan reached its time budget and will be finalized with partial results")
                await self._finalize_partial(record, all_findings, "Scan reached its time budget before every module finished.")
            else:
                module_fail(record, record.phase.replace("-", "_"), "Scan execution timed out")
                record.status = "failed"
                record.phase = "failed"
                record.error = "Scan execution timed out"
                record.log("error", "Scan failed: execution timed out")
                scan_registry.save(record.id)
        except Exception as exc:
            module_fail(record, record.phase.replace("-", "_"), str(exc))
            record.status = "failed"
            record.phase = "failed"
            record.error = str(exc)
            record.log("error", f"Scan failed: {exc}")
            scan_registry.save(record.id)
        finally:
            if payload_scope is not None:
                payload_scope.__exit__(None, None, None)
            await engine.close()

    def _validate_scope(self, record: ScanRecord, target: str) -> None:
        parsed = urlparse(target)
        scope_prefix = parsed.path or "/"
        if not scope_prefix.startswith("/"):
            scope_prefix = f"/{scope_prefix}"
        if "." in scope_prefix.rsplit("/", 1)[-1]:
            scope_prefix = scope_prefix.rsplit("/", 1)[0] or "/"
        record.summary["scope"] = {
            "host": parsed.netloc,
            "scheme": parsed.scheme,
            "path_prefix": scope_prefix or "/",
        }

    @staticmethod
    def _extend_findings(
        bucket: list[dict[str, Any]],
        rows: list[dict[str, Any]],
        max_raw_findings: int,
        record: ScanRecord,
    ) -> None:
        accepted_rows, discarded_rows = AstraNativeScanner._accept_reportable_findings(rows)
        rows = dedupe_reportable_findings(accepted_rows)
        if discarded_rows:
            existing = record.summary.get("discarded_findings") or {}
            examples = list(existing.get("examples") or [])
            examples.extend(discarded_rows[:10])
            record.summary["discarded_findings"] = {
                "count": int(existing.get("count", 0) or 0) + len(discarded_rows),
                "examples": examples[:15],
            }
        available = max(0, max_raw_findings - len(bucket))
        if available <= 0:
            if not record.summary.get("raw_findings_capped"):
                record.summary["raw_findings_capped"] = True
                record.log("warning", "Maximum raw findings cap reached", max_raw_findings=max_raw_findings)
            return
        bucket.extend(rows[:available])
        bucket[:] = dedupe_reportable_findings(bucket)
        if rows[:available]:
            record.findings = list(bucket)
            record.summary["findings_total"] = len(record.findings)
            record.summary["severity_breakdown"] = severity_counts(record.findings)
            record.summary["raw_findings_total"] = len(bucket)
            AstraNativeScanner._send_realtime_critical_alerts(
                record,
                AstraNativeScanner._accepted_realtime_critical_findings(rows[:available]),
            )
        if len(rows) > available and not record.summary.get("raw_findings_capped"):
            record.summary["raw_findings_capped"] = True
            record.log("warning", "Maximum raw findings cap reached", max_raw_findings=max_raw_findings)

    @staticmethod
    def _enrich_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        enriched_rows = [
            enrich_with_exploit_intelligence(enrich_with_cves(dict(finding)))
            for finding in findings
        ]
        deduped_rows = dedupe_reportable_findings(enriched_rows)
        findings[:] = deduped_rows
        return []

    @staticmethod
    def _accept_reportable_findings(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
        accepted: list[dict[str, Any]] = []
        discarded: list[dict[str, str]] = []
        for finding in rows:
            classified = dict(finding)
            classification = classify_finding(classified)
            classified["classification"] = classification
            verified, reason = verify_finding_signal(classified)
            classified["verification"] = {
                "accepted": verified,
                "reason": reason,
            }
            if not verified:
                discarded.append(
                    {
                        "title": str(classified.get("title") or classified.get("category") or "finding"),
                        "reason": reason,
                    }
                )
                continue
            accepted.append(enrich_with_exploit_intelligence(enrich_with_cves(classified)))
        return dedupe_reportable_findings(accepted), discarded

    @staticmethod
    def _accepted_realtime_critical_findings(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return dedupe_reportable_findings(
            [finding for finding in rows if str(finding.get("severity") or "info").lower() == "critical"]
        )

    @staticmethod
    def _send_realtime_critical_alerts(record: ScanRecord, findings: list[dict[str, Any]]) -> None:
        if not findings or not email_alert_service.enabled():
            return
        sent_keys = set(str(item) for item in (record.summary.get("critical_alert_fingerprints") or []))
        sent_count = int(record.summary.get("critical_alerts_sent", 0) or 0)
        changed = False
        for finding in findings:
            key = str(
                finding.get("fingerprint")
                or f"{finding.get('title', 'critical')}|{finding.get('url', '')}|{finding.get('category', '')}"
            )
            if key in sent_keys:
                continue
            try:
                delivered = email_alert_service.send_scan_alert(
                    {
                        "id": record.id,
                        "target": record.target,
                        "status": "running",
                        "findings": [finding],
                    },
                    recipient_email=record.owner_email,
                )
            except Exception as exc:
                record.log("warning", "Immediate critical email alert failed", error=str(exc))
                continue
            if delivered:
                sent_keys.add(key)
                sent_count += 1
                changed = True
                record.log("info", "Immediate critical email alert sent", finding=finding.get("title", "Critical finding"))
        if changed:
            record.summary["critical_alert_fingerprints"] = sorted(sent_keys)
            record.summary["critical_alerts_sent"] = sent_count

    @staticmethod
    def _should_short_circuit(record: ScanRecord) -> bool:
        return bool(record.summary.get("raw_findings_capped"))

    async def _finalize_partial(
        self,
        record: ScanRecord,
        all_findings: list[dict[str, Any]],
        partial_reason: str | None = None,
    ) -> None:
        record.phase = "summarizing"
        self._set_progress(record, "summarizing", 0.2)
        module_start(record, "correlation", raw_findings=len(all_findings))
        discarded_findings = self._enrich_findings(all_findings)
        record.findings = list(all_findings)
        record.summary["posture_scores"] = build_posture_scores(record.findings)
        record.summary["overall_posture_score"] = overall_posture_score(record.summary["posture_scores"])
        record.summary["findings_total"] = len(record.findings)
        record.summary["severity_breakdown"] = severity_counts(record.findings)
        record.summary["discarded_findings"] = {
            "count": len(discarded_findings),
            "examples": discarded_findings[:15],
        }
        record.summary["ml_classification"] = ml_summary(record.findings)
        record.summary["ml_dataset"] = dataset_summary()
        record.summary["finding_family_trends"] = finding_family_trends(record.findings)
        record.summary["attack_surface_inventory"] = attack_surface_inventory(record)
        record.summary["cve_matches"] = sorted({cve for finding in record.findings for cve in (finding.get("cve_ids") or [])})
        record.summary["owasp_top10"] = build_owasp_top10_summary(record.findings)
        record.summary["raw_findings_total"] = len(all_findings)
        if partial_reason:
            record.summary["partial_scan"] = True
            record.summary["completion_reason"] = partial_reason
        self._set_progress(record, "summarizing", 1)
        module_complete(record, "correlation", raw_findings=len(all_findings), reportable_findings=len(record.findings))
        self._set_progress(record, "reporting", 0.15)
        module_start(record, "reporting")
        report_document = record.to_dict()
        record.reports = report_store.write_report_bundle(record.id, report_document)
        record.summary["ml_dataset_capture"] = persist_labeled_findings(record.findings, scan_id=record.id, target=record.target)
        record.summary["ml_dataset"] = dataset_summary()
        self._set_progress(record, "reporting", 1)
        module_complete(record, "reporting", outputs=list(record.reports.keys()))
        record.summary["email_alert_sent"] = False
        record.summary["email_alert_recipients"] = email_alert_service.recipient_list(record.owner_email)
        realtime_critical_sent = int(record.summary.get("critical_alerts_sent", 0) or 0) > 0
        if email_alert_service.enabled() and not (settings.smtp_minimum_severity.lower() == "critical" and realtime_critical_sent):
            try:
                record.summary["email_alert_sent"] = email_alert_service.send_scan_alert(
                    report_document,
                    record.reports,
                    recipient_email=record.owner_email,
                )
            except Exception as exc:
                record.log("warning", "Email alert delivery failed", error=str(exc))
        elif realtime_critical_sent:
            record.summary["email_alert_sent"] = True
        record.progress = 100
        record.status = "completed"
        record.phase = "completed"
        record.error = None
        if partial_reason:
            record.log("warning", partial_reason)
            record.log("info", f"Completed native scan with partial results and {len(record.findings)} findings")
        else:
            record.log("info", f"Completed native scan with {len(record.findings)} findings")
        scan_registry.save(record.id)



    async def _request_with_retry(self, record: ScanRecord, engine: RequestEngine, url: str, **kwargs: Any):
        attempts = max(1, int((record.summary.get("orchestration") or {}).get("retry_attempts") or kwargs.pop("retry_attempts", 2) or 2))
        backoff_ms = int((record.summary.get("orchestration") or {}).get("retry_backoff_ms") or kwargs.pop("retry_backoff_ms", 250) or 250)
        last_error: Exception | None = None
        for attempt in range(1, attempts + 1):
            await scan_registry.checkpoint(record.id)
            try:
                return await engine.get(url, **kwargs)
            except Exception as exc:
                last_error = exc
                if attempt >= attempts:
                    raise
                record.log("warning", "Retrying request after transient failure", url=url, attempt=attempt, error=str(exc))
                await asyncio.sleep(backoff_ms / 1000)
        raise last_error or RuntimeError("Request retry failed")

    def _set_progress(self, record: ScanRecord, stage: str, fraction: float) -> None:
        start, end = self._PROGRESS_RANGES.get(stage, (record.progress, max(record.progress, 99)))
        fraction = max(0.0, min(1.0, float(fraction)))
        value = int(round(start + ((end - start) * fraction)))
        record.progress = max(record.progress, min(99, value))

    async def _run_active_validation(
        self,
        record: ScanRecord,
        detectors: NativeDetectors,
        candidates: list[dict[str, Any]],
        all_findings: list[dict[str, Any]],
        max_raw_findings: int,
        concurrency: int,
    ) -> None:
        units = [(idx, row["url"], parameter) for idx, row in enumerate(candidates, start=1) for parameter in row["parameters"]]
        total_units = max(1, len(units))
        semaphore = asyncio.Semaphore(max(1, concurrency))

        async def run_unit(candidate_index: int, url: str, parameter: str):
            async with semaphore:
                return candidate_index, url, parameter, await detectors.test_parameterized_endpoint(url, parameter)

        tasks = [asyncio.create_task(run_unit(candidate_index, url, parameter)) for candidate_index, url, parameter in units]
        completed = 0
        try:
            for future in asyncio.as_completed(tasks):
                await scan_registry.checkpoint(record.id)
                try:
                    candidate_index, url, parameter, results = await future
                except Exception as exc:
                    record.log("warning", "Parameterized validation task failed", error=str(exc))
                    completed += 1
                    self._set_progress(record, "active-validation", completed / total_units)
                    continue
                record.status = "running"
                record.phase = f"validating-{candidate_index}-of-{len(candidates)}"
                record.log("request", f"Testing parameterized endpoint {candidate_index}/{len(candidates)}", url=url, parameter=parameter)
                self._extend_findings(all_findings, [finding.to_dict() for finding in results], max_raw_findings, record)
                completed += 1
                record.summary["active_validation_progress"] = {
                    "completed": completed,
                    "total": total_units,
                    "candidate_index": candidate_index,
                    "url": url,
                    "parameter": parameter,
                }
                self._set_progress(record, "active-validation", completed / total_units)
                scan_registry.save(record.id)
                if self._should_short_circuit(record):
                    for task in tasks:
                        task.cancel()
                    break
        finally:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _run_form_validation(
        self,
        record: ScanRecord,
        form_attack_engine: FormAttackEngine,
        forms: list[Any],
        all_findings: list[dict[str, Any]],
        max_raw_findings: int,
        concurrency: int,
    ) -> None:
        semaphore = asyncio.Semaphore(max(1, concurrency))

        async def run_form(idx: int, form: Any):
            async with semaphore:
                return idx, form, await form_attack_engine.test_form(form)

        tasks = [asyncio.create_task(run_form(idx, form)) for idx, form in enumerate(forms, start=1)]
        completed = 0
        try:
            for future in asyncio.as_completed(tasks):
                await scan_registry.checkpoint(record.id)
                try:
                    idx, form, results = await future
                except Exception as exc:
                    record.log("warning", "Form validation task failed", error=str(exc))
                    completed += 1
                    self._set_progress(record, "form-validation", completed / max(1, len(forms)))
                    continue
                record.status = "running"
                record.phase = f"form-{idx}-of-{len(forms)}"
                field_names = ", ".join(field.get("name", "") for field in form.fields[:5] if field.get("name"))
                record.log("request", f"Testing discovered form {idx}/{len(forms)}", url=form.action, method=form.method, fields=field_names)
                self._extend_findings(all_findings, [finding.to_dict() for finding in results], max_raw_findings, record)
                completed += 1
                record.summary["form_validation_progress"] = {
                    "completed": completed,
                    "total": max(1, len(forms)),
                    "form_index": idx,
                    "action": form.action,
                    "method": form.method,
                }
                self._set_progress(record, "form-validation", completed / max(1, len(forms)))
                scan_registry.save(record.id)
                if self._should_short_circuit(record):
                    for task in tasks:
                        task.cancel()
                    break
        finally:
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _on_port_progress(
        self,
        record: ScanRecord,
        completed: int,
        total: int,
        port: int,
        row: dict[str, Any] | None,
    ) -> None:
        self._set_progress(record, "port-assessment", completed / max(1, total))
        record.phase = f"port-{completed}-of-{total}"
        record.summary["port_probe_progress"] = {
            "completed": completed,
            "total": total,
            "current_port": port,
            "open_ports_found": record.summary.get("open_ports_count", 0),
        }
        if row is not None:
            record.log("info", f"Checked port {port}: open", service=row.get("service"))
        scan_registry.save(record.id)
        flush_every = 8
        if completed >= total or completed % flush_every == 0 or row is not None:
            await scan_registry.checkpoint(record.id)

    def _on_crawl_progress(self, record: ScanRecord, completed: int, total: int, page: str) -> None:
        self._set_progress(record, "crawling", completed / max(1, total))
        record.phase = f"crawl-{completed}-of-{total}"
        record.summary["crawl_progress"] = {
            "completed": completed,
            "total": total,
            "current_page": page,
        }

def severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        sev = str(finding.get("severity", "info")).lower()
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def ml_summary(findings: list[dict[str, Any]]) -> dict[str, Any]:
    severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    confidence: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    model = "local-centroid-v1"
    model_version = "builtin-1"
    for finding in findings:
        classification = finding.get("classification") or {}
        predicted_severity = str(classification.get("predicted_severity") or "").lower()
        predicted_confidence = str(classification.get("predicted_confidence") or "").lower()
        model = str(classification.get("model") or model)
        model_version = str(classification.get("model_version") or model_version)
        if predicted_severity in severity:
            severity[predicted_severity] += 1
        if predicted_confidence in confidence:
            confidence[predicted_confidence] += 1
    return {
        "model": model,
        "model_version": model_version,
        "sample_count": len(findings),
        "severity_distribution": severity,
        "confidence_distribution": confidence,
    }


def verify_finding_signal(finding: dict[str, Any]) -> tuple[bool, str]:
    category = str(finding.get("category") or "").lower()
    confidence = str(finding.get("confidence") or "low").lower()
    classification = finding.get("classification") or {}
    predicted_confidence = str(classification.get("predicted_confidence") or "low").lower()
    evidence = finding.get("evidence") or {}
    notes = [str(item).lower() for item in (evidence.get("notes") or [])]
    status_code = int(evidence.get("status_code") or 0)
    tags = {str(tag).lower() for tag in (finding.get("tags") or [])}

    if status_code >= 500 and category not in {"sqli", "nosql-injection", "ldap-injection"}:
        return False, "Suppressed because only an unstable server-error response was observed."

    if category in {"csrf", "host-header-injection"} and confidence == "low":
        return False, "Suppressed low-confidence heuristic until stronger verification evidence is available."

    if category == "file-upload":
        retrievable = any("retrievable at " in note or "uploaded file exposed at " in note for note in notes)
        corroborated = any("accepted upload variant" in note or "returned upload reference" in note for note in notes)
        if not retrievable and not corroborated:
            return False, "Suppressed file-upload signal without retrievability or acceptance corroboration."
        if confidence == "low" and predicted_confidence == "low" and not retrievable:
            return False, "Suppressed low-confidence upload posture finding lacking direct retrievability."

    if category == "idor" and ("heuristic" in tags or confidence == "low") and predicted_confidence == "low":
        stronger_proof = any("sibling resource response matched" in note or "near-identical object response" in note for note in notes)
        if not stronger_proof:
            return False, "Suppressed low-confidence IDOR heuristic lacking stronger authorization proof."

    if category == "nosql-injection" and "heuristic" in tags and predicted_confidence == "low":
        return False, "Suppressed low-confidence NoSQL anomaly lacking database-specific confirmation."

    if category in {"xss", "html-injection"}:
        if not any("reflection context:" in note for note in notes):
            return False, "Suppressed reflection finding without a stable response context classification."
        if confidence == "low" and predicted_confidence == "low":
            return False, "Suppressed low-confidence reflection finding after verification review."

    if category in {"api-surface", "api-security"} and confidence == "low" and predicted_confidence == "low":
        api_corroborated = any("options allow" in note or "malformed json accepted" in note or "schema security missing" in note for note in notes)
        if not api_corroborated:
            return False, "Suppressed low-confidence API posture finding lacking corroborating validation evidence."

    if category in {"sqli", "command-injection", "lfi", "path-traversal", "ssrf", "ssti", "nosql-injection", "ldap-injection"}:
        corroborated = any(
            marker in note
            for marker in (
                "markers:",
                "error markers:",
                "delay exceeded",
                "materially changed",
                "reflection context:",
                "response similarity ratio:",
            )
            for note in notes
        )
        if not corroborated:
            return False, "Suppressed active finding without corroborating detector evidence."
        if category in {"sqli", "command-injection"}:
            return True, "Verified for reporting"
        if confidence == "low" and predicted_confidence == "low":
            return False, "Suppressed low-confidence active finding after verification review."

    return True, "Verified for reporting"


HIGH_VALUE_PARAMETER_NAMES = {
    "id",
    "item",
    "user",
    "account",
    "order",
    "product",
    "page",
    "file",
    "path",
    "url",
    "redirect",
    "next",
    "return",
    "dest",
    "query",
    "search",
    "q",
    "cmd",
    "exec",
    "command",
}

HIGH_VALUE_PATH_MARKERS = (
    "search",
    "query",
    "login",
    "account",
    "profile",
    "admin",
    "download",
    "export",
    "upload",
    "report",
    "api",
)


def prioritize_parameterized_candidates(rows: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    ranked = sorted(rows, key=_parameterized_candidate_rank, reverse=True)
    seen: set[str] = set()
    ordered: list[dict[str, Any]] = []
    for row in ranked:
        url = str(row.get("url") or "")
        if not url or url in seen:
            continue
        seen.add(url)
        ordered.append(row)
        if len(ordered) >= limit:
            break
    return ordered


def _parameterized_candidate_rank(row: dict[str, Any]) -> tuple[int, int, int, int]:
    url = str(row.get("url") or "")
    parsed = urlparse(url)
    path = (parsed.path or "").lower()
    params = [name.lower() for name, _ in parse_qsl(parsed.query, keep_blank_values=True)]
    high_value_param_hits = sum(1 for name in params if name in HIGH_VALUE_PARAMETER_NAMES)
    path_hits = sum(1 for marker in HIGH_VALUE_PATH_MARKERS if marker in path)
    source = str(row.get("source") or "").lower()
    source_rank = {
        "crawl": 5,
        "form-get": 4,
        "javascript-inline": 3,
        "javascript-asset": 2,
    }.get(source, 1)
    return (
        high_value_param_hits,
        path_hits,
        source_rank,
        len(params),
    )


def dedupe_reportable_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    aggregated_categories = {
        "header-security",
        "header-security-posture",
        "cookie-security",
        "cors-misconfiguration",
        "cache-security",
        "clickjacking",
        "server-disclosure",
        "api-surface",
        "graphql-surface",
        "websocket-surface",
        "jwt-security",
        "xml-security",
        "authorization-posture",
    }

    grouped: dict[tuple[str, str, str | None], dict[str, Any]] = {}
    passive_seen: set[tuple[str, str, str]] = set()
    for finding in findings:
        category = str(finding.get("category") or "").lower()
        evidence = finding.get("evidence") or {}
        parameter = evidence.get("parameter")
        url = str(finding.get("url") or "")
        host = urlparse(url).netloc.lower()
        title = str(finding.get("title") or category)

        if category in aggregated_categories:
            passive_key = (category, host, title.lower())
            if passive_key in passive_seen:
                continue
            passive_seen.add(passive_key)

        key = (category, normalize_finding_url(url), title.lower() if category in aggregated_categories else parameter)
        current = grouped.get(key)
        if current is None or finding_rank(finding) > finding_rank(current):
            grouped[key] = finding
    return list(grouped.values())


def normalize_finding_url(url: str) -> str:
    parsed = urlparse(url)
    path = parsed.path or "/"
    return f"{parsed.scheme}://{parsed.netloc}{path}"


def finding_rank(finding: dict[str, Any]) -> tuple[int, float, int]:
    confidence = str(finding.get("confidence") or "low").lower()
    classification = finding.get("classification") or {}
    predicted_confidence = str(classification.get("predicted_confidence") or "low").lower()
    evidence = finding.get("evidence") or {}
    note_count = len(evidence.get("notes") or [])
    confidence_order = {"confirmed": 4, "high": 3, "medium": 2, "low": 1, "false-positive": 0}
    return (
        max(confidence_order.get(confidence, 1), confidence_order.get(predicted_confidence, 1)),
        float(finding.get("risk_score", 0.0) or 0.0),
        note_count,
    )





def finding_family_trends(findings: list[dict[str, Any]]) -> dict[str, int]:
    rows: dict[str, int] = {}
    for finding in findings:
        family = str(finding.get("owasp_category") or finding.get("category") or "other").strip() or "other"
        rows[family] = rows.get(family, 0) + 1
    return dict(sorted(rows.items(), key=lambda item: (-item[1], item[0])))


def attack_surface_inventory(record: ScanRecord) -> dict[str, Any]:
    summary = record.summary or {}
    advanced = summary.get("advanced_abuse_review") or {}
    authz = summary.get("authorization_posture") or {}
    return {
        "pages_discovered": int(summary.get("pages_discovered", 0) or 0),
        "forms_discovered": int(summary.get("forms_discovered", 0) or 0),
        "parameterized_candidates": int(summary.get("parameterized_candidates", 0) or 0),
        "javascript_assets_discovered": int(summary.get("javascript_assets_discovered", 0) or 0),
        "javascript_routes_discovered": int(summary.get("javascript_routes_discovered", 0) or 0),
        "surface_probe_pages_reviewed": int(summary.get("surface_probe_pages_reviewed", 0) or 0),
        "passive_pages_reviewed": int(summary.get("passive_pages_reviewed", 0) or 0),
        "resource_route_count": int(authz.get("resource_route_count", 0) or 0),
        "sensitive_route_count": int(authz.get("sensitive_route_count", 0) or 0),
        "api_route_candidates": int(advanced.get("api_route_candidates", 0) or 0),
        "upload_surfaces": int(advanced.get("upload_surfaces", 0) or 0),
        "parameterized_surfaces": int(advanced.get("parameterized_surfaces", 0) or 0),
    }

