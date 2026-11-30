"""Validate an immutable research case in memory."""

from typing import Self

from pydantic import model_validator

from .models import (
    AnalystAssessment,
    ArtifactBlob,
    ArtifactReceipt,
    Claim,
    DomainModel,
    Evidence,
    Finding,
    IdentityAttribute,
    IdentityContext,
    Observation,
    ProtocolMessage,
    ReceiptOccurrenceLink,
    SourceRecordOccurrence,
    Text,
)


class ResearchCase(DomainModel):
    case: Text
    blobs: tuple[ArtifactBlob, ...] = ()
    receipts: tuple[ArtifactReceipt, ...] = ()
    occurrences: tuple[SourceRecordOccurrence, ...] = ()
    receipt_occurrence_links: tuple[ReceiptOccurrenceLink, ...] = ()
    messages: tuple[ProtocolMessage, ...] = ()
    evidence: tuple[Evidence, ...] = ()
    contexts: tuple[IdentityContext, ...] = ()
    observations: tuple[Observation, ...] = ()
    claims: tuple[Claim, ...] = ()
    assessments: tuple[AnalystAssessment, ...] = ()
    findings: tuple[Finding, ...] = ()

    @model_validator(mode="after")
    def validate_links(self) -> Self:
        indexes = {}
        for field in type(self).model_fields:
            if field == "case":
                continue
            items = getattr(self, field)
            indexes[field] = {item.id: item for item in items}
            if len(indexes[field]) != len(items):
                raise ValueError(f"duplicate identity in {field}")

        def require(collection: str, *ids: str) -> None:
            if any(key not in indexes[collection] for key in ids):
                raise ValueError(f"missing reference to {collection}")

        for receipt in self.receipts:
            require("blobs", receipt.blob_id)
            if receipt.case != self.case:
                raise ValueError("receipt belongs to another case")
        for occurrence in self.occurrences:
            require("blobs", occurrence.blob_id)
            if occurrence.case != self.case:
                raise ValueError("occurrence belongs to another case")
        linked = set()
        for link in self.receipt_occurrence_links:
            require("receipts", link.receipt_id)
            require("occurrences", link.occurrence_id)
            receipt = indexes["receipts"][link.receipt_id]
            row = indexes["occurrences"][link.occurrence_id]
            if receipt.blob_id != row.blob_id:
                raise ValueError("receipt and occurrence refer to different blobs")
            linked.add(row.id)
        if linked != indexes["occurrences"].keys():
            raise ValueError("occurrence lacks receipt provenance")
        for message in self.messages:
            require("occurrences", *message.occurrence_ids)
        for item in self.evidence:
            require("occurrences", item.occurrence_id)
        for context in self.contexts:
            for _, attr in context:
                if isinstance(attr, IdentityAttribute):
                    require("evidence", *attr.evidence_ids)
            for jwt_claim in context.jwt_claims:
                require("evidence", *jwt_claim.evidence_ids)
        for observation in self.observations:
            require("messages", *observation.message_ids)
            require("contexts", *observation.context_ids)
            require("evidence", *observation.evidence_ids)
            require("occurrences", *observation.additional_occurrence_ids)
            sources = {
                indexes["evidence"][key].occurrence_id
                for key in observation.evidence_ids
            }
            allowed = set(observation.additional_occurrence_ids)
            for key in observation.message_ids:
                occurrences = indexes["messages"][key].occurrence_ids
                if sources.isdisjoint(occurrences):
                    raise ValueError("observation lacks evidence for a linked message")
                allowed.update(occurrences)
            if observation.message_ids or observation.additional_occurrence_ids:
                if not sources <= allowed:
                    raise ValueError("observation evidence has undeclared source")
        for claim in self.claims:
            require("observations", *claim.observation_ids)
            require("evidence", *claim.evidence_ids, *claim.opposing_evidence_ids)
            sources = {
                indexes["evidence"][item].occurrence_id
                for key in claim.observation_ids
                for item in indexes["observations"][key].evidence_ids
            }
            for key in (*claim.evidence_ids, *claim.opposing_evidence_ids):
                if indexes["evidence"][key].occurrence_id not in sources:
                    raise ValueError("claim evidence outside observation provenance")
        for assessment in self.assessments:
            require("claims", *assessment.claim_ids)
        for finding in self.findings:
            require("claims", *finding.claim_ids)
            if finding.assessment_id:
                require("assessments", finding.assessment_id)
                assessment = indexes["assessments"][finding.assessment_id]
                if not set(finding.claim_ids).issubset(assessment.claim_ids):
                    raise ValueError("assessment does not cover finding")
                if (
                    finding.status == "Confirmed Vulnerability"
                    and assessment.decision != "confirmed"
                ):
                    raise ValueError("assessment does not confirm finding")
        return self

    def record_occurrence(
        self, receipt_id: str, locator_profile: str, position: int
    ) -> tuple[Self, SourceRecordOccurrence]:
        receipt = next((r for r in self.receipts if r.id == receipt_id), None)
        if receipt is None:
            raise ValueError("missing reference to receipts")
        row = SourceRecordOccurrence(
            case=self.case,
            blob_id=receipt.blob_id,
            locator_profile=locator_profile,
            position=position,
        )
        stored = next((r for r in self.occurrences if r.id == row.id), None)
        link = ReceiptOccurrenceLink(receipt_id=receipt.id, occurrence_id=row.id)
        if stored is not None and link in self.receipt_occurrence_links:
            return self, stored
        fields = dict(self)
        if stored is None:
            fields["occurrences"] = (*self.occurrences, row)
        fields["receipt_occurrence_links"] = (*self.receipt_occurrence_links, link)
        return type(self)(**fields), stored or row

    def register(
        self, raw: bytes, source: str, key: str | None = None
    ) -> tuple[Self, ArtifactReceipt]:
        blob = ArtifactBlob.from_bytes(raw)
        kwargs = {} if key is None else {"registration_key": key}
        receipt = ArtifactReceipt(
            case=self.case, blob_id=blob.id, source=source, **kwargs
        )
        for previous in self.receipts:
            if previous.id == receipt.id:
                if previous.blob_id != blob.id or previous.source != receipt.source:
                    raise ValueError(
                        "registration key already bound to another receipt"
                    )
                return self, previous
        blobs = (
            self.blobs
            if any(b.id == blob.id for b in self.blobs)
            else (*self.blobs, blob)
        )
        fields = dict(self)
        fields.update(blobs=blobs, receipts=(*self.receipts, receipt))
        return type(self)(**fields), receipt
