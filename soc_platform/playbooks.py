"""Response playbooks: reusable checklists with tracked executions."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .models import Incident, Playbook, PlaybookStep, Severity, new_id, utcnow
from .validation import ValidationError

ACTIONS = ("manual", "isolate_host", "block_ip", "disable_account",
           "collect_logs", "notify", "snapshot", "reset_credentials")


def builtin_playbooks() -> list[Playbook]:
    return [
        Playbook("Brute force response", trigger="brute_force",
                 severity_min=Severity.HIGH,
                 description="Contain and investigate credential guessing.",
                 steps=[
                     PlaybookStep("Verify source", "Confirm the source IP and "
                                  "targeted accounts.", "collect_logs"),
                     PlaybookStep("Block source", "Block the source at the "
                                  "perimeter.", "block_ip"),
                     PlaybookStep("Check successes", "Look for any successful "
                                  "login from the source.", "manual"),
                     PlaybookStep("Reset credentials", "Force resets for "
                                  "targeted accounts.", "reset_credentials"),
                     PlaybookStep("Notify owners", "Inform account owners.",
                                  "notify", required=False),
                 ]),
        Playbook("Malware containment", trigger="malware",
                 severity_min=Severity.CRITICAL,
                 description="Isolate, preserve evidence, eradicate.",
                 steps=[
                     PlaybookStep("Isolate host", "Remove the host from the "
                                  "network.", "isolate_host"),
                     PlaybookStep("Snapshot", "Capture disk and memory state.",
                                  "snapshot"),
                     PlaybookStep("Collect logs", "Gather endpoint and network "
                                  "logs.", "collect_logs"),
                     PlaybookStep("Hunt hash", "Search the fleet for the same "
                                  "hash.", "manual"),
                     PlaybookStep("Eradicate", "Remove malware and verify.",
                                  "manual"),
                 ]),
        Playbook("Data exfiltration response", trigger="exfiltration",
                 severity_min=Severity.HIGH,
                 description="Stop the transfer and scope the loss.",
                 steps=[
                     PlaybookStep("Block destination", "Block the destination "
                                  "address.", "block_ip"),
                     PlaybookStep("Identify data", "Determine what left.",
                                  "collect_logs"),
                     PlaybookStep("Disable account", "Disable the involved "
                                  "account.", "disable_account"),
                     PlaybookStep("Notify leadership", "Escalate to incident "
                                  "commander.", "notify"),
                 ]),
        Playbook("Privilege escalation response", trigger="privilege_escalation",
                 severity_min=Severity.CRITICAL,
                 description="Revoke elevated access and audit its use.",
                 steps=[
                     PlaybookStep("Revoke privileges", "Remove the elevated "
                                  "role.", "disable_account"),
                     PlaybookStep("Audit actions", "Review everything done "
                                  "with the privileges.", "collect_logs"),
                     PlaybookStep("Rotate credentials", "Rotate affected "
                                  "credentials.", "reset_credentials"),
                 ]),
    ]


@dataclass
class PlaybookRun:
    playbook_id: str
    incident_id: str
    started_by: str
    started_at: datetime = field(default_factory=utcnow)
    completed_steps: dict[int, dict[str, Any]] = field(default_factory=dict)
    id: str = field(default_factory=lambda: new_id("run"))

    def progress(self, playbook: Playbook) -> dict[str, Any]:
        total = len(playbook.steps)
        done = len(self.completed_steps)
        required_total = sum(1 for s in playbook.steps if s.required)
        required_done = sum(1 for i, s in enumerate(playbook.steps)
                            if s.required and i in self.completed_steps)
        return {"done": done, "total": total,
                "percent": round(100 * done / total, 1) if total else 100.0,
                "required_done": required_done,
                "required_total": required_total,
                "complete": required_done == required_total}


class PlaybookEngine:
    def __init__(self, playbooks: list[Playbook] | None = None) -> None:
        self.playbooks: dict[str, Playbook] = {}
        self.runs: dict[str, PlaybookRun] = {}
        for playbook in playbooks or []:
            self.add(playbook)

    def add(self, playbook: Playbook) -> Playbook:
        for step in playbook.steps:
            if step.action not in ACTIONS:
                raise ValidationError(f"unknown playbook action: {step.action!r}")
        self.playbooks[playbook.id] = playbook
        return playbook

    def create(self, name: str, trigger: str, steps: list[dict[str, Any]],
               severity_min: Severity = Severity.MEDIUM,
               description: str = "") -> Playbook:
        if not steps:
            raise ValidationError("a playbook needs at least one step")
        return self.add(Playbook(
            name=name, trigger=trigger, severity_min=severity_min,
            description=description,
            steps=[PlaybookStep(**step) for step in steps]))

    def recommend(self, incident: Incident) -> list[Playbook]:
        text = f"{incident.title} {incident.description}".lower()
        recommended = []
        for playbook in self.playbooks.values():
            if incident.severity.rank < playbook.severity_min.rank:
                continue
            trigger_words = playbook.trigger.replace("_", " ")
            if playbook.trigger and (playbook.trigger in text.replace(" ", "_")
                                     or trigger_words in text):
                recommended.append(playbook)
        return recommended

    def start(self, playbook_id: str, incident_id: str,
              started_by: str) -> PlaybookRun:
        if playbook_id not in self.playbooks:
            raise ValidationError(f"unknown playbook: {playbook_id}")
        run = PlaybookRun(playbook_id=playbook_id, incident_id=incident_id,
                          started_by=started_by)
        self.runs[run.id] = run
        return run

    def complete_step(self, run_id: str, step_index: int, actor: str,
                      note: str = "") -> PlaybookRun:
        run = self.runs.get(run_id)
        if run is None:
            raise ValidationError(f"unknown playbook run: {run_id}")
        playbook = self.playbooks[run.playbook_id]
        if not 0 <= step_index < len(playbook.steps):
            raise ValidationError(f"step index out of range: {step_index}")
        run.completed_steps[step_index] = {
            "actor": actor, "note": note, "at": utcnow().isoformat(),
            "step": playbook.steps[step_index].name}
        return run

    def run_status(self, run_id: str) -> dict[str, Any]:
        run = self.runs[run_id]
        playbook = self.playbooks[run.playbook_id]
        return {"run_id": run.id, "playbook": playbook.name,
                "incident_id": run.incident_id,
                "started_by": run.started_by,
                "started_at": run.started_at.isoformat(),
                **run.progress(playbook)}
