"""读取 `materials/` 中的本地合成资料。

资料表只描述事实，不包含判断；判断见 `identity.engine`。
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MATERIALS = Path(__file__).resolve().parents[1] / "materials"


@dataclass(frozen=True)
class Person:
    id: str
    agency: str
    subject: str
    credential: str
    shift: str


@dataclass(frozen=True)
class Venue:
    id: str
    agencies: tuple[str, ...]
    admission: str

    def serves(self, agency: str) -> bool:
        return agency in self.agencies


@dataclass(frozen=True)
class Knowledge:
    id: str
    venue: str
    checkpoint: str
    knowledge_time: int


@dataclass(frozen=True)
class Admission:
    id: str
    venue: str
    person: str
    credential: str
    requested: int
    happened: int | None
    checkpoint: str


@dataclass
class Materials:
    people: dict[str, Person]
    venues: dict[str, Venue]
    knowledge: list[Knowledge]
    admissions: list[Admission]

    def person(self, person_id: str) -> Person:
        try:
            return self.people[person_id]
        except KeyError as exc:
            raise KeyError(f"unknown person {person_id}") from exc

    def venue(self, venue_id: str) -> Venue:
        try:
            return self.venues[venue_id]
        except KeyError as exc:
            raise KeyError(f"unknown venue {venue_id}") from exc

    def subject_person(self, subject: str) -> Person | None:
        for person in self.people.values():
            if person.subject == subject:
                return person
        return None

    def credential_people(self, credential: str) -> list[Person]:
        return [p for p in self.people.values() if p.credential == credential]

    def known_by(self, venue_id: str) -> list[Knowledge]:
        return [k for k in self.knowledge if k.venue == venue_id]

    def knowledge_time(self, venue_id: str, checkpoint_id: str) -> int | None:
        times = [
            k.knowledge_time
            for k in self.knowledge
            if k.venue == venue_id and k.checkpoint == checkpoint_id
        ]
        return min(times) if times else None


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_materials(root: Path | str = MATERIALS) -> Materials:
    root = Path(root)
    people = {
        row["id"]: Person(
            id=row["id"],
            agency=row["agency"],
            subject=row["subject"],
            credential=row["credential"],
            shift=row["shift"],
        )
        for row in _read(root / "personnel.json")
    }
    venues = {
        row["id"]: Venue(
            id=row["id"],
            agencies=tuple(row["agency"]),
            admission=row["admission"],
        )
        for row in _read(root / "venues.json")
    }
    knowledge = [
        Knowledge(
            id=row["id"],
            venue=row["venue"],
            checkpoint=row["checkpoint"],
            knowledge_time=row["knowledge_time"],
        )
        for row in _read(root / "observations.json")
    ]
    admissions = [
        Admission(
            id=row["id"],
            venue=row["venue"],
            person=row["person"],
            credential=row["credential"],
            requested=row["requested"],
            happened=row["happened"],
            checkpoint=row["checkpoint"],
        )
        for row in _read(root / "admissions.json")
    ]
    return Materials(
        people=people, venues=venues, knowledge=knowledge, admissions=admissions
    )
