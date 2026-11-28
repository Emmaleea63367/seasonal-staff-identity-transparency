"""本地演练命令行：核对材料、办理出示、安全复核与值班查询。

状态默认写入 `.identity-state.json`（已在 .gitignore 中忽略），资料文件不会被修改。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .assessment import assess
from .engine import IdentityService
from .wire import load_wire

DEFAULT_STATE = Path(".identity-state.json")


def _emit(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, default=str))


def _service(args: argparse.Namespace) -> IdentityService:
    return IdentityService.load(getattr(args, "state", DEFAULT_STATE))


def _save(args: argparse.Namespace, service: IdentityService) -> None:
    service.save(getattr(args, "state", DEFAULT_STATE))


def cmd_checkpoints(args: argparse.Namespace) -> int:
    wire = load_wire()
    assessment = assess(wire)
    rows = []
    for cid, item in sorted(assessment.trusted.items()):
        cp = item.checkpoint
        rows.append(
            {
                "id": cp.id,
                "agency": cp.agency,
                "size": cp.size,
                "published": cp.published,
                "witnesses": list(item.witnesses),
            }
        )
    _emit(
        {
            "trusted": rows,
            "conflicts": [
                {
                    "agency": c.agency,
                    "size": c.size,
                    "checkpoints": list(c.checkpoints),
                    "scope_start": c.earliest_index,
                    "first_difference": c.first_difference,
                    "established_at": c.established_at,
                }
                for c in assessment.conflicts
            ],
            "pending": assessment.pending,
            "untrusted": sorted(set(wire.checkpoints) - set(assessment.trusted)),
            "notes": assessment.notes,
        }
    )
    return 0


def cmd_venue(args: argparse.Namespace) -> int:
    service = _service(args)
    checks = service.venue_view(args.venue, args.at)
    _emit({agency: check.as_dict() for agency, check in checks.items()})
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    service = _service(args)
    relation = service.compare(args.old, args.new, venue=args.venue, at=args.at)
    _emit(
        {
            "old": relation.old,
            "new": relation.new,
            "kind": relation.kind,
            "evidence": relation.evidence,
        }
    )
    return 0


def cmd_decide(args: argparse.Namespace) -> int:
    service = _service(args)
    if args.admission:
        rows = [service.decide(args.admission, at=args.at)]
    else:
        rows = service.process_admissions(args.at)
    _save(args, service)
    _emit(rows)
    return 0


def cmd_present(args: argparse.Namespace) -> int:
    service = _service(args)
    _emit(
        service.present(
            args.venue, args.subject, args.credential, args.epoch, args.shift, at=args.at
        )
    )
    _save(args, service)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    service = _service(args)
    _emit(
        service.verify_presentation(
            args.venue, args.subject, args.credential, args.epoch, args.shift, at=args.at
        ).as_dict()
    )
    return 0


def cmd_duty(args: argparse.Namespace) -> int:
    _emit(_service(args).duty_report(at=args.at))
    return 0


def cmd_staff(args: argparse.Namespace) -> int:
    _emit(_service(args).staff_status(args.subject))
    return 0


def cmd_recover(args: argparse.Namespace) -> int:
    service = _service(args)
    if args.recredential:
        _emit(service.apply_recredential(at=args.at))
    elif args.apply:
        _emit(service.apply_recovery(at=args.at))
    else:
        _emit([r.as_dict() for r in service.evaluate_recovery(args.at)])
    _save(args, service)
    return 0


def cmd_schedule(args: argparse.Namespace) -> int:
    _emit(_service(args).schedule(args.venue, args.agency))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="identity", description="临时工作人员证件核验演练")
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE, help="状态文件")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_at(p: argparse.ArgumentParser) -> None:
        p.add_argument("--at", type=int, default=None, help="营业日分钟数")

    p = sub.add_parser("checkpoints", help="列出受信检查点与冲突")
    p.set_defaults(func=cmd_checkpoints)

    p = sub.add_parser("venue", help="某场馆按机构看到的目录版本")
    p.add_argument("venue")
    add_at(p)
    p.set_defaults(func=cmd_venue)

    p = sub.add_parser("compare", help="核对两个检查点是否同一序列的扩展")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--venue")
    add_at(p)
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser("decide", help="办理待办的上岗请求")
    p.add_argument("admission", nargs="?")
    add_at(p)
    p.set_defaults(func=cmd_decide)

    p = sub.add_parser("present", help="受理一次证件出示并留存")
    p.add_argument("--venue", required=True)
    p.add_argument("--subject", required=True)
    p.add_argument("--credential", required=True)
    p.add_argument("--epoch", type=int, required=True)
    p.add_argument("--shift", required=True)
    add_at(p)
    p.set_defaults(func=cmd_present)

    p = sub.add_parser("verify", help="只核验、不落记录")
    p.add_argument("--venue", required=True)
    p.add_argument("--subject", required=True)
    p.add_argument("--credential", required=True)
    p.add_argument("--epoch", type=int, required=True)
    p.add_argument("--shift", required=True)
    add_at(p)
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("duty", help="值班员查看限制、缺料与待复核决定")
    add_at(p)
    p.set_defaults(func=cmd_duty)

    p = sub.add_parser("staff", help="工作人员查看自己的下一步")
    p.add_argument("subject")
    p.set_defaults(func=cmd_staff)

    p = sub.add_parser("recover", help="检查或办理修订发布与独立复核后的恢复")
    p.add_argument("--apply", action="store_true")
    p.add_argument("--recredential", action="store_true", help="重新核定受影响人员证件")
    add_at(p)
    p.set_defaults(func=cmd_recover)

    p = sub.add_parser("schedule", help="排除其他机构身份资料后的本机构排班")
    p.add_argument("--venue", required=True)
    p.add_argument("--agency", required=True)
    p.set_defaults(func=cmd_schedule)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (KeyError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False))
        return 2


if __name__ == "__main__":
    sys.exit(main())
