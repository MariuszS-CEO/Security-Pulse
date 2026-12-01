"""Operator CLI: ``securitypulse migrate | load-sample | issue-token | serve``."""

import argparse
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from alembic.config import Config
from sqlalchemy import select

from alembic import command
from app.config import get_settings
from app.db import get_sessionmaker
from app.models import ApiToken, Tenant, User
from app.security import new_token

API_ROOT = Path(__file__).resolve().parent.parent


def migrate() -> None:
    cfg = Config(str(API_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(API_ROOT / "alembic"))
    command.upgrade(cfg, "head")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="securitypulse")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate", help="Apply database migrations")
    sample = sub.add_parser("load-sample", help="Load the fictional Brightpath Cloud sample tenant")
    sample.add_argument(
        "--replace", action="store_true", help="Delete and reload the sample tenant if present"
    )
    sample.add_argument("--allow-production", action="store_true")
    tok = sub.add_parser("issue-token", help="Issue a long-lived API token (e.g. for Power BI)")
    tok.add_argument("--tenant", required=True)
    tok.add_argument("--email", required=True)
    tok.add_argument("--days", type=int, default=90)
    tok.add_argument("--label", default="powerbi")
    serve = sub.add_parser("serve", help="Run the API with uvicorn")
    serve.add_argument("--host", default="0.0.0.0")  # noqa: S104 - container entrypoint
    serve.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)

    if args.cmd == "migrate":
        migrate()
        print("Database is at the latest revision.")
        return 0
    if args.cmd == "load-sample":
        if get_settings().environment == "production" and not args.allow_production:
            print("Refusing to load sample data in production (use --allow-production).", file=sys.stderr)
            return 2
        from app.services.seed import load_sample, sample_document

        with get_sessionmaker()() as db:
            try:
                tenant = load_sample(db, replace=args.replace)
            except ValueError as exc:
                print(f"{exc} (use --replace).", file=sys.stderr)
                return 1
        doc = sample_document()
        print(f"Loaded sample tenant '{tenant.slug}' ({tenant.name}). Sign in with any of:")
        for u in doc["users"]:
            print(f"  {u['email']:<34} {u['role']}")
        print(f"Sample password: {doc['sample_password']}")
        return 0
    if args.cmd == "issue-token":
        with get_sessionmaker()() as db:
            found = db.scalar(select(Tenant).where(Tenant.slug == args.tenant))
            user = (
                db.scalar(select(User).where(User.tenant_id == found.id, User.email == args.email.lower()))
                if found
                else None
            )
            if found is None or user is None:
                print("Unknown tenant or user.", file=sys.stderr)
                return 1
            token, digest = new_token()
            expires = datetime.now(UTC) + timedelta(days=args.days)
            db.add(
                ApiToken(
                    tenant_id=found.id,
                    user_id=user.id,
                    token_hash=digest,
                    label=args.label,
                    expires_at=expires,
                )
            )
            db.commit()
        print(f"Token for {user.email} ({user.role}), expires {expires:%Y-%m-%d}:\n{token}")
        return 0
    if args.cmd == "serve":
        import uvicorn

        uvicorn.run("app.main:app", host=args.host, port=args.port, proxy_headers=True)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
