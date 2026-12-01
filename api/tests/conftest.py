"""Test fixtures. Runs on SQLite by default; set SP_TEST_DATABASE_URL to run on PostgreSQL."""

import os
import tempfile
from collections.abc import Iterator
from datetime import UTC, date, datetime
from pathlib import Path

_tmp = Path(tempfile.mkdtemp(prefix="sp-tests-"))
os.environ["SP_DATABASE_URL"] = os.environ.get("SP_TEST_DATABASE_URL", f"sqlite:///{_tmp / 'test.db'}")
os.environ["SP_ENVIRONMENT"] = "test"
os.environ["SP_BCRYPT_ROUNDS"] = "4"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

import app.models  # noqa: E402, F401
from app.db import Base, get_engine, get_sessionmaker  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import Tenant, User  # noqa: E402
from app.security import hash_password  # noqa: E402
from app.services.scoring import TenantData, load_tenant_data  # noqa: E402
from app.services.seed import load_sample, sample_document  # noqa: E402

FIXED_DATE = date(2026, 12, 1)
PASSWORD = sample_document()["sample_password"]


@pytest.fixture(autouse=True)
def schema() -> Iterator[None]:
    engine = get_engine()
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield
    Base.metadata.drop_all(engine)


@pytest.fixture
def db() -> Iterator[Session]:
    session = get_sessionmaker()()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def sample(db: Session) -> Tenant:
    """Sample tenant loaded relative to today, as the CLI does (used by API tests)."""
    return load_sample(db)


@pytest.fixture
def fixed_data(db: Session) -> TenantData:
    """Sample tenant pinned to a fixed date so figures are exactly reproducible."""
    tenant = load_sample(db, as_of=FIXED_DATE)
    return load_tenant_data(db, tenant, FIXED_DATE)


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app())


def login(
    client: TestClient, email: str, tenant: str = "brightpath", password: str = PASSWORD
) -> dict[str, str]:
    res = client.post("/api/v1/auth/login", json={"tenant": tenant, "email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


@pytest.fixture
def other_tenant(db: Session) -> Tenant:
    tenant = Tenant(slug="otherco", name="Other Co (test)", created_at=datetime.now(UTC))
    db.add(tenant)
    db.flush()
    db.add(
        User(
            tenant_id=tenant.id,
            email="admin@otherco.example",
            display_name="Other admin",
            role="admin",
            password_hash=hash_password(PASSWORD),
        )
    )
    db.commit()
    return tenant
