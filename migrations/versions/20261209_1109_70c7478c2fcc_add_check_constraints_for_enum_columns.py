"""add check constraints for enum columns

Revision ID: 70c7478c2fcc
Revises: 9df31dc1bac1
Create Date: 2026-12-09 11:09:52.217223

Alembic's autogenerate does not compare CHECK constraints embedded in
`sa.Enum(create_constraint=True)`, so this migration is hand-written. The
constraint names match what SQLAlchemy generates via the naming convention
(ck_%(table_name)s_%(constraint_name)s), keeping migrations and the test
suite's create_all identical.

"""
from collections.abc import Sequence

from alembic import op

revision: str = "70c7478c2fcc"
down_revision: str | None = "9df31dc1bac1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_check_constraint(
        "ck_users_userrole",
        "users",
        "role IN ('user', 'admin')",
    )
    op.create_check_constraint(
        "ck_auth_tokens_tokenpurpose",
        "auth_tokens",
        "purpose IN ('email_verification', 'password_reset')",
    )


def downgrade() -> None:
    op.drop_check_constraint("ck_auth_tokens_tokenpurpose", "auth_tokens")
    op.drop_check_constraint("ck_users_userrole", "users")
