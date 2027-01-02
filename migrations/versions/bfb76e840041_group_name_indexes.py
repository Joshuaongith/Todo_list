"""group name indexes

Revision ID: bfb76e840041
Revises: 8ed685ede586
Create Date: 2027-01-02 05:39:19.480210

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'bfb76e840041'
down_revision = '8ed685ede586'
branch_labels = None
depends_on = None


def upgrade():
    op.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_custom_group_user_name_ci "
        "ON task_groups (user_id, lower(name)) WHERE user_id IS NOT NULL"
    )
    op.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_default_group_name_ci "
        "ON task_groups (lower(name)) WHERE user_id IS NULL"
    )


def downgrade():
    op.execute("DROP INDEX IF EXISTS uq_default_group_name_ci")
    op.execute("DROP INDEX IF EXISTS uq_custom_group_user_name_ci")