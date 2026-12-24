"""GitHub sources: repo fields; sha256/size known only after download

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-24 06:00:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '0003'
down_revision: Union[str, Sequence[str], None] = '0002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('sources', schema=None) as batch_op:
        batch_op.add_column(sa.Column('repo_url', sa.String(length=300), nullable=True))
        batch_op.add_column(sa.Column('repo_branch', sa.String(length=200), nullable=True))
        batch_op.add_column(sa.Column('commit_sha', sa.String(length=40), nullable=True))
        batch_op.alter_column('sha256', existing_type=sa.String(length=64), nullable=True)
        batch_op.alter_column('size_bytes', existing_type=sa.Integer(), nullable=True)


def downgrade() -> None:
    # Sources whose download never finished have no hash/size; they cannot satisfy NOT NULL.
    op.execute("UPDATE sources SET sha256 = '' WHERE sha256 IS NULL")
    op.execute("UPDATE sources SET size_bytes = 0 WHERE size_bytes IS NULL")
    with op.batch_alter_table('sources', schema=None) as batch_op:
        batch_op.alter_column('size_bytes', existing_type=sa.Integer(), nullable=False)
        batch_op.alter_column('sha256', existing_type=sa.String(length=64), nullable=False)
        batch_op.drop_column('commit_sha')
        batch_op.drop_column('repo_branch')
        batch_op.drop_column('repo_url')
