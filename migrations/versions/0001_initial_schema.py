from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column("email", sa.Text(), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column(
            "preferred_language",
            sa.Text(),
            server_default="en",
            nullable=False,
        ),
        sa.Column("created_at", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.Text(), nullable=False),
    )
    op.create_index(
        "users_email_ci_unique_idx",
        "users",
        [sa.text("lower(email)")],
        unique=True,
    )

    op.create_table(
        "quiz_attempts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("learner_id", sa.Text(), nullable=False),
        sa.Column("category", sa.Text(), nullable=False),
        sa.Column("score", sa.Integer(), nullable=False),
        sa.Column("total", sa.Integer(), nullable=False),
        sa.Column("percentage", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.CheckConstraint("score >= 0", name="quiz_attempts_score_nonnegative"),
        sa.CheckConstraint("total > 0", name="quiz_attempts_total_positive"),
        sa.CheckConstraint(
            "percentage BETWEEN 0 AND 100",
            name="quiz_attempts_percentage_range",
        ),
    )
    op.create_index(
        "quiz_attempts_learner_category_idx",
        "quiz_attempts",
        ["learner_id", "category", "created_at"],
    )
    op.create_index(
        "quiz_attempts_user_idx",
        "quiz_attempts",
        ["user_id", "created_at"],
    )

    op.create_table(
        "learning_progress",
        sa.Column("learner_id", sa.Text(), primary_key=True),
        sa.Column("category", sa.Text(), primary_key=True),
        sa.Column(
            "article_viewed",
            sa.Boolean(),
            server_default=sa.false(),
            nullable=False,
        ),
        sa.Column("quiz_attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("best_percentage", sa.Integer(), nullable=True),
        sa.Column("latest_percentage", sa.Integer(), nullable=True),
        sa.Column("updated_at", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.CheckConstraint(
            "quiz_attempts >= 0",
            name="learning_progress_quiz_attempts_nonnegative",
        ),
        sa.CheckConstraint(
            "best_percentage IS NULL OR best_percentage BETWEEN 0 AND 100",
            name="learning_progress_best_percentage_range",
        ),
        sa.CheckConstraint(
            "latest_percentage IS NULL OR latest_percentage BETWEEN 0 AND 100",
            name="learning_progress_latest_percentage_range",
        ),
    )
    op.create_index(
        "learning_progress_user_idx",
        "learning_progress",
        ["user_id", "category"],
    )

    op.create_table(
        "scan_history",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("category", sa.Text(), nullable=False),
        sa.Column("scan_type", sa.Text(), server_default="legacy", nullable=False),
        sa.Column("risk_level", sa.Text(), nullable=False),
        sa.Column("risk_group", sa.Text(), nullable=False),
        sa.Column(
            "result_summary",
            sa.Text(),
            server_default="Historical scan; report unavailable.",
            nullable=False,
        ),
        sa.Column("report_json", sa.Text(), nullable=True),
        sa.Column("created_at", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=True),
        sa.CheckConstraint(
            "category IN ('phishing', 'digital_arrest', 'malicious_application')",
            name="scan_history_category_allowed",
        ),
        sa.CheckConstraint(
            "scan_type IN ('url', 'qr', 'digital_arrest', "
            "'malicious_application', 'legacy')",
            name="scan_history_type_allowed",
        ),
        sa.CheckConstraint(
            "risk_level IN ('low', 'medium', 'high', 'critical', "
            "'unknown', 'not_assessed')",
            name="scan_history_risk_level_allowed",
        ),
        sa.CheckConstraint(
            "risk_group IN ('safe', 'suspicious', 'high_risk', 'unclassified')",
            name="scan_history_risk_group_allowed",
        ),
    )
    op.create_index(
        "scan_history_created_idx",
        "scan_history",
        ["created_at", sa.text("id DESC")],
    )
    op.create_index(
        "scan_history_user_idx",
        "scan_history",
        ["user_id", "created_at"],
    )
    op.create_index(
        "scan_history_user_type_idx",
        "scan_history",
        ["user_id", "scan_type", sa.text("created_at DESC"), sa.text("id DESC")],
    )
    op.create_index(
        "scan_history_user_created_idx",
        "scan_history",
        ["user_id", sa.text("created_at DESC"), sa.text("id DESC")],
    )


def downgrade() -> None:
    op.drop_index("scan_history_user_created_idx", table_name="scan_history")
    op.drop_index("scan_history_user_type_idx", table_name="scan_history")
    op.drop_index("scan_history_user_idx", table_name="scan_history")
    op.drop_index("scan_history_created_idx", table_name="scan_history")
    op.drop_table("scan_history")
    op.drop_index("learning_progress_user_idx", table_name="learning_progress")
    op.drop_table("learning_progress")
    op.drop_index("quiz_attempts_user_idx", table_name="quiz_attempts")
    op.drop_index(
        "quiz_attempts_learner_category_idx",
        table_name="quiz_attempts",
    )
    op.drop_table("quiz_attempts")
    op.drop_index("users_email_ci_unique_idx", table_name="users")
    op.drop_table("users")
