from sqlalchemy import String, ForeignKey, DateTime, Enum as SQLAlchemyEnum, func
from datetime import datetime
from sqlalchemy.orm import Mapped, mapped_column, DeclarativeBase
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from uuid6 import uuid7
from pyd_models import UserRole
from uuid import UUID
class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    username: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        unique=True
    )

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid7,
        unique=True,
        index=True
    )

    key: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        unique=False
    )

    role: Mapped[UserRole] = mapped_column(
        SQLAlchemyEnum(
            UserRole,
            name="user_role",
            values_callable=lambda role_enum: [role.value for role in role_enum],
        ),
        default=UserRole.USER,
        nullable=False
    )

    email: Mapped[str] = mapped_column(
        nullable=False,
        unique=True
    )

    creation_date: Mapped[datetime] = mapped_column(
        nullable=False,
        server_default=func.now()
    )

class Log(Base):
    __tablename__ = "logs"

    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=False,
        index=True)

    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

    data: Mapped[dict] = mapped_column(
        JSONB,
        nullable=False
    )

    log_id: Mapped[UUID] = mapped_column(
    PG_UUID(as_uuid=True),
    primary_key=True,
    default=uuid7,
    nullable=False
)