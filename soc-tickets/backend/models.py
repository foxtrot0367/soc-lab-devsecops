from datetime import datetime, timezone
from enum import StrEnum
from typing import Optional
from sqlalchemy import Column, Text
from sqlmodel import SQLModel, Field, Relationship
import uuid


def utcnow() -> datetime:
    """Fecha actual en UTC con zona horaria (las columnas son timestamptz)."""
    return datetime.now(timezone.utc)


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class TicketStatus(StrEnum):
    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    ESCALATED = "ESCALATED"
    PENDING = "PENDING"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class TicketCategory(StrEnum):
    SECURITY_BREACH = "SECURITY_BREACH"
    MALWARE = "MALWARE"
    PHISHING = "PHISHING"
    UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    DDOS = "DDOS"
    VULNERABILITY = "VULNERABILITY"
    INSIDER_THREAT = "INSIDER_THREAT"
    COMPLIANCE = "COMPLIANCE"
    NETWORK_ANOMALY = "NETWORK_ANOMALY"
    ENDPOINT = "ENDPOINT"
    OTHER = "OTHER"


class UserRole(StrEnum):
    REQUESTER = "REQUESTER"  # solicita ayuda: solo ve sus propios tickets
    AGENT = "AGENT"          # atiende tickets
    ADMIN = "ADMIN"          # gestiona usuarios y configuración


class TicketSource(StrEnum):
    WEB = "WEB"
    CLI = "CLI"
    EMAIL = "EMAIL"
    WEBHOOK = "WEBHOOK"
    FORM = "FORM"


class AuditAction(StrEnum):
    CREATE = "CREATE"
    UPDATE = "UPDATE"
    DELETE = "DELETE"
    ASSIGN = "ASSIGN"
    ESCALATE = "ESCALATE"
    RESOLVE = "RESOLVE"
    COMMENT = "COMMENT"
    AI_CLASSIFY = "AI_CLASSIFY"
    LOGIN = "LOGIN"
    LOGOUT = "LOGOUT"
    TRANSITION = "TRANSITION"
    CLAIM = "CLAIM"


# Alias: workflow.py y ticket_service.py hablan de `Role`; el rol real es `UserRole`
Role = UserRole


# ─── User ────────────────────────────────────────────────────────────────────

class UserBase(SQLModel):
    username: str = Field(index=True, unique=True, max_length=64)
    email: str = Field(unique=True, max_length=128)
    full_name: str = Field(max_length=128)
    role: UserRole = UserRole.REQUESTER
    is_active: bool = True


class User(UserBase, table=True):
    __tablename__ = "users"
    id: Optional[int] = Field(default=None, primary_key=True)
    hashed_password: str
    created_at: datetime = Field(default_factory=utcnow)
    tickets: list["Ticket"] = Relationship(
        back_populates="assignee",
        sa_relationship_kwargs={"foreign_keys": "[Ticket.assignee_id]"},
    )
    requested_tickets: list["Ticket"] = Relationship(
        back_populates="requester",
        sa_relationship_kwargs={"foreign_keys": "[Ticket.requester_id]"},
    )
    audit_logs: list["AuditLog"] = Relationship(back_populates="user")


class UserCreate(UserBase):
    # bcrypt solo procesa los primeros 72 bytes: se rechaza lo más largo en lugar de truncarlo
    password: str = Field(min_length=10, max_length=72)


class UserRead(UserBase):
    id: int
    created_at: datetime


# ─── Ticket ──────────────────────────────────────────────────────────────────

class TicketBase(SQLModel):
    title: str = Field(max_length=256)
    description: str
    severity: Severity = Severity.MEDIUM
    category: TicketCategory = TicketCategory.OTHER
    source_ip: Optional[str] = Field(default=None, max_length=45)
    source_host: Optional[str] = Field(default=None, max_length=255)
    affected_assets: Optional[str] = Field(default=None)
    tags: Optional[str] = Field(default=None)
    source: TicketSource = Field(default=TicketSource.WEB)
    external_ref: Optional[str] = Field(default=None, max_length=255, index=True)


class Ticket(TicketBase, table=True):
    __tablename__ = "tickets"
    id: Optional[int] = Field(default=None, primary_key=True)
    ticket_id: str = Field(
        default_factory=lambda: f"SOC-{uuid.uuid4().hex[:8].upper()}",
        unique=True, index=True,
    )
    status: TicketStatus = Field(default=TicketStatus.OPEN)
    assignee_id: Optional[int] = Field(default=None, foreign_key="users.id")
    assignee: Optional[User] = Relationship(
        back_populates="tickets",
        sa_relationship_kwargs={"foreign_keys": "[Ticket.assignee_id]"},
    )
    requester_id: Optional[int] = Field(default=None, foreign_key="users.id", index=True)
    requester: Optional[User] = Relationship(
        back_populates="requested_tickets",
        sa_relationship_kwargs={"foreign_keys": "[Ticket.requester_id]"},
    )
    ai_summary: Optional[str] = Field(default=None)
    ai_suggested_actions: Optional[str] = Field(default=None)
    ai_confidence: Optional[float] = Field(default=None)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    resolved_at: Optional[datetime] = Field(default=None)
    sla_deadline: Optional[datetime] = Field(default=None)
    first_response_at: Optional[datetime] = Field(default=None)
    sla_paused_at: Optional[datetime] = Field(default=None)
    sla_paused_total_s: int = Field(default=0)
    comments: list["TicketComment"] = Relationship(back_populates="ticket")
    audit_logs: list["AuditLog"] = Relationship(back_populates="ticket")


class TicketCreate(TicketBase):
    pass


class TicketUpdate(SQLModel):
    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[TicketStatus] = None
    severity: Optional[Severity] = None
    category: Optional[TicketCategory] = None
    assignee_id: Optional[int] = None
    affected_assets: Optional[str] = None
    tags: Optional[str] = None


class TicketRead(TicketBase):
    id: int
    ticket_id: str
    status: TicketStatus
    assignee_id: Optional[int]
    requester_id: Optional[int]
    ai_summary: Optional[str]
    ai_suggested_actions: Optional[str]
    ai_confidence: Optional[float]
    created_at: datetime
    updated_at: datetime
    resolved_at: Optional[datetime]
    sla_deadline: Optional[datetime]
    first_response_at: Optional[datetime] = None
    sla_paused_at: Optional[datetime] = None
    sla_paused_total_s: int = 0


# ─── Ticket Comment ───────────────────────────────────────────────────────────

class TicketComment(SQLModel, table=True):
    __tablename__ = "ticket_comments"
    id: Optional[int] = Field(default=None, primary_key=True)
    ticket_id: int = Field(foreign_key="tickets.id")
    ticket: Optional[Ticket] = Relationship(back_populates="comments")
    author_id: Optional[int] = Field(default=None, foreign_key="users.id")
    content: str
    is_ai_generated: bool = False
    is_internal: bool = False
    created_at: datetime = Field(default_factory=utcnow)


class CommentCreate(SQLModel):
    content: str
    is_ai_generated: bool = False
    is_internal: bool = False


class CommentRead(SQLModel):
    id: int
    author_id: Optional[int]
    content: str
    is_ai_generated: bool
    is_internal: bool
    created_at: datetime


# ─── Attachments ──────────────────────────────────────────────────────────────

class TicketAttachment(SQLModel, table=True):
    __tablename__ = "ticket_attachments"
    id: Optional[int] = Field(default=None, primary_key=True)
    ticket_id: int = Field(foreign_key="tickets.id", index=True)
    uploader_id: Optional[int] = Field(default=None, foreign_key="users.id")
    filename: str = Field(max_length=200)                 # nombre mostrado (saneado)
    stored_name: str = Field(max_length=64, unique=True)  # nombre aleatorio en disco
    content_type: str = Field(max_length=100)             # decidido por el servidor, no por el cliente
    size: int
    created_at: datetime = Field(default_factory=utcnow)


class AttachmentRead(SQLModel):
    id: int
    filename: str
    content_type: str
    size: int
    uploader_id: Optional[int]
    created_at: datetime


# ─── Notification Outbox ──────────────────────────────────────────────────────

class NotificationOutbox(SQLModel, table=True):
    __tablename__ = "notification_outbox"
    id: Optional[int] = Field(default=None, primary_key=True)
    event: str = Field(max_length=64, index=True)
    ticket_id: int = Field(foreign_key="tickets.id", index=True)
    recipient_id: Optional[int] = Field(default=None, foreign_key="users.id")
    payload: Optional[str] = Field(default=None)
    status: str = Field(default="pending", max_length=16, index=True)
    attempts: int = Field(default=0)
    created_at: datetime = Field(default_factory=utcnow)
    sent_at: Optional[datetime] = Field(default=None)


# ─── Audit Log ───────────────────────────────────────────────────────────────

class AuditLog(SQLModel, table=True):
    __tablename__ = "audit_logs"
    id: Optional[int] = Field(default=None, primary_key=True)
    action: AuditAction
    entity_type: str = Field(max_length=64)
    entity_id: Optional[str] = Field(default=None, max_length=64)
    user_id: Optional[int] = Field(default=None, foreign_key="users.id")
    user: Optional[User] = Relationship(back_populates="audit_logs")
    ticket_id: Optional[int] = Field(default=None, foreign_key="tickets.id")
    ticket: Optional[Ticket] = Relationship(back_populates="audit_logs")
    before_state: Optional[str] = Field(default=None)
    after_state: Optional[str] = Field(default=None)
    extra_data: Optional[str] = Field(default=None)
    ip_address: Optional[str] = Field(default=None, max_length=45)
    created_at: datetime = Field(default_factory=utcnow)


class AuditLogRead(SQLModel):
    id: int
    action: AuditAction
    entity_type: str
    entity_id: Optional[str]
    user_id: Optional[int]
    ticket_id: Optional[int]
    before_state: Optional[str]
    after_state: Optional[str]
    extra_data: Optional[str]
    ip_address: Optional[str]
    created_at: datetime


class SiemRecord(SQLModel, table=True):
    """Espejo de lo que emite el SIEM: snapshots de métricas NIST CSF y correos de alerta."""
    __tablename__ = "siem_records"
    id: Optional[int] = Field(default=None, primary_key=True)
    kind: str = Field(max_length=16, index=True)  # "metrics" | "email"
    ref: str = Field(max_length=255, unique=True)  # idempotencia
    score: Optional[int] = Field(default=None)
    subject: Optional[str] = Field(default=None, max_length=256)
    recipient: Optional[str] = Field(default=None, max_length=256)
    payload: str = Field(sa_column=Column(Text, nullable=False))  # JSON (metrics) o HTML (email)
    created_at: datetime = Field(default_factory=utcnow)
