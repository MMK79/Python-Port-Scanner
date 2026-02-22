from datetime import datetime, timezone
from sqlalchemy import (
    String,
    Integer,
    DateTime,
    ForeignKey,
    Boolean,
    JSON,
    Text,
    Float,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class ScanSession(Base):
    __tablename__ = "scan_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    notes: Mapped[str | None] = mapped_column(Text)

    hosts: Mapped[list["Host"]] = relationship(back_populates="scan_session")


class Host(Base):
    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    scan_session_id: Mapped[int] = mapped_column(
        ForeignKey("scan_sessions.id", ondelete="CASCADE")
    )

    ip_address: Mapped[str] = mapped_column(String(45), index=True)
    hostname: Mapped[str | None] = mapped_column(String(255))

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

    scan_session: Mapped["ScanSession"] = relationship(back_populates="hosts")

    port_scans: Mapped[list["PortScan"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )

    http_responses: Mapped[list["HTTPResponse"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )


class PortScan(Base):
    __tablename__ = "port_scans"
    __table_args__ = (
        UniqueConstraint("host_id", "port", "protocol", name="uix_host_port_proto"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), index=True
    )

    port: Mapped[int] = mapped_column(Integer, index=True)
    protocol: Mapped[str] = mapped_column(String(10))  # tcp / udp

    state: Mapped[str | None] = mapped_column(String(50))
    service: Mapped[str | None] = mapped_column(String(100))
    product: Mapped[str | None] = mapped_column(String(255))
    version: Mapped[str | None] = mapped_column(String(100))
    extrainfo: Mapped[str | None] = mapped_column(String(255))
    cpe: Mapped[str | None] = mapped_column(String(255))

    is_open: Mapped[bool | None] = mapped_column(Boolean)

    scanned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

    host: Mapped["Host"] = relationship(back_populates="port_scans")


class HTTPResponse(Base):
    __tablename__ = "http_responses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), index=True
    )

    url: Mapped[str] = mapped_column(Text)
    port: Mapped[int] = mapped_column(Integer)
    protocol: Mapped[str] = mapped_column(String(10))  # http / https

    status_code: Mapped[int | None] = mapped_column(Integer, index=True)
    server_header: Mapped[str | None] = mapped_column(String(255))

    title: Mapped[str | None] = mapped_column(Text)
    cms: Mapped[dict | None] = mapped_column(JSON)

    headers: Mapped[dict | None] = mapped_column(JSON)
    security_headers: Mapped[dict | None] = mapped_column(JSON)
    redirect_chain: Mapped[list | None] = mapped_column(JSON)

    response_time_ms: Mapped[float | None] = mapped_column(Float)

    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

    host: Mapped["Host"] = relationship(back_populates="http_responses")

    tls_info: Mapped["TLSInfo"] = relationship(
        back_populates="http_response",
        uselist=False,
        cascade="all, delete-orphan",
    )


class TLSInfo(Base):
    __tablename__ = "tls_info"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    http_response_id: Mapped[int] = mapped_column(
        ForeignKey("http_responses.id", ondelete="CASCADE"), unique=True
    )

    tls_version: Mapped[str | None] = mapped_column(String(50))

    cipher: Mapped[list | None] = mapped_column(JSON)

    subject: Mapped[dict | None] = mapped_column(JSON)
    issuer: Mapped[dict | None] = mapped_column(JSON)

    not_before: Mapped[str | None] = mapped_column(String(100))
    not_after: Mapped[str | None] = mapped_column(String(100))

    http_response: Mapped["HTTPResponse"] = relationship(back_populates="tls_info")
