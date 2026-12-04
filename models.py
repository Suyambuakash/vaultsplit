from sqlalchemy import Column, String, Integer, Text, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
import time

DATABASE_URL = "sqlite:///./vaultsplit.db"  # Cloud deploy-ku Supabase Postgres URL podalam

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class Vault(Base):
    __tablename__ = "vaults"
    id = Column(String, primary_key=True, index=True)
    title = Column(String, nullable=False)
    filename = Column(String, nullable=False)
    mime_type = Column(String, default="application/octet-stream")
    iv_hex = Column(String, nullable=False)
    threshold = Column(Integer, nullable=False)
    total_shares = Column(Integer, nullable=False)
    epoch = Column(Integer, default=1)              # Share Rotation version
    commitments_json = Column(Text, nullable=False) # Feldman VSS public commitments
    policy_mode = Column(String, default="NORMAL")  # NORMAL | TIME_LOCK | DEAD_MAN | BREAK_GLASS
    unlock_at_ts = Column(Integer, default=0)       # Unix timestamp for TIME_LOCK
    inactivity_sec = Column(Integer, default=0)     # Seconds for DEAD_MAN switch
    last_heartbeat_ts = Column(Integer, default=lambda: int(time.time()))
    created_at_ts = Column(Integer, default=lambda: int(time.time()))

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(Integer, primary_key=True, autoincrement=True)
    vault_id = Column(String, index=True, nullable=False)
    action = Column(String, nullable=False)
    actor = Column(String, nullable=False)
    details = Column(Text, default="")
    timestamp_ts = Column(Integer, nullable=False)
    prev_hash = Column(String, nullable=False)
    entry_hash = Column(String, nullable=False)

Base.metadata.create_all(bind=engine)