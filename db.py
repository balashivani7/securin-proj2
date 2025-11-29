# db.py
from sqlalchemy import Column, Integer, String, DateTime, Text, create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
import datetime
import json

Base = declarative_base()

class CVE(Base):
    __tablename__ = "cves"
    id = Column(Integer, primary_key=True, autoincrement=True)
    cve_id = Column(String, unique=True, index=True, nullable=False)
    published = Column(DateTime)
    last_modified = Column(DateTime)
    summary = Column(Text)
    raw_json = Column(Text)  # store full JSON as text

# SQLite DB file will be created as cves.db in project folder
engine = create_engine("sqlite:///cves.db", connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine)

def init_db():
    """Create the database tables if they don't exist."""
    Base.metadata.create_all(bind=engine)

def upsert_cve(session, cve_obj):
    """
    Insert or update a CVE record from a parsed NVD JSON object.
    cve_obj: dict representing one vulnerability item from the NVD response.
    """
    # NVD returns items wrapped under "cve" key
    cve_id = cve_obj.get("cve", {}).get("id")
    if not cve_id:
        return

    # Try multiple possible date fields (some responses vary slightly)
    published_str = cve_obj.get("published") or cve_obj.get("publishedDate")
    modified_str = cve_obj.get("lastModified") or cve_obj.get("lastModifiedDate")

    def to_dt(s):
        if not s:
            return None
        try:
            # Convert ISO string into a Python datetime
            return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        except Exception:
            return None

    published = to_dt(published_str)
    last_modified = to_dt(modified_str)

    # try to get a human readable summary
    summary = ""
    try:
        # NVD often includes descriptions as a list
        descriptions = cve_obj.get("cve", {}).get("descriptions", [])
        if descriptions:
            summary = descriptions[0].get("value", "")
    except Exception:
        summary = ""

    existing = session.query(CVE).filter_by(cve_id=cve_id).first()
    raw = json.dumps(cve_obj)
    if existing:
        existing.published = published
        existing.last_modified = last_modified
        existing.summary = summary
        existing.raw_json = raw
    else:
        new = CVE(
            cve_id=cve_id,
            published=published,
            last_modified=last_modified,
            summary=summary,
            raw_json=raw
        )
        session.add(new)
    session.commit()
