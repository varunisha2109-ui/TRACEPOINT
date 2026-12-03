from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import APP_FULL_NAME, APP_NAME, APP_VERSION, CORS_ORIGINS
from app.database import Base, SessionLocal, engine
from app.routers import (
    analysis,
    artifacts,
    audit,
    cases,
    copilot,
    dashboard,
    evidence,
    findings,
    iocs,
    relationships,
    reports,
    rules,
    search,
    settings_demo,
    timeline,
)
from app.seed_data import seed_defaults

app = FastAPI(
    title=f"{APP_NAME} — {APP_FULL_NAME}",
    version=APP_VERSION,
    description=(
        "Digital Forensics & Cyber Triage Intelligence Platform. "
        "Converts authorized digital evidence into traceable, explainable, and reproducible investigative findings."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def on_startup():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_defaults(db)
    finally:
        db.close()


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "app": APP_NAME,
        "full_name": APP_FULL_NAME,
        "version": APP_VERSION,
    }


app.include_router(dashboard.router)
app.include_router(cases.router)
app.include_router(evidence.router)
app.include_router(analysis.router)
app.include_router(artifacts.router)
app.include_router(iocs.router)
app.include_router(findings.router)
app.include_router(timeline.router)
app.include_router(relationships.router)
app.include_router(copilot.router)
app.include_router(rules.router)
app.include_router(reports.router)
app.include_router(search.router)
app.include_router(audit.router)
app.include_router(settings_demo.router)
