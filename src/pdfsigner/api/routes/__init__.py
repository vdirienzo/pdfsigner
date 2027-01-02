"""
API route handlers.

This package contains FastAPI routers for:
- /auth - Authentication endpoints
- /api/v1/certificates - Certificate and token inspection endpoints
- /api/v1/sign - PDF signing endpoints (server-side credentials)
- /api/v1/validate - PDF validation endpoints (password for encrypted PDFs)
- /api/v1/phi - PHI scanning endpoints
- /api/v1/redact - PDF redaction endpoints
- /api/v1/users - User management endpoints
- /api/v1/sessions - Session management endpoints
- /api/v1/emergency - Emergency access endpoints
- /api/v1/compliance - HIPAA/SOC 2 compliance monitoring endpoints
- /api/v1/compliance/evidence - SOC 2 evidence collection endpoints
- /api/v1/retention - Data retention policy endpoints
- /api/v1/gdpr - GDPR endpoints (data portability, erasure)
- /mfa - Multi-factor authentication endpoints
- /api/v1/backup - Backup and recovery endpoints
- /api/v1/breach - Data breach notification endpoints (GDPR/HIPAA)
- /api/v1/consent - Consent management endpoints
- /api/v1/seal - Electronic seal endpoints
- /api/v1/security - Vulnerability scanning endpoints
- /api/v1/api-keys - API key management endpoints
"""

from pdfsigner.api.routes.api_keys import router as api_keys_router
from pdfsigner.api.routes.auth import router as auth_router
from pdfsigner.api.routes.backup import router as backup_router
from pdfsigner.api.routes.breach import router as breach_router
from pdfsigner.api.routes.certificates import router as certificates_router
from pdfsigner.api.routes.compliance import router as compliance_router
from pdfsigner.api.routes.consent import router as consent_router
from pdfsigner.api.routes.emergency import router as emergency_router
from pdfsigner.api.routes.evidence import router as evidence_router
from pdfsigner.api.routes.gdpr import router as gdpr_router
from pdfsigner.api.routes.mfa import router as mfa_router
from pdfsigner.api.routes.phi import router as phi_router
from pdfsigner.api.routes.redact import router as redact_router
from pdfsigner.api.routes.retention import router as retention_router
from pdfsigner.api.routes.seal import router as seal_router
from pdfsigner.api.routes.sessions import router as sessions_router
from pdfsigner.api.routes.sign import router as sign_router
from pdfsigner.api.routes.users import router as users_router
from pdfsigner.api.routes.validate import router as validate_router
from pdfsigner.api.routes.vulnerabilities import router as vulnerabilities_router

__all__ = [
    "api_keys_router",
    "auth_router",
    "backup_router",
    "breach_router",
    "certificates_router",
    "compliance_router",
    "consent_router",
    "emergency_router",
    "evidence_router",
    "gdpr_router",
    "mfa_router",
    "phi_router",
    "redact_router",
    "retention_router",
    "seal_router",
    "sessions_router",
    "sign_router",
    "users_router",
    "validate_router",
    "vulnerabilities_router",
]
