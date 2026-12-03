"""Public intake endpoint â€” the clinic's website posts enquiries here.

No clinic context, no require_permission: the intake key *is* the auth
(same shape as notifications/public_router.py). Do not add
get_clinic_context "for consistency" â€” it would require a JWT the
website does not have.

Two rules this file must keep:

1. **The response never varies by branch** (D12). No different status,
   body, wording or obvious timing between "new lead", "recall queued"
   and "matched an opted-out patient" â€” otherwise the endpoint is an
   unauthenticated oracle for "is this phone one of your patients?".
2. **The plaintext key is never stored or logged.** Only its SHA-256 is
   used, including as the rate-limit bucket name.
"""

from __future__ import annotations

import hashlib
import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.auth.router import limiter
from app.core.schemas import ApiResponse
from app.database import get_db

from .schemas import LeadIntakeAck, LeadIntakeCreate
from .service import LeadIntakeKeyService, LeadIntakeService, LeadSettingsService

logger = logging.getLogger(__name__)

public_router = APIRouter(prefix="/public")

_ACK = ApiResponse(data=LeadIntakeAck(received=True))


def _key_rejected() -> HTTPException:
    """One generic 401, built fresh per raise.

    Missing, unknown and inactive keys are indistinguishable on purpose â€”
    the caller must not learn which case it hit.
    """
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid intake key",
    )


def _by_lead_key(request: Request) -> str:
    """Rate-limit bucket: sha256 of the presented key.

    Never the raw header â€” the secret must not sit in limiter state.
    """
    raw = request.headers.get("X-Lead-Key") or ""
    return hashlib.sha256(raw.encode()).hexdigest()


def _enforce_body_limit(request: Request) -> None:
    """Reject an oversized declared body with 413.

    FastAPI parses the JSON body before dependencies run, so this is a
    declared-size ceiling rather than a streaming read cap; combined with
    the max_length on every intake field it is the storage-abuse floor.
    """
    limit = max(1, settings.LEADS_INTAKE_MAX_BODY_KB) * 1024
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Request body exceeds {settings.LEADS_INTAKE_MAX_BODY_KB} KB",
        )


@public_router.post(
    "/intake",
    response_model=ApiResponse[LeadIntakeAck],
    status_code=status.HTTP_201_CREATED,
)
@limiter.limit("5/minute", key_func=_by_lead_key)
@limiter.limit("30/hour")
async def intake_lead(
    data: LeadIntakeCreate,
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    x_lead_key: Annotated[str | None, Header(alias="X-Lead-Key")] = None,
    _body_limit: Annotated[None, Depends(_enforce_body_limit)] = None,
) -> ApiResponse[LeadIntakeAck]:
    """Accept one enquiry from the clinic's website.

    Cheapest rejection first: honeypot, body size, key, daily cap. The
    outcome is discarded â€” a matched enquiry must not be distinguishable
    from a new one (D12).
    """
    # 1. Honeypot: a bot must see success, and nothing is written â€” not
    #    even a recall.
    if data.website.strip():
        logger.info("leads: honeypot triggered â€” enquiry discarded")
        return _ACK

    # 2. Key: the whole security model. One generic 401 for missing,
    #    unknown and inactive keys.
    if not x_lead_key:
        raise _key_rejected()
    clinic_id = await LeadIntakeKeyService.resolve_clinic_id(db, x_lead_key)
    if clinic_id is None:
        raise _key_rejected()

    # 3. Daily cap: one atomic statement, counted before the write so
    #    blocked attempts keep showing in the gauge.
    day_count, daily_cap = await LeadSettingsService.consume_daily_quota(db, clinic_id)
    if daily_cap and day_count > daily_cap:
        # Commit the counter *before* rejecting: get_db rolls the session
        # back when the handler raises, which would silently discard the
        # increment and make a flood look like it never happened. The
        # gauge is the clinic's only signal of how big the flood is.
        await db.commit()
        logger.warning(
            "leads: daily cap reached for clinic %s (%s/%s)", clinic_id, day_count, daily_cap
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Daily intake limit reached for this clinic",
            headers={"Retry-After": "3600"},
        )

    # 4. Route, discard the outcome, always the same answer.
    await LeadIntakeService.route(
        db,
        clinic_id,
        data.model_dump(),
        recommended_by=None,
    )
    return _ACK


@public_router.post(
    "/webhook/evolution",
    response_model=ApiResponse[LeadIntakeAck],
    status_code=status.HTTP_200_OK,
)
async def evolution_whatsapp_webhook(
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    x_lead_key: Annotated[str | None, Header(alias="X-Lead-Key")] = None,
    key: str | None = None,
) -> ApiResponse[LeadIntakeAck]:
    """Receive Evolution API MESSAGES_UPSERT webhooks and capture WhatsApp leads."""
    intake_key = x_lead_key or key
    if not intake_key:
        raise _key_rejected()
    clinic_id = await LeadIntakeKeyService.resolve_clinic_id(db, intake_key)
    if clinic_id is None:
        raise _key_rejected()

    try:
        payload = await request.json()
    except Exception:
        return _ACK

    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        return _ACK

    msg_key = data.get("key") or {}
    if msg_key.get("fromMe"):
        return _ACK

    remote_jid = str(msg_key.get("remoteJid") or "")
    if not remote_jid or remote_jid.endswith("@g.us") or "broadcast" in remote_jid:
        return _ACK

    phone = remote_jid.split("@")[0].strip()
    if not phone:
        return _ACK

    push_name = str(data.get("pushName") or "").strip()
    full_name = (push_name or f"WhatsApp {phone}")[:200]

    msg_obj = data.get("message") or {}
    text = (
        msg_obj.get("conversation")
        or (msg_obj.get("extendedTextMessage") or {}).get("text")
        or ""
    )
    description = f"[WhatsApp] {text}"[:4000] if text else "[WhatsApp] Primeiro contato"

    try:
        await LeadIntakeService.route(
            db,
            clinic_id,
            {
                "full_name": full_name,
                "phone": (f"+{phone}" if not phone.startswith("+") else phone)[:32],
                "motive": "WhatsApp",
                "description": description,
            },
            recommended_by=None,
        )
    except Exception:
        logger.exception("leads: failed to process Evolution webhook for clinic %s", clinic_id)

    await _sync_lead_to_twenty(full_name, phone)

    return _ACK
async def _sync_lead_to_twenty(full_name: str, phone_digits: str) -> None:
    """Mirror new WhatsApp leads into Twenty CRM (deduplicated by phone)."""
    import os
    import httpx

    base_url = (os.environ.get("TWENTY_API_URL") or "").rstrip("/")
    api_key = os.environ.get("TWENTY_API_KEY") or ""
    if not (base_url and api_key):
        return

    digits = "".join(ch for ch in phone_digits if ch.isdigit())
    if not digits:
        return

    if digits.startswith("55") and len(digits) >= 12:
        calling_code, country_code, local_num = "+55", "BR", digits[2:]
    else:
        calling_code, country_code, local_num = "+", "", digits

    parts = full_name.strip().split(None, 1)
    first_name = parts[0] if parts else "WhatsApp"
    last_name = parts[1] if len(parts) > 1 else ""

    headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"}
    try:
        async with httpx.AsyncClient(timeout=10.0) as http:
            check = await http.get(
                f"{base_url}/rest/people",
                headers=headers,
                params={"filter": f"phones.primaryPhoneNumber[eq]:{local_num}", "limit": 1},
            )
            if check.status_code == 200:
                people = ((check.json() or {}).get("data") or {}).get("people") or []
                if people:
                    return

            await http.post(
                f"{base_url}/rest/people",
                headers=headers,
                json={
                    "name": {"firstName": first_name[:100], "lastName": last_name[:100]},
                    "phones": {
                        "primaryPhoneNumber": local_num,
                        "primaryPhoneCountryCode": country_code,
                        "primaryPhoneCallingCode": calling_code,
                    },
                    "jobTitle": "Lead WhatsApp",
                },
            )
    except Exception:
        logger.exception("leads: failed to sync WhatsApp lead %s to Twenty CRM", digits)


@public_router.get("/bot/slots")
async def bot_available_slots(
    date: str,
    db: Annotated[AsyncSession, Depends(get_db)],
    x_lead_key: Annotated[str | None, Header(alias="X-Lead-Key")] = None,
    key: str | None = None,
) -> dict:
    """Return available 1-hour appointment slots for a given YYYY-MM-DD date (for Dify bot)."""
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import select
    from app.modules.agenda.models import Appointment

    intake_key = x_lead_key or key
    if not intake_key:
        raise _key_rejected()
    clinic_id = await LeadIntakeKeyService.resolve_clinic_id(db, intake_key)
    if clinic_id is None:
        raise _key_rejected()

    tz_br = timezone(timedelta(hours=-3))
    try:
        day = datetime.strptime(date.strip(), "%Y-%m-%d").replace(tzinfo=tz_br)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Use date format YYYY-MM-DD") from exc

    day_start = day.replace(hour=0, minute=0, second=0, microsecond=0)
    day_end = day_start + timedelta(days=1)

    rows = (
        await db.execute(
            select(Appointment).where(
                Appointment.clinic_id == clinic_id,
                Appointment.start_time >= day_start,
                Appointment.start_time < day_end,
                Appointment.status.notin_(("cancelled", "no_show")),
            )
        )
    ).scalars().all()

    candidate_hours = [9, 10, 11, 14, 15, 16, 17]
    available = []
    for h in candidate_hours:
        slot_start = day.replace(hour=h, minute=0, second=0, microsecond=0)
        slot_end = slot_start + timedelta(hours=1)
        conflict = any(a.start_time < slot_end and a.end_time > slot_start for a in rows)
        if not conflict:
            available.append(f"{h:02d}:00")

    return {"date": date, "available_slots": available}


@public_router.post("/bot/book")
async def bot_book_appointment(
    request: Request,
    db: Annotated[AsyncSession, Depends(get_db)],
    x_lead_key: Annotated[str | None, Header(alias="X-Lead-Key")] = None,
    key: str | None = None,
) -> dict:
    """Create a scheduled appointment in DentalPin directly from the Dify WhatsApp bot."""
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import select
    from app.core.auth.models import User
    from app.modules.agenda.models import Appointment
    from app.modules.patients.models import Patient

    intake_key = x_lead_key or key
    if not intake_key:
        raise _key_rejected()
    clinic_id = await LeadIntakeKeyService.resolve_clinic_id(db, intake_key)
    if clinic_id is None:
        raise _key_rejected()

    body = await request.json()
    full_name = str(body.get("full_name") or "").strip()
    phone = str(body.get("phone") or "").strip()
    date_str = str(body.get("date") or "").strip()
    time_str = str(body.get("time") or "").strip()
    treatment_type = str(body.get("treatment_type") or "Avaliação").strip()[:100]

    if not (full_name and phone and date_str and time_str):
        raise HTTPException(status_code=400, detail="full_name, phone, date, and time are required")

    tz_br = timezone(timedelta(hours=-3))
    try:
        start_dt = datetime.strptime(f"{date_str} {time_str}", "%Y-%m-%d %H:%M").replace(tzinfo=tz_br)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Use date=YYYY-MM-DD and time=HH:MM") from exc
    end_dt = start_dt + timedelta(hours=1)

    # Find or create patient by phone digits
    digits = "".join(ch for ch in phone if ch.isdigit())
    patients = (
        await db.execute(select(Patient).where(Patient.clinic_id == clinic_id))
    ).scalars().all()
    patient = next(
        (p for p in patients if digits and "".join(c for c in (p.phone or "") if c.isdigit()).endswith(digits[-9:])),
        None,
    )
    if patient is None:
        parts = full_name.split(None, 1)
        patient = Patient(
            clinic_id=clinic_id,
            first_name=parts[0][:100],
            last_name=(parts[1] if len(parts) > 1 else "")[:100],
            phone=f"+{digits}" if digits and not phone.startswith("+") else phone[:32],
        )
        db.add(patient)
        await db.flush()

    prof = (
        await db.execute(select(User).where(User.clinic_id == clinic_id, User.is_active.is_(True)).limit(1))
    ).scalar_one_or_none()
    if prof is None:
        raise HTTPException(status_code=500, detail="No active professional found for clinic")

    appt = Appointment(
        clinic_id=clinic_id,
        patient_id=patient.id,
        professional_id=prof.id,
        start_time=start_dt,
        end_time=end_dt,
        treatment_type=treatment_type,
        status="scheduled",
    )
    db.add(appt)
    await db.commit()

    return {
        "booked": True,
        "appointment_id": str(appt.id),
        "patient_name": f"{patient.first_name} {patient.last_name}".strip(),
        "date": date_str,
        "time": time_str,
        "treatment_type": treatment_type,
    }
