"""EvolutionAdapter — delivers the WhatsApp channel via self-hosted Evolution API.

Enabled automatically when EVOLUTION_API_URL, EVOLUTION_API_KEY and
EVOLUTION_INSTANCE are set in the environment. Zero Meta/Kapso fees.
"""

from __future__ import annotations

import logging
import os
import re
from typing import TYPE_CHECKING
from uuid import UUID

import httpx

from .channels import AdapterResult, Channel, OutboundMessage, SendStatus, channel_registry

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)


def _config() -> tuple[str, str, str]:
    url = (os.environ.get("EVOLUTION_API_URL") or "").rstrip("/")
    key = os.environ.get("EVOLUTION_API_KEY") or ""
    instance = os.environ.get("EVOLUTION_INSTANCE") or ""
    return url, key, instance


def _render_text(msg: OutboundMessage) -> str:
    if msg.body_text and msg.body_text.strip():
        return msg.body_text.strip()

    ctx = msg.context or {}
    clinic = ctx.get("clinic_name") or "Suno Clinic"
    patient = ctx.get("patient_name") or "Olá"
    date_str = ctx.get("appointment_date") or ctx.get("date") or ""
    time_str = ctx.get("appointment_time") or ctx.get("time") or ""
    dentist = ctx.get("dentist_name") or ctx.get("doctor_name") or ""

    if date_str or time_str:
        when = f"{date_str} às {time_str}".strip(" às")
        with_doc = f" com {dentist}" if dentist else ""
        return (
            f"Olá {patient}! Lembrando da sua consulta na {clinic} "
            f"em {when}{with_doc}. Caso precise remarcar, é só responder esta mensagem."
        )

    return f"Olá {patient}! Você tem uma nova mensagem da {clinic}."


class EvolutionAdapter:
    """WhatsApp delivery via Evolution API (/message/sendText/{instance})."""

    channel = Channel.WHATSAPP
    adapter_name = "whatsapp_evolution"
    requires_provider_template = False
    requires_whatsapp_opt_in = False

    async def supports(self, db: AsyncSession, clinic_id: UUID) -> bool:
        url, key, instance = _config()
        return bool(url and key and instance)

    async def send(self, db: AsyncSession, msg: OutboundMessage) -> AdapterResult:
        url, key, instance = _config()
        if not (url and key and instance):
            return AdapterResult(
                status=SendStatus.FAILED,
                provider=self.adapter_name,
                error_message="Evolution API not configured (set EVOLUTION_API_URL, EVOLUTION_API_KEY, EVOLUTION_INSTANCE)",
            )

        digits = re.sub(r"\D", "", msg.to_address or "")
        if not digits:
            return AdapterResult(
                status=SendStatus.FAILED,
                provider=self.adapter_name,
                error_message="Invalid destination phone number",
            )

        text = _render_text(msg)
        endpoint = f"{url}/message/sendText/{instance}"

        try:
            async with httpx.AsyncClient(timeout=15.0) as http:
                resp = await http.post(
                    endpoint,
                    headers={"apikey": key, "Content-Type": "application/json"},
                    json={"number": digits, "text": text},
                )
            if resp.status_code >= 400:
                logger.warning("Evolution API send failed (%s): %s", resp.status_code, resp.text[:300])
                return AdapterResult(
                    status=SendStatus.FAILED,
                    provider=self.adapter_name,
                    error_message=f"Evolution API HTTP {resp.status_code}: {resp.text[:300]}",
                )
            data = resp.json() if resp.content else {}
            msg_id = (data.get("key") or {}).get("id") if isinstance(data, dict) else None
            return AdapterResult(
                status=SendStatus.SENT,
                provider=self.adapter_name,
                provider_message_id=msg_id,
            )
        except Exception as exc:
            logger.exception("Evolution API request error")
            return AdapterResult(
                status=SendStatus.FAILED,
                provider=self.adapter_name,
                error_message=str(exc)[:500],
            )


channel_registry.register(EvolutionAdapter())
