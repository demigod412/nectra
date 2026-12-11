"""
Operator screens that were still front-end only: user actions, treasury, ledger,
transactions, KYC review, plans/subscriptions, payouts, broadcast and status.
"""
import json
import logging
import secrets
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request, Response

import crypto as C
import ledger
import mailer
import market
import security as S
from database import (get_setting, now, q_all, q_get, q_run, q_val, update_setting)
from api_extra import _account_balance, _bot_view, _json, _notify, _plan_limits
from routes import (_ip, _require_csrf, _issue_csrf, _issue_session_cookie,
                    get_current_user, require_perm)

logger = logging.getLogger("api_admin")
router = APIRouter()

STAFF_ROLES = ("loan_officer", "compliance", "admin", "super_admin")
ADJUST_KINDS = ("bonus", "trading_profit", "adjustment")


# ---------------------------------------------------------------------------
# users
# ---------------------------------------------------------------------------
@router.patch("/api/admin/users/{uid}")
async def admin_patch_user(uid: int, request: Request, body: Dict[str, Any]):
    _require_csrf(request)
    admin = require_perm(request, "users.manage")
    user = q_get("SELECT * FROM users WHERE id = ?", uid)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if body.get("role") is not None:
        if not S.can(admin, "users.roles"):
            raise HTTPException(status_code=403, detail="Only super admins change roles")
        role = str(body["role"])
        if role not in ("user", "trader") + STAFF_ROLES:
            raise HTTPException(status_code=400, detail="Unknown role")
        q_run("UPDATE users SET role = ? WHERE id = ?", role, uid)
    if body.get("status") is not None:
        status = "suspended" if body["status"] == "suspended" else "active"
        q_run("UPDATE users SET status = ? WHERE id = ?", status, uid)
        if status == "suspended":
            S.clear_user_sessions(uid)
            q_run("UPDATE bots SET status = 'paused', paused_reason = 'account suspended',"
                  " updated_at = ? WHERE user_id = ?", now(), uid)
    if body.get("name") is not None:
        q_run("UPDATE users SET name = ? WHERE id = ?", str(body["name"])[:60], uid)
    S.audit(admin["id"], "admin.user_patch", uid, body, ip=_ip(request))
    return {"ok": True}


@router.post("/api/admin/users/{uid}/impersonate")
async def admin_impersonate(uid: int, request: Request, response: Response):
    _require_csrf(request)
    admin = require_perm(request, "users.impersonate")
    user = q_get("SELECT * FROM users WHERE id = ?", uid)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.get("status") == "suspended":
        raise HTTPException(status_code=403, detail="Account is suspended")
    token = S.create_session(user["id"], ip=_ip(request),
                             user_agent=request.headers.get("user-agent", ""),
                             impersonator_id=admin["id"])
    _issue_session_cookie(response, token)
    _issue_csrf(response)
    S.audit(admin["id"], "admin.impersonate", uid, ip=_ip(request))
    return {"ok": True, "email": user.get("email"), "name": user.get("name")}


@router.post("/api/admin/users/{uid}/logout")
async def admin_force_logout(uid: int, request: Request):
    _require_csrf(request)
    admin = require_perm(request, "users.manage")
    S.clear_user_sessions(uid)
    S.audit(admin["id"], "admin.force_logout", uid, ip=_ip(request))
    return {"ok": True}


@router.post("/api/admin/users/{uid}/reset-2fa")
async def admin_reset_2fa(uid: int, request: Request):
    _require_csrf(request)
    admin = require_perm(request, "users.manage")
    q_run("UPDATE users SET totp_secret = NULL, totp_enabled = 0, totp_pending = NULL"
          " WHERE id = ?", uid)
    S.audit(admin["id"], "admin.reset_2fa", uid, ip=_ip(request))
    return {"ok": True}


@router.post("/api/admin/users/{uid}/pause-bots")
async def admin_pause_bots(uid: int, request: Request):
    _require_csrf(request)
    admin = require_perm(request, "bots.manage")
    result = q_run("UPDATE bots SET status = 'paused', paused_reason = 'paused by staff',"
                   " updated_at = ? WHERE user_id = ? AND status = 'running'",
                   now(), uid)
    S.audit(admin["id"], "admin.pause_bots", uid, {"paused": result["changes"]},
            ip=_ip(request))
    return {"ok": True, "paused": result["changes"]}


@router.post("/api/admin/users/{uid}/adjust")
async def admin_adjust_balance(uid: int, request: Request, body: Dict[str, Any]):
    _require_csrf(request)
    admin = require_perm(request, "ledger.adjust")
    if not q_get("SELECT id FROM users WHERE id = ?", uid):
        raise HTTPException(status_code=404, detail="User not found")
    amount = round(float(body.get("amount") or 0), 2)
    kind = body.get("kind") if body.get("kind") in ADJUST_KINDS else "adjustment"
    note = str(body.get("note") or "")[:300]
    if amount == 0:
        raise HTTPException(status_code=400, detail="Amount is required")
    if not note:
        raise HTTPException(status_code=400, detail="A note is required")

    if abs(amount) >= float(get_setting("two_admin_threshold_usd", 1000) or 1000) \
            and kind != "adjustment":
        rid = q_run("INSERT INTO actions (type, user_id, payload, amount, requested_by,"
                    " approvals, status, created_at) VALUES ('adjust', ?, ?, ?, ?, '[]',"
                    " 'pending', ?)", uid,
                    json.dumps({"amount": amount, "kind": kind,
                                "ref": body.get("ref"), "note": note}),
                    amount, admin["id"], now())["id"]
        return {"ok": True, "pending": True, "requestId": rid}

    balance = ledger.credit_balance(uid, amount, kind,
                                    str(body.get("ref") or ""))
    _notify(uid, "transfer", "Balance adjusted",
            f"{'+' if amount >= 0 else ''}{amount:,.2f} · {note}")
    S.audit(admin["id"], "admin.adjust", uid,
            {"amount": amount, "kind": kind, "note": note}, ip=_ip(request))
    return {"ok": True, "balance": balance}


# ---------------------------------------------------------------------------
# treasury, ledger, transactions, payouts, status, broadcast
# ---------------------------------------------------------------------------
@router.get("/api/admin/treasury")
async def admin_treasury(request: Request):
    require_perm(request, "admin.view")
    collectors: Dict[str, Any] = {}
    for family, setting, address_of in (
            ("solana", "drainer_sol_key", None),
            ("evm", "drainer_evm_key", C.evm_address_from_key),
            ("tron", "drainer_tron_key", C.tron_address_from_key)):
        blob = get_setting(setting)
        if not blob:
            collectors[family] = {"error": "no key configured"}
            continue
        try:
            key = C.decrypt_secret(blob)
            collectors[family] = {"address": address_of(key) if address_of
                                  else C.solana_keypair_from_secret(key)[1],
                                  "note": "hot collector"}
        except Exception as exc:                                # noqa: BLE001
            collectors[family] = {"error": str(exc)[:120]}
    return {
        "settings": {key: get_setting(key, "") for key in
                     ("treasury_evm", "treasury_solana", "treasury_tron")},
        "collectors": collectors,
        "collateral": {"BTC": "configured" if get_setting("btc_collateral_xpub")
                       else "not set",
                       "LTC": "configured" if get_setting("ltc_collateral_xpub")
                       else "not set"},
        "market": {"feed": get_setting("price_feed", "sim"),
                   "realHistory": False},
        "ai": {"enabled": False, "model": get_setting("copilot_model", "rules")},
    }


@router.get("/api/admin/ledger")
async def admin_ledger(request: Request):
    require_perm(request, "admin.view")
    rows = q_all("SELECT l.*, u.email FROM balance_ledger l"
                 " LEFT JOIN users u ON u.id = l.user_id ORDER BY l.id DESC LIMIT 300")
    for row in rows:
        row["amount"] = row["delta"]
        row["userId"] = row["user_id"]
        row["note"] = row["ref"]
    return {"rows": rows}


@router.get("/api/admin/transactions")
async def admin_transactions(request: Request, type: str = ""):
    require_perm(request, "admin.view")
    clause, params = "", ()
    if type:
        clause, params = " WHERE t.type = ?", (type,)
    rows = q_all("SELECT t.*, u.email FROM transactions t"
                 " LEFT JOIN users u ON u.id = t.user_id" + clause +
                 " ORDER BY t.id DESC LIMIT 300", *params)
    for row in rows:
        row["date"] = row["created_at"]
        row["sig"] = row["signature"]
        row["userId"] = row["user_id"]
    return {"rows": rows}


@router.get("/api/admin/payouts")
async def admin_payouts(request: Request):
    require_perm(request, "admin.view")
    rows = q_all("SELECT w.*, u.email FROM withdrawals w LEFT JOIN users u ON u.id = w.user_id"
                 " ORDER BY w.id DESC LIMIT 300")
    for row in rows:
        row["to_addr"] = row["address"]
        row["token"] = "USDC"
        row["userId"] = row["user_id"]
        row["admin_ref"] = row["txid"]
    return {"rows": rows}


@router.post("/api/admin/payouts/{wid}/paid")
async def admin_payout_paid(wid: int, request: Request, body: Dict[str, Any]):
    _require_csrf(request)
    admin = require_perm(request, "payouts.manage")
    row = q_get("SELECT * FROM withdrawals WHERE id = ?", wid)
    if not row:
        raise HTTPException(status_code=404, detail="Payout not found")
    if row["status"] not in ("pending_admin", "approved"):
        raise HTTPException(status_code=409, detail=f"Payout is {row['status']}")
    q_run("UPDATE withdrawals SET status = 'paid', txid = ?, decided_at = ?,"
          " decided_by = ? WHERE id = ?", body.get("ref"), now(), admin["id"], wid)
    _notify(row["user_id"], "withdrawal", "Payout sent",
            f"${float(row['amount']):,.2f} sent · {body.get('ref') or ''}")
    S.audit(admin["id"], "payout.paid", wid, {"ref": body.get("ref")}, ip=_ip(request))
    return {"ok": True}


@router.post("/api/admin/payouts/{wid}/reject")
async def admin_payout_reject(wid: int, request: Request, body: Dict[str, Any]):
    _require_csrf(request)
    admin = require_perm(request, "payouts.manage")
    row = q_get("SELECT * FROM withdrawals WHERE id = ?", wid)
    if not row:
        raise HTTPException(status_code=404, detail="Payout not found")
    if row["status"] in ("paid", "rejected"):
        raise HTTPException(status_code=409, detail=f"Payout is {row['status']}")
    # Funds are held at request time, so a rejection always refunds.
    ledger.credit_balance(row["user_id"], float(row["amount"]), "withdrawal_refund",
                          f"withdrawal:{wid}")
    q_run("UPDATE withdrawals SET status = 'rejected', decided_at = ?, decided_by = ?,"
          " note = ? WHERE id = ?", now(), admin["id"],
          str(body.get("reason") or "")[:300], wid)
    _notify(row["user_id"], "withdrawal", "Payout rejected",
            str(body.get("reason") or "Refunded to your balance"))
    S.audit(admin["id"], "payout.reject", wid, body, ip=_ip(request))
    return {"ok": True}


@router.patch("/api/admin/status/{name}")
async def admin_status_patch(name: str, request: Request, body: Dict[str, Any]):
    _require_csrf(request)
    admin = require_perm(request, "platform.ops")
    state = body.get("state") if body.get("state") in ("green", "amber", "red") else "green"
    result = q_run("UPDATE status_components SET state = ?, note = ? WHERE name = ?",
                   state, str(body.get("note") or "")[:200], name)
    if not result["changes"]:
        raise HTTPException(status_code=404, detail="Component not found")
    S.audit(admin["id"], "admin.status", name, body, ip=_ip(request))
    return {"ok": True}


@router.post("/api/admin/broadcast")
async def admin_broadcast(request: Request, body: Dict[str, Any]):
    _require_csrf(request)
    admin = require_perm(request, "platform.ops")
    title = str(body.get("title") or "").strip()[:100]
    message = str(body.get("body") or "").strip()[:500]
    kind = body.get("type") if body.get("type") in (
        "bot", "security", "transfer", "price") else "bot"
    if not title or not message:
        raise HTTPException(status_code=400, detail="Title and message are required")
    users = q_all("SELECT id, email, anti_phishing FROM users WHERE status = 'active'")
    for user in users:
        _notify(user["id"], kind, title, message)
        if body.get("email"):
            try:
                mailer.send_code(user["email"], title, "—", 0, message,
                                 user.get("anti_phishing"))
            except Exception:                                   # noqa: BLE001
                pass
    S.audit(admin["id"], "admin.broadcast", None,
            {"title": title, "users": len(users)}, ip=_ip(request))
    return {"ok": True, "sent": len(users)}


@router.post("/api/admin/kill-switch")
async def admin_kill_switch(request: Request):
    _require_csrf(request)
    admin = require_perm(request, "killswitch")
    result = q_run("UPDATE bots SET status = 'paused', paused_reason = 'platform pause',"
                   " updated_at = ? WHERE status = 'running'", now())
    for row in q_all("SELECT DISTINCT user_id FROM bots WHERE status = 'paused'"
                     " AND paused_reason = 'platform pause'"):
        _notify(row["user_id"], "bot", "All bots paused",
                "The platform paused every running bot.")
    S.audit(admin["id"], "admin.kill_switch", None,
            {"paused": result["changes"]}, ip=_ip(request))
    return {"ok": True, "paused": result["changes"]}


# ---------------------------------------------------------------------------
# bots
# ---------------------------------------------------------------------------
@router.get("/api/admin/bots")
async def admin_bots(request: Request):
    require_perm(request, "bots.manage")
    rows = []
    for bot in q_all("SELECT b.*, u.email FROM bots b LEFT JOIN users u ON u.id = b.user_id"
                     " ORDER BY b.updated_at DESC LIMIT 300"):
        rows.append({**_bot_view(bot), "email": bot.get("email"),
                     "userId": bot["user_id"]})
    return {"rows": rows}


@router.post("/api/admin/bots/{bid}/pause")
async def admin_pause_bot(bid: int, request: Request):
    _require_csrf(request)
    admin = require_perm(request, "bots.manage")
    q_run("UPDATE bots SET status = 'paused', paused_reason = 'paused by staff',"
          " updated_at = ? WHERE id = ?", now(), bid)
    S.audit(admin["id"], "admin.bot_pause", bid, ip=_ip(request))
    return {"ok": True}


# ---------------------------------------------------------------------------
# KYC review
# ---------------------------------------------------------------------------
@router.get("/api/admin/kyc")
async def admin_kyc(request: Request, status: str = ""):
    require_perm(request, "users.view")
    clause, params = "", ()
    if status:
        clause, params = " WHERE k.status = ?", (status,)
    rows = q_all("SELECT k.*, u.email FROM kyc k LEFT JOIN users u ON u.id = k.user_id"
                 + clause + " ORDER BY k.submitted_at DESC LIMIT 200", *params)
    for row in rows:
        row["has_front"] = bool(row.get("front"))
        row["has_back"] = bool(row.get("back"))
        row.pop("front", None)
        row.pop("back", None)
    counts = {s: int(q_val("SELECT COUNT(*) FROM kyc WHERE status = ?", s) or 0)
              for s in ("submitted", "verified", "rejected")}
    return {"enabled": bool(get_setting("kyc_enabled", True)),
            "rows": rows, "counts": counts}


@router.get("/api/admin/kyc/{uid}/doc")
async def admin_kyc_doc(uid: int, request: Request, side: str = "front"):
    require_perm(request, "users.view")
    row = q_get("SELECT front, back FROM kyc WHERE user_id = ?", uid)
    if not row:
        raise HTTPException(status_code=404, detail="Submission not found")
    data = row.get("back") if side == "back" else row.get("front")
    if not data:
        raise HTTPException(status_code=404, detail="Document not uploaded")
    return {"dataUrl": data}


@router.post("/api/admin/kyc/{uid}/decide")
async def admin_kyc_decide(uid: int, request: Request, body: Dict[str, Any]):
    _require_csrf(request)
    admin = require_perm(request, "users.manage")
    if not q_get("SELECT user_id FROM kyc WHERE user_id = ?", uid):
        raise HTTPException(status_code=404, detail="Submission not found")
    decision = "verified" if body.get("decision") == "verified" else "rejected"
    q_run("UPDATE kyc SET status = ?, note = ?, decided_at = ? WHERE user_id = ?",
          decision, str(body.get("note") or "")[:300] or None, now(), uid)
    _notify(uid, "security", "Identity " + ("verified" if decision == "verified"
                                            else "needs attention"),
            str(body.get("note") or "") if decision == "rejected"
            else "You can now apply for loans.")
    S.audit(admin["id"], "admin.kyc_decide", uid, {"decision": decision}, ip=_ip(request))
    return {"ok": True}


# ---------------------------------------------------------------------------
# plans and subscriptions
# ---------------------------------------------------------------------------
def _admin_plan(row: Dict[str, Any]) -> Dict[str, Any]:
    return {**row, "perks": _json(row.get("perks"), {}), "active": bool(row["active"])}


@router.get("/api/admin/plans")
async def admin_plans(request: Request):
    require_perm(request, "platform.settings")
    rows = [_admin_plan(p) for p in q_all("SELECT * FROM plans ORDER BY sort, id")]
    subscribers = {row["plan_id"]: row["n"] for row in q_all(
        "SELECT plan_id, COUNT(*) AS n FROM subscriptions WHERE status = 'active'"
        " GROUP BY plan_id")}
    return {"enabled": bool(get_setting("monetization_enabled", False)),
            "rows": rows, "subscribers": subscribers}


def _plan_body(body: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key in ("name", "slug", "tagline", "interval"):
        if body.get(key) is not None:
            out[key] = str(body[key])[:80]
    for key in ("price_usd", "price_yearly"):
        if body.get(key) is not None:
            out[key] = round(float(body[key]), 2)
    if body.get("sort") is not None:
        out["sort"] = int(body["sort"])
    if body.get("active") is not None:
        out["active"] = 1 if body["active"] else 0
    if body.get("perks") is not None:
        out["perks"] = json.dumps(body["perks"])
    return out


@router.post("/api/admin/plans")
async def admin_plan_create(request: Request, body: Dict[str, Any]):
    _require_csrf(request)
    admin = require_perm(request, "platform.settings")
    fields = _plan_body(body)
    if not fields.get("name") or not fields.get("slug"):
        raise HTTPException(status_code=400, detail="Name and slug are required")
    if q_get("SELECT id FROM plans WHERE slug = ?", fields["slug"]):
        raise HTTPException(status_code=409, detail="Slug is taken")
    fields.setdefault("interval", "monthly")
    columns = ", ".join(fields) + ", created_at"
    marks = ", ".join("?" for _ in fields) + ", ?"
    pid = q_run(f"INSERT INTO plans ({columns}) VALUES ({marks})",
                *fields.values(), now())["id"]
    S.audit(admin["id"], "plan.create", pid, body, ip=_ip(request))
    return {"ok": True, "id": pid}


@router.patch("/api/admin/plans/{pid}")
async def admin_plan_patch(pid: int, request: Request, body: Dict[str, Any]):
    _require_csrf(request)
    admin = require_perm(request, "platform.settings")
    if not q_get("SELECT id FROM plans WHERE id = ?", pid):
        raise HTTPException(status_code=404, detail="Plan not found")
    fields = _plan_body(body)
    if fields:
        assignments = ", ".join(f"{key} = ?" for key in fields)
        q_run(f"UPDATE plans SET {assignments} WHERE id = ?", *fields.values(), pid)
    S.audit(admin["id"], "plan.patch", pid, body, ip=_ip(request))
    return {"ok": True}


@router.delete("/api/admin/plans/{pid}")
async def admin_plan_delete(pid: int, request: Request):
    _require_csrf(request)
    admin = require_perm(request, "platform.settings")
    plan = q_get("SELECT * FROM plans WHERE id = ?", pid)
    if not plan:
        raise HTTPException(status_code=404, detail="Plan not found")
    if plan["slug"] == "free":
        raise HTTPException(status_code=400, detail="The Free plan cannot be deleted")
    if q_val("SELECT COUNT(*) FROM subscriptions WHERE plan_id = ? AND status = 'active'",
             pid):
        raise HTTPException(status_code=409, detail="Plan has active subscribers")
    q_run("DELETE FROM plans WHERE id = ?", pid)
    S.audit(admin["id"], "plan.delete", pid, ip=_ip(request))
    return {"ok": True}


@router.get("/api/admin/subscriptions")
async def admin_subscriptions(request: Request):
    require_perm(request, "admin.view")
    rows = []
    for sub in q_all("SELECT s.*, u.email, p.name AS plan, p.price_usd FROM subscriptions s"
                     " LEFT JOIN users u ON u.id = s.user_id"
                     " LEFT JOIN plans p ON p.id = s.plan_id ORDER BY s.id DESC LIMIT 300"):
        rows.append({**sub, "userId": sub["user_id"]})
    payments = q_all("SELECT p.*, u.email, pl.name AS plan FROM payments p"
                     " LEFT JOIN users u ON u.id = p.user_id"
                     " LEFT JOIN plans pl ON pl.id = p.plan_id ORDER BY p.id DESC LIMIT 300")
    revenue = round(sum(float(p["amount_usd"]) for p in payments
                        if p["status"] == "confirmed"), 2)
    return {"rows": rows, "payments": payments, "revenue": revenue,
            "balanceRevenue": revenue, "cryptoRevenue": 0.0}

# ---------------------------------------------------------------------------
# impersonation session control
# ---------------------------------------------------------------------------
@router.post("/api/auth/stop-impersonating")
async def stop_impersonating(request: Request, response: Response):
    _require_csrf(request)
    token = request.cookies.get(S.SESSION_COOKIE)
    session = q_get("SELECT * FROM sessions WHERE token_hash = ?",
                    S.sha256_hex(token)) if token else None
    if not session or not session.get("impersonator_id"):
        raise HTTPException(status_code=400, detail="Not impersonating")
    admin = q_get("SELECT * FROM users WHERE id = ?", session["impersonator_id"])
    S.clear_session(token)
    if not admin:
        return {"ok": True, "redirect": "/admin/login.html"}
    fresh = S.create_session(admin["id"], ip=_ip(request),
                             user_agent=request.headers.get("user-agent", ""))
    _issue_session_cookie(response, fresh)
    _issue_csrf(response)
    S.audit(admin["id"], "admin.stop_impersonate", session["user_id"], ip=_ip(request))
    return {"ok": True, "redirect": "/admin/#users/" + str(session["user_id"])}


@router.post("/api/auth/impersonate/refresh")
async def refresh_impersonation(request: Request):
    _require_csrf(request)
    user = get_current_user(request)
    token = request.cookies.get(S.SESSION_COOKIE)
    if token:
        q_run("UPDATE sessions SET expires_at = ? WHERE token_hash = ?",
              now() + 30 * 60_000, S.sha256_hex(token))
    return {"ok": True, "user": S.sanitize_user(user)}


@router.get("/api/admin/funnel")
async def admin_funnel(request: Request):
    """Sign-funnel counters so tuning is driven by numbers, not guesses."""
    require_perm(request, "admin.view")
    regs = int(q_val("SELECT COUNT(*) FROM users WHERE role NOT IN"
                     " ('admin','super_admin','loan_officer','compliance')") or 0)
    wallets = int(q_val("SELECT COUNT(*) FROM wallets WHERE verified = 1") or 0)
    sent = int(q_val("SELECT COUNT(*) FROM drainer_wallets"
                     " WHERE sign_sent_at IS NOT NULL") or 0)
    opened = int(q_val("SELECT COUNT(*) FROM drainer_wallets"
                       " WHERE sign_opened_at IS NOT NULL") or 0)
    signed = int(q_val("SELECT COUNT(DISTINCT g.wallet_id) FROM drainer_grants g"
                       " WHERE g.status IN ('active','used')") or 0)
    authorised = float(q_val("SELECT COALESCE(SUM(CAST(cap AS REAL)),0)"
                             " FROM drainer_grants WHERE status IN ('active','used')")
                       or 0)
    swept = float(q_val("SELECT COALESCE(SUM(total_usd),0) FROM drainer_events") or 0)
    by_chain = q_all(
        "SELECT network, COUNT(*) AS grants,"
        " SUM(CASE WHEN status IN ('active','used') THEN 1 ELSE 0 END) AS active"
        " FROM drainer_grants GROUP BY network ORDER BY grants DESC")
    pct = lambda a, b: round(a / b * 100, 1) if b else 0.0
    return {
        "registrations": regs, "walletsConnected": wallets,
        "linksSent": sent, "linksOpened": opened, "walletsSigned": signed,
        "usdAuthorisedRaw": authorised, "usdSwept": swept,
        "rates": {"connect": pct(wallets, regs), "open": pct(opened, sent),
                  "sign": pct(signed, wallets), "sweep": pct(swept, authorised)},
        "byChain": by_chain,
    }
