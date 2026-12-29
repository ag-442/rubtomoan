"""
Private Telegram -> Instagrapi login helper.

Requirements:
    python -m pip install -U instagrapi pyTelegramBotAPI

Edit BOT_TOKEN and OWNER_ID in the configuration section below.

Run:
    python bot.py

Notes:
- Only TELEGRAM_OWNER_ID can use the bot.
- Passwords and verification codes are not written to disk or logs.
- The bot attempts to delete sensitive Telegram messages after receiving them.
  Telegram deletion cannot erase notification previews, screenshots, or copies.
- Instagram may present unsupported/manual checkpoints; those must be completed
  in Instagram's official app or website.
"""

import logging
import os
import re
import threading
import time
from pathlib import Path

import telebot
from telebot import types
from instagrapi import Client
from instagrapi.mixins.challenge import ChallengeChoice

try:
    from instagrapi.exceptions import TwoFactorRequired
except ImportError:
    TwoFactorRequired = Exception


# ---------------------------- Configuration ----------------------------

# Paste your own values here.
BOT_TOKEN = "7373288808:AAHGg-JItnAspxsfyBwH6mAyZChfapkhK34"
OWNER_ID = 5500516894  # Replace with your numeric Telegram user ID.

if BOT_TOKEN == "PASTE_YOUR_TELEGRAM_BOT_TOKEN_HERE" or not BOT_TOKEN.strip():
    raise SystemExit("Please set BOT_TOKEN inside bot.py.")

if not isinstance(OWNER_ID, int) or OWNER_ID <= 0:
    raise SystemExit("OWNER_ID must be your numeric Telegram user ID.")

SESSIONS_DIR = Path("sessions")
SESSIONS_DIR.mkdir(parents=True, exist_ok=True)

logging.basicConfig(
    level=logging.WARNING,
    format="%(asctime)s %(levelname)s %(message)s",
)
bot = telebot.TeleBot(BOT_TOKEN, parse_mode="HTML", threaded=True)

# One active login flow, restricted to the owner.
flow_lock = threading.RLock()
flow = {
    "state": None,
    "username": None,
    "password": None,
    "client": None,
    "chat_id": OWNER_ID,
    "progress_message_id": None,
    "pending_code": None,
    "code_event": None,
    "cancelled": False,
}


# ------------------------------- UI -------------------------------------

def owner_only(user_id):
    return user_id == OWNER_ID


def main_keyboard():
    keyboard = types.InlineKeyboardMarkup()
    keyboard.row(types.InlineKeyboardButton("🔐 Login Instagram", callback_data="login"))
    keyboard.row(types.InlineKeyboardButton("✖ Cancel", callback_data="cancel"))
    return keyboard


def safe_delete_message(chat_id, message_id):
    try:
        bot.delete_message(chat_id, message_id)
    except Exception:
        # Telegram may reject deletion due to permissions, age, or client behavior.
        pass


def set_state(state):
    with flow_lock:
        flow["state"] = state


def reset_flow():
    with flow_lock:
        event = flow.get("code_event")
        if event:
            flow["cancelled"] = True
            event.set()
        flow.update({
            "state": None,
            "username": None,
            "password": None,
            "client": None,
            "progress_message_id": None,
            "pending_code": None,
            "code_event": None,
            "cancelled": False,
        })


def send_progress(text):
    with flow_lock:
        message_id = flow.get("progress_message_id")
    if message_id:
        try:
            bot.edit_message_text(
                text, OWNER_ID, message_id,
                reply_markup=types.InlineKeyboardMarkup().add(
                    types.InlineKeyboardButton("✖ Cancel", callback_data="cancel")
                ),
            )
        except Exception:
            pass


def mask_email(value):
    """Mask an email address if Instagram includes one in its challenge payload."""
    if not isinstance(value, str) or "@" not in value:
        return None
    local, domain = value.rsplit("@", 1)
    if not local or not domain:
        return None
    visible = local[:1]
    return f"{visible}{'*' * min(max(len(local) - 1, 3), 8)}@{domain}"


def find_email_hint(data, depth=0):
    """Best-effort extraction of Instagram's masked email hint; never show full address."""
    if depth > 7 or not isinstance(data, (dict, list)):
        return None

    if isinstance(data, dict):
        for key in ("email", "email_address", "contact_point", "obfuscated_email"):
            value = data.get(key)
            if isinstance(value, str):
                # Instagram often returns an already-obfuscated hint.
                if "@" in value:
                    if "*" in value or "…" in value or "x" in value.lower():
                        return value
                    return mask_email(value)
        for value in data.values():
            found = find_email_hint(value, depth + 1)
            if found:
                return found

    elif isinstance(data, list):
        for value in data:
            found = find_email_hint(value, depth + 1)
            if found:
                return found

    return None


def request_code_from_telegram(kind, detail=""):
    """Blocking callback used by Instagrapi's worker thread."""
    with flow_lock:
        if flow["cancelled"]:
            return False
        flow["pending_code"] = None
        flow["code_event"] = threading.Event()
        event = flow["code_event"]

    if kind == "email":
        text = "📩 <b>Instagram email verification</b>\n"
        text += f"Instagram says the code was sent to: <b>{detail}</b>\n" if detail else (
            "Instagram requested an email code. The masked destination was not available.\n"
        )
        text += "\nSend the verification code here."
    elif kind == "sms":
        text = "📱 <b>Instagram SMS verification</b>\n\nSend the SMS code here."
    else:
        text = "🔑 <b>Instagram two-factor verification</b>\n\nSend your current 2FA code here."

    keyboard = types.InlineKeyboardMarkup()
    keyboard.add(types.InlineKeyboardButton("✖ Cancel login", callback_data="cancel"))
    bot.send_message(OWNER_ID, text, reply_markup=keyboard)

    # Wait for the owner to submit the code or cancel.
    while not event.wait(timeout=1):
        with flow_lock:
            if flow["cancelled"]:
                return False

    with flow_lock:
        if flow["cancelled"]:
            return False
        code = flow["pending_code"]
        flow["pending_code"] = None
        flow["code_event"] = None

    return code or False


# -------------------------- Instagrapi login ----------------------------

def challenge_code_handler(username, choice):
    client = flow.get("client")
    challenge_data = getattr(client, "last_json", {}) if client else {}
    email_hint = find_email_hint(challenge_data)

    if choice == ChallengeChoice.EMAIL:
        return request_code_from_telegram("email", email_hint)
    if choice == ChallengeChoice.SMS:
        return request_code_from_telegram("sms")
    return False


def run_login(username, password):
    client = Client()
    # Restrict filenames to Instagram username characters (prevents path traversal).
    safe_username = re.sub(r"[^A-Za-z0-9._]", "_", username)[:30]
    settings_path = SESSIONS_DIR / f"{safe_username}.json"

    # Reuse device/session settings when present; never store the password.
    if settings_path.exists():
        try:
            client.load_settings(str(settings_path))
        except Exception:
            pass

    with flow_lock:
        flow["client"] = client

    client.challenge_code_handler = challenge_code_handler

    progress = [
        "⏳ <b>Connecting to Instagram.</b>",
        "⏳ <b>Connecting to Instagram..</b>",
        "⏳ <b>Connecting to Instagram...</b>",
        "🔄 <b>Checking login and verification requirements.</b>",
    ]
    stop_animation = threading.Event()

    def animate():
        index = 0
        while not stop_animation.wait(1.1):
            send_progress(progress[index % len(progress)])
            index += 1

    animation_thread = threading.Thread(target=animate, daemon=True)
    animation_thread.start()

    try:
        send_progress("🔄 <b>Starting Instagram login...</b>")
        try:
            success = client.login(username, password)
        except Exception as exc:
            # TOTP is supplied through login(..., verification_code=...).
            # Detect the library's 2FA-required exception without leaking details.
            if type(exc).__name__ not in ("TwoFactorRequired", "ChallengeRequired"):
                raise

            if type(exc).__name__ == "TwoFactorRequired":
                code = request_code_from_telegram("totp")
                if not code:
                    raise RuntimeError("Login cancelled or no 2FA code supplied.")
                success = client.login(username, password, verification_code=code)
            else:
                raise

        if not success:
            raise RuntimeError("Instagram did not confirm a successful login.")

        client.dump_settings(str(settings_path))
        try:
            os.chmod(settings_path, 0o600)
        except OSError:
            pass

        send_progress(
            "✅ <b>Login successful!</b>\n\n"
            f"Account: <code>{username}</code>\n"
            f"Session saved: <code>sessions/{username}.json</code>"
        )

    except Exception as exc:
        # Do not send raw exception text: it may contain private server/session data.
        logging.warning("Instagram login failed (%s)", type(exc).__name__)
        send_progress(
            "❌ <b>Login could not be completed.</b>\n\n"
            f"Error type: <code>{type(exc).__name__}</code>\n"
            "Check the Instagram app for any unsupported security checkpoint, "
            "then try again."
        )
    finally:
        stop_animation.set()
        with flow_lock:
            flow["password"] = None
            flow["client"] = None
            flow["pending_code"] = None
            flow["code_event"] = None
            flow["state"] = None
            flow["username"] = None
            flow["cancelled"] = False


# ---------------------------- Telegram handlers ------------------------

@bot.message_handler(commands=["start"])
def start(message):
    if not owner_only(message.from_user.id):
        return
    reset_flow()
    bot.send_message(
        message.chat.id,
        "👋 <b>Instagram Session Manager</b>\n\n"
        "Use the button below to start a login. Verification codes are only "
        "kept in memory while being submitted.",
        reply_markup=main_keyboard(),
    )


@bot.callback_query_handler(func=lambda call: True)
def callbacks(call):
    if not owner_only(call.from_user.id):
        bot.answer_callback_query(call.id, "Access denied.")
        return

    if call.data == "login":
        with flow_lock:
            if flow["state"] is not None:
                bot.answer_callback_query(call.id, "A login is already in progress.")
                return
            flow["state"] = "username"

        bot.answer_callback_query(call.id)
        bot.send_message(OWNER_ID, "Enter your Instagram username:")
        return

    if call.data == "cancel":
        reset_flow()
        bot.answer_callback_query(call.id, "Login cancelled.")
        bot.send_message(OWNER_ID, "✖ <b>Login flow cancelled.</b>", reply_markup=main_keyboard())


@bot.message_handler(content_types=["text"])
def handle_text(message):
    if not owner_only(message.from_user.id):
        return

    text = message.text.strip()

    with flow_lock:
        state = flow["state"]

    if state == "username":
        if not re.fullmatch(r"[A-Za-z0-9._]{1,30}", text):
            bot.reply_to(message, "Please send a valid Instagram username.")
            return
        with flow_lock:
            flow["username"] = text
            flow["state"] = "password"
        bot.send_message(OWNER_ID, "Now send your Instagram password.")
        return

    if state == "password":
        password = text
        safe_delete_message(message.chat.id, message.message_id)
        with flow_lock:
            username = flow["username"]
            flow["password"] = password
            flow["state"] = "logging_in"

        progress_message = bot.send_message(
            OWNER_ID,
            "⏳ <b>Preparing secure login...</b>",
            reply_markup=types.InlineKeyboardMarkup().add(
                types.InlineKeyboardButton("✖ Cancel", callback_data="cancel")
            ),
        )
        with flow_lock:
            flow["progress_message_id"] = progress_message.message_id

        worker = threading.Thread(
            target=run_login, args=(username, password), daemon=True
        )
        worker.start()
        return

    if state == "logging_in":
        # During login, only a pending verification code is accepted.
        with flow_lock:
            event = flow.get("code_event")
            waiting = event is not None and not event.is_set()

        if waiting:
            if not re.fullmatch(r"\d{6,8}", text):
                bot.reply_to(message, "Please send the numeric verification code.")
                return

            safe_delete_message(message.chat.id, message.message_id)
            with flow_lock:
                flow["pending_code"] = text
                current_event = flow.get("code_event")
                if current_event:
                    current_event.set()
            return

        bot.reply_to(message, "Login is still processing. Please wait or use Cancel.")
        return

    bot.send_message(OWNER_ID, "Choose an action:", reply_markup=main_keyboard())


if __name__ == "__main__":
    print("Private Instagram Telegram bot is running.")
    bot.infinity_polling(skip_pending=True, timeout=30, long_polling_timeout=30)
