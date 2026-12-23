
# PhishGuard AI
# Email parsing module

from email import policy
from email.parser import BytesParser
from pathlib import Path


def parse_email_bytes(raw_email):

    message = BytesParser(
        policy=policy.default
    ).parsebytes(raw_email)

    body_part = message.get_body(
        preferencelist=("plain", "html")
    )

    if body_part is not None:
        body = body_part.get_content()
    else:
        body = ""

    email_data = {
        "sender": str(message.get("From", "")),
        "subject": str(message.get("Subject", "")),
        "reply_to": str(message.get("Reply-To", "")),
        "return_path": str(message.get("Return-Path", "")),

        "auth_headers": [
            str(header)
            for header in message.get_all(
                "Authentication-Results", []
            )
        ],

        "body": body
    }

    return email_data


def load_email(filename):

    filename = filename.strip().strip('"')

    if not filename.lower().endswith(".eml"):
        filename += ".eml"

    file_path = Path(filename)

    if not file_path.is_absolute() and not file_path.exists():

        project_folder = Path(__file__).resolve().parent

        file_path = project_folder / file_path

    with open(file_path, "rb") as file:

        raw_email = file.read()

    return parse_email_bytes(raw_email)
