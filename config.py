
# PhishGuard AI
# Application configuration

TRUSTED_BRANDS = {
    "microsoft": "microsoft.com",
    "google": "google.com",
    "paypal": "paypal.com",
    "apple": "apple.com",
    "amazon": "amazon.com"
}

KEYWORD_RULES = {
    "urgent": 15,
    "password": 25,
    "verify": 20,
    "suspended": 20,
    "immediately": 10,
    "click": 5,
    "prize": 5
}

SUSPICIOUS_PATHS = [
    "login",
    "verify",
    "signin",
    "account"
]
