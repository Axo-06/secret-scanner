"""Fake secrets, assembled at runtime.

No complete token appears in this source file, so the scanner can scan its own
repo and GitHub push protection does not reject it.
"""
import random
import string

ALNUM = string.ascii_letters + string.digits


def rand(n, alphabet=ALNUM, seed=1):
    return "".join(random.Random(f"{seed}-{n}").choices(alphabet, k=n))


def provider_secrets(seed=1):
    """One fake value for each provider rule, keyed by rule id."""
    r = lambda n, alphabet=ALNUM: rand(n, alphabet, seed)
    base32 = string.ascii_uppercase + "234567"
    return {
        "aws-access-key-id": "AKIA" + r(16, base32),
        "github-token": "ghp_" + r(36),
        "github-fine-grained-token": "github_pat_" + r(22) + "_" + r(59),
        "gitlab-token": "glpat-" + r(20),
        "slack-token": "xoxb-" + r(12, string.digits) + "-" + r(24),
        "slack-webhook": "https://hooks.slack.com/services/T" + r(8, base32)
        + "/B" + r(8, base32) + "/" + r(24),
        "stripe-key": "sk_live_" + r(24),
        "google-api-key": "AIza" + r(35),
        "anthropic-key": "sk-ant-api03-" + r(80),
        "openai-key": "sk-proj-" + r(48),
        "sendgrid-key": "SG." + r(22) + "." + r(43),
        "npm-token": "npm_" + r(36),
        "pypi-token": "pypi-AgEIcHlwaS5vcmc" + r(70),  # secret-scanner:allow
        "telegram-bot-token": "123456789:AA" + r(33),  # secret-scanner:allow
        "jwt": "eyJ" + r(20) + ".eyJ" + r(40) + "." + r(43),
        "private-key": "-----BEGIN " + "RSA PRIVATE KEY-----",
    }


PASSWORD = "Tr0ub4dor" + "&3xyz"  # secret-scanner:allow
AWS_SECRET = rand(40, ALNUM + "/+", seed=7)
