"""What counts as a secret on a single line."""
import pytest

import scanner
from fakes import AWS_SECRET, PASSWORD, provider_secrets, rand

RULES = scanner.load_rules()


def ids(line, path="app.py"):
    return [f.rule for f in scanner.scan_line(line, path, 1, RULES)]


@pytest.mark.parametrize("rule, secret", provider_secrets().items())
def test_provider_secret_is_reported_once_under_its_own_rule(rule, secret):
    assert ids(f'token = "{secret}"') == [rule]


def test_every_rule_has_a_unique_id():
    assert len({r.id for r in RULES}) == len(RULES)


def test_aws_secret_access_key():
    assert ids(f"aws_secret_access_key = {AWS_SECRET}", "credentials") == ["aws-secret-access-key"]


def test_password_inside_a_connection_url():
    assert ids(f"postgres://admin:{PASSWORD}@db.internal/app") == ["url-credentials"]


@pytest.mark.parametrize("line", [
    'password = "{}"',
    "const dbPassword = '{}';",
    '"client_secret": "{}",',
    'api_key: str = "{}"',
    "define('DB_PASSWORD', '{}');",
    'config["secret_key"] = "{}"',
])
def test_hardcoded_password_in_code(line):
    assert ids(line.format(PASSWORD)) == ["hardcoded-secret"]


@pytest.mark.parametrize("path", [".env", ".env.production", "app.yml", "settings.ini"])
def test_unquoted_password_in_a_config_file(path):
    assert ids(f"DB_PASSWORD={PASSWORD}", path) == ["config-secret"]


def test_random_string_without_a_telling_name():
    assert ids(f'x = "{rand(48, seed=3)}"') == ["high-entropy-string"]


@pytest.mark.parametrize("line", [
    'password = "changeme123"',
    'api_key = "your_api_key_1234"',
    'api_key = "<YOUR-KEY-1>"',
    'password = "${DB_PASSWORD_1}"',
    'password = os.environ["DB_PASSWORD1"]',
    "password = get_password(user1)",
    'token_type = "access_token"',
    'message = "Password must have 8 characters"',
    'key = "AKIA' + 'IOSFODNN7EXAMPLE"',
    "postgres://user:password@localhost/db",
    "https://example.com:8080/path@2x.png",
    'ACCESS_TOKEN_URL = "https://api.site.com/oauth2/token"',
    'CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"',
    "create_engine('mysql://scott:tiger@localhost/test')",
    'commit = "' + "0123456789abcdef" * 2 + '01234567"',
    'integrity = "sha512-' + rand(86, seed=4) + '=="',
])
def test_harmless_line_is_not_reported(line):
    assert ids(line) == []


@pytest.mark.parametrize("start", ["UklGR", "iVBORw0KGgo", "/9j/", "R0lGOD"])
def test_embedded_image_is_not_reported(start):
    # Base64 of WebP, PNG, JPEG and GIF file headers.
    assert ids(f'"photo": "{start}{rand(90, seed=5)}"', "blur.json") == []


def test_lock_file_hashes_are_not_reported():
    assert ids(f'"hash": "{rand(48, seed=3)}"', "web/package-lock.json") == []


@pytest.mark.parametrize("path", ["static/app.min.js", "static/app.js.map"])
def test_generated_files_are_only_checked_for_provider_secrets(path):
    assert ids(f'password = "{PASSWORD}"', path) == []
    assert ids(provider_secrets()["npm-token"], path) == ["npm-token"]


def test_provider_secret_in_a_lock_file_is_still_reported():
    assert ids(provider_secrets()["npm-token"], "package-lock.json") == ["npm-token"]


def test_two_secrets_on_one_line():
    s = provider_secrets()
    assert ids(s["github-token"] + " " + s["stripe-key"]) == ["github-token", "stripe-key"]


def test_allow_comment_suppresses_the_line():
    assert ids(f'password = "{PASSWORD}"  # secret-scanner:allow') == []


def test_entropy():
    assert scanner.entropy("aaaa") == 0
    assert scanner.entropy("abcd") == 2


def test_redaction_hides_most_of_the_secret():
    assert scanner.redact("ghp_" + "a" * 36) == "ghp_****"
    assert scanner.redact("12345678") == "12****"
